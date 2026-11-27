"""Key pairs for locking files to a person instead of a password.

A key pair bundles several key-encapsulation mechanisms (KEMs). A file locked to it can
only be opened by breaking *all* of them, because their shared secrets are combined into
one key:

    hybrid      X25519 (classical)  +  ML-KEM-1024 (post-quantum, FIPS 203)
    max         ECDH P-521 (classical)  +  ML-KEM-1024 (lattices)  +  HQC-256 (codes),
                each the largest parameter set its algorithm defines
    double-pq   ML-KEM-1024  +  Classic McEliece 6688128. Kept so existing keys and files
                keep working, but no longer offered: cryptanalysis published in 2026 cut
                Classic McEliece's estimated strength and Germany's BSI advised against it
                for new systems (1 October 2026).

HQC-256 here is the pre-standard version shipped by pqcrypto 1.0 (NIST selected HQC in
2025; FIPS 207 is not final). pyproject.toml pins that release and tests/vectors pins its
behaviour, so an incompatible update cannot silently make old files unreadable.

Key files are JSON. A private-key file (.fckey) also carries the public half; its secret
part is sealed with AES-256-GCM under an Argon2id-stretched password.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
import os
import tempfile
from dataclasses import dataclass
from datetime import date
from functools import cached_property
from pathlib import Path
from typing import Callable

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, mlkem, x25519
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from pqcrypto.kem import hqc_256, mceliece_6688128

from . import kdf
from .errors import CorruptFile, FileCryptError, UnsupportedFormat, WrongPassword

PUBLIC_SUFFIX = ".fcpub"
PRIVATE_SUFFIX = ".fckey"
MAX_KEY_FILE = 8 * 1024 * 1024

_INVALID = "This is not a valid FileCrypt key file."
_FINGERPRINT_LABEL = b"filecrypt public key v1\x00"


# --- the KEMs ---------------------------------------------------------------------------


@dataclass(frozen=True)
class Kem:
    id: int  # written into file headers: never renumber
    name: str  # written into key files: never rename
    public_size: int
    private_size: int
    ciphertext_size: int
    secret_size: int
    generate: Callable[[], tuple[bytes, bytes]]  # -> (public, private)
    encapsulate: Callable[[bytes], tuple[bytes, bytes]]  # public -> (ciphertext, secret)
    decapsulate: Callable[[bytes, bytes], bytes]  # (private, ciphertext) -> secret


def _x25519_generate() -> tuple[bytes, bytes]:
    key = x25519.X25519PrivateKey.generate()
    return key.public_key().public_bytes_raw(), key.private_bytes_raw()


def _x25519_encapsulate(public: bytes) -> tuple[bytes, bytes]:
    # Diffie-Hellman used as a KEM: the "ciphertext" is a fresh ephemeral public key.
    ephemeral = x25519.X25519PrivateKey.generate()
    secret = ephemeral.exchange(x25519.X25519PublicKey.from_public_bytes(public))
    return ephemeral.public_key().public_bytes_raw(), secret


def _x25519_decapsulate(private: bytes, ciphertext: bytes) -> bytes:
    return x25519.X25519PrivateKey.from_private_bytes(private).exchange(
        x25519.X25519PublicKey.from_public_bytes(ciphertext)
    )


def _mlkem_generate() -> tuple[bytes, bytes]:
    key = mlkem.MLKEM1024PrivateKey.generate()
    return key.public_key().public_bytes_raw(), key.private_bytes_raw()  # private = seed


def _mlkem_encapsulate(public: bytes) -> tuple[bytes, bytes]:
    secret, ciphertext = mlkem.MLKEM1024PublicKey.from_public_bytes(public).encapsulate()
    return ciphertext, secret


def _mlkem_decapsulate(private: bytes, ciphertext: bytes) -> bytes:
    return mlkem.MLKEM1024PrivateKey.from_seed_bytes(private).decapsulate(ciphertext)


def _mceliece_generate() -> tuple[bytes, bytes]:
    public, private = mceliece_6688128.keygen()
    return bytes(public), bytes(private)


def _mceliece_encapsulate(public: bytes) -> tuple[bytes, bytes]:
    ciphertext, secret = mceliece_6688128.encaps(public)
    return bytes(ciphertext), bytes(secret)


def _mceliece_decapsulate(private: bytes, ciphertext: bytes) -> bytes:
    return bytes(mceliece_6688128.decaps(private, ciphertext))


_P521 = ec.SECP521R1()
_POINT = (serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)


def _p521_public(point: bytes) -> ec.EllipticCurvePublicKey:
    return ec.EllipticCurvePublicKey.from_encoded_point(_P521, point)  # rejects off-curve points


def _p521_generate() -> tuple[bytes, bytes]:
    key = ec.generate_private_key(_P521)
    return key.public_key().public_bytes(*_POINT), key.private_numbers().private_value.to_bytes(66, "big")


def _p521_encapsulate(public: bytes) -> tuple[bytes, bytes]:
    ephemeral = ec.generate_private_key(_P521)
    secret = ephemeral.exchange(ec.ECDH(), _p521_public(public))
    return ephemeral.public_key().public_bytes(*_POINT), secret


def _p521_decapsulate(private: bytes, ciphertext: bytes) -> bytes:
    key = ec.derive_private_key(int.from_bytes(private, "big"), _P521)
    return key.exchange(ec.ECDH(), _p521_public(ciphertext))


def _hqc_generate() -> tuple[bytes, bytes]:
    public, private = hqc_256.keygen()
    return bytes(public), bytes(private)


def _hqc_encapsulate(public: bytes) -> tuple[bytes, bytes]:
    ciphertext, secret = hqc_256.encaps(public)
    return bytes(ciphertext), bytes(secret)


def _hqc_decapsulate(private: bytes, ciphertext: bytes) -> bytes:
    return bytes(hqc_256.decaps(private, ciphertext))


X25519 = Kem(1, "x25519", 32, 32, 32, 32, _x25519_generate, _x25519_encapsulate, _x25519_decapsulate)
ML_KEM_1024 = Kem(
    2, "ml-kem-1024", 1568, 64, 1568, 32, _mlkem_generate, _mlkem_encapsulate, _mlkem_decapsulate
)
MCELIECE = Kem(
    3,
    "mceliece-6688128",
    mceliece_6688128.PUBLIC_KEY_SIZE,
    mceliece_6688128.SECRET_KEY_SIZE,
    mceliece_6688128.CIPHERTEXT_SIZE,
    32,
    _mceliece_generate,
    _mceliece_encapsulate,
    _mceliece_decapsulate,
)
P521 = Kem(4, "ecdh-p521", 133, 66, 133, 66, _p521_generate, _p521_encapsulate, _p521_decapsulate)
HQC_256 = Kem(
    5,
    "hqc-256-prestandard",
    hqc_256.PUBLIC_KEY_SIZE,
    hqc_256.SECRET_KEY_SIZE,
    hqc_256.CIPHERTEXT_SIZE,
    32,
    _hqc_generate,
    _hqc_encapsulate,
    _hqc_decapsulate,
)
KEMS = (X25519, ML_KEM_1024, MCELIECE, P521, HQC_256)


@dataclass(frozen=True)
class KeyKind:
    id: str  # written into key files
    label: str
    algorithms: str
    summary: str
    kems: tuple[Kem, ...]
    creatable: bool = True  # offered when making a new key pair


HYBRID = KeyKind(
    "hybrid",
    "Hybrid",
    "X25519 + ML-KEM-1024",
    "Classical and post-quantum together: safe unless both are broken. Small key files.",
    (X25519, ML_KEM_1024),
)
MAXIMUM = KeyKind(
    "max",
    "Maximum",
    "P-521 + ML-KEM-1024 + HQC-256",
    "Three unrelated problems, each at its highest security level: an elliptic curve, "
    "lattices and codes. Safe unless all three are broken. HQC is not yet a final standard.",
    (P521, ML_KEM_1024, HQC_256),
)
DOUBLE_PQ = KeyKind(
    "double-pq",
    "Classic McEliece (legacy)",
    "ML-KEM-1024 + Classic McEliece",
    "Attacks published in 2026 cut Classic McEliece's estimated strength, and Germany's "
    "BSI advises against it for new systems. Files stay protected by ML-KEM-1024. Use a "
    "Maximum key for new work.",
    (ML_KEM_1024, MCELIECE),
    creatable=False,
)
KINDS = (HYBRID, MAXIMUM, DOUBLE_PQ)
_KINDS_BY_ID = {kind.id: kind for kind in KINDS}


# --- keys -------------------------------------------------------------------------------


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _unb64(text: object) -> bytes:
    if not isinstance(text, str):
        raise CorruptFile(_INVALID)
    try:
        return base64.b64decode(text, validate=True)
    except (ValueError, binascii.Error):
        raise CorruptFile(_INVALID) from None


def clean_name(name: str) -> str:
    """A display name: one line, no control characters, at most 60 characters."""
    name = " ".join("".join(c for c in name if c.isprintable()).split())[:60]
    if not name:
        raise FileCryptError("Give the key a name.")
    return name


@dataclass(frozen=True)
class PublicKey:
    name: str
    kind: KeyKind
    created: str
    parts: tuple[bytes, ...]  # one public key per KEM of the kind, in order

    @cached_property
    def fingerprint(self) -> bytes:
        """SHA-256 over every public component: the key's identity."""
        digest = hashlib.sha256(_FINGERPRINT_LABEL)
        for kem, part in zip(self.kind.kems, self.parts):
            digest.update(bytes([kem.id]) + len(part).to_bytes(4, "big") + part)
        return digest.digest()

    @property
    def short_id(self) -> str:
        return short_id(self.fingerprint)

    def encapsulate(self) -> tuple[list[bytes], bytes]:
        """Make fresh secrets only the private key can recover: (ciphertexts, secrets)."""
        ciphertexts, secrets = [], []
        for kem, part in zip(self.kind.kems, self.parts):
            ciphertext, secret = kem.encapsulate(part)
            ciphertexts.append(ciphertext)
            secrets.append(secret)
        return ciphertexts, b"".join(secrets)

    def _document(self, role: str) -> dict:
        return {
            "filecrypt": role,
            "version": 1,
            "name": self.name,
            "kind": self.kind.id,
            "created": self.created,
            "fingerprint": self.fingerprint.hex(),
            "keys": [
                {"kem": kem.name, "public": _b64(part)}
                for kem, part in zip(self.kind.kems, self.parts)
            ],
        }

    def dumps(self) -> str:
        return json.dumps(self._document("public-key"), indent=2) + "\n"


def short_id(fingerprint: bytes) -> str:
    """First 8 bytes of a fingerprint, for display: '3F2A 91C4 0B7E 55D1'."""
    text = fingerprint[:8].hex().upper()
    return " ".join(text[i : i + 4] for i in range(0, 16, 4))


@dataclass(frozen=True)
class PrivateKey:
    """An unlocked key pair. Exists only in memory."""

    public: PublicKey
    parts: tuple[bytes, ...]  # one private key per KEM, in order

    def decapsulate(self, ciphertexts: list[bytes]) -> bytes:
        kems = self.public.kind.kems
        if len(ciphertexts) != len(kems):
            raise ValueError("wrong number of ciphertexts")
        secrets = []
        for kem, part, ciphertext in zip(kems, self.parts, ciphertexts):
            secret = kem.decapsulate(part, ciphertext)
            if len(secret) != kem.secret_size:
                raise ValueError("unexpected shared secret size")
            secrets.append(secret)
        return b"".join(secrets)

    def lock(self, password: str) -> LockedKey:
        if not password:
            raise FileCryptError("Enter a password to protect the private key.")
        salt, nonce = os.urandom(16), os.urandom(12)
        key = kdf.stretch(password, salt, kdf.MEMORY_KIB, kdf.ITERATIONS, kdf.LANES)
        blob = b"".join(len(part).to_bytes(4, "big") + part for part in self.parts)
        protection = {
            "kdf": "argon2id",
            "memory_kib": kdf.MEMORY_KIB,
            "iterations": kdf.ITERATIONS,
            "lanes": kdf.LANES,
            "salt": _b64(salt),
            "cipher": "aes-256-gcm",
            "nonce": _b64(nonce),
        }
        sealed = AESGCM(key).encrypt(nonce, blob, self.public.fingerprint)
        return LockedKey(self.public, protection, sealed)


@dataclass(frozen=True)
class LockedKey:
    """A key pair as stored on disk: public half readable, private half sealed."""

    public: PublicKey
    protection: dict
    sealed: bytes

    def unlock(self, password: str) -> PrivateKey:
        p = self.protection
        try:
            if p["kdf"] != "argon2id" or p["cipher"] != "aes-256-gcm":
                raise UnsupportedFormat("This key file needs a newer version of FileCrypt.")
            salt, nonce = _unb64(p["salt"]), _unb64(p["nonce"])
            key = kdf.stretch(
                password, salt, int(p["memory_kib"]), int(p["iterations"]), int(p["lanes"])
            )
        except (KeyError, TypeError, ValueError):
            raise CorruptFile(_INVALID) from None
        try:
            blob = AESGCM(key).decrypt(nonce, self.sealed, self.public.fingerprint)
        except (InvalidTag, ValueError):
            raise WrongPassword(f"Wrong password for the key “{self.public.name}”.") from None
        parts, offset = [], 0
        for kem in self.public.kind.kems:
            size = int.from_bytes(blob[offset : offset + 4], "big")
            part = blob[offset + 4 : offset + 4 + size]
            if size != kem.private_size or len(part) != size:
                raise CorruptFile(_INVALID)
            parts.append(part)
            offset += 4 + size
        return PrivateKey(self.public, tuple(parts))

    def dumps(self) -> str:
        document = self.public._document("private-key")
        document["protection"] = self.protection
        document["secret"] = _b64(self.sealed)
        return json.dumps(document, indent=2) + "\n"


def generate(name: str, kind: KeyKind) -> PrivateKey:
    """Create a new key pair, and prove it works before anyone depends on it."""
    pairs = [kem.generate() for kem in kind.kems]
    public = PublicKey(
        clean_name(name), kind, date.today().isoformat(), tuple(pub for pub, _ in pairs)
    )
    private = PrivateKey(public, tuple(priv for _, priv in pairs))
    ciphertexts, secrets = public.encapsulate()
    if private.decapsulate(ciphertexts) != secrets:
        raise FileCryptError("Key generation failed its self-test. No key was created.")
    return private


def parse(text: str) -> PublicKey | LockedKey:
    """Read a .fcpub or .fckey document, verifying its structure and fingerprint."""
    try:
        document = json.loads(text)
    except ValueError:
        raise CorruptFile(_INVALID) from None
    if (
        not isinstance(document, dict)
        or document.get("filecrypt") not in ("public-key", "private-key")
        or document.get("version") != 1
    ):
        raise CorruptFile(_INVALID)
    kind = _KINDS_BY_ID.get(document.get("kind"))
    if kind is None:
        raise UnsupportedFormat("This key uses algorithms this version of FileCrypt does not know.")
    try:
        listed = document["keys"]
        if [item["kem"] for item in listed] != [kem.name for kem in kind.kems]:
            raise CorruptFile(_INVALID)
        parts = tuple(_unb64(item["public"]) for item in listed)
        name = clean_name(str(document["name"]))
        created = str(document.get("created", ""))[:32]
    except (KeyError, TypeError):
        raise CorruptFile(_INVALID) from None
    if [len(part) for part in parts] != [kem.public_size for kem in kind.kems]:
        raise CorruptFile(_INVALID)
    public = PublicKey(name, kind, created, parts)
    if document.get("fingerprint") != public.fingerprint.hex():
        raise CorruptFile("The key file is damaged: its fingerprint does not match.")
    if document["filecrypt"] == "public-key":
        return public
    protection = document.get("protection")
    if not isinstance(protection, dict):
        raise CorruptFile(_INVALID)
    return LockedKey(public, protection, _unb64(document.get("secret")))


def load(path: Path) -> PublicKey | LockedKey:
    if path.stat().st_size > MAX_KEY_FILE:
        raise CorruptFile(_INVALID)
    try:
        return parse(path.read_text(encoding="utf-8"))
    except UnicodeDecodeError:
        raise CorruptFile(_INVALID) from None


# --- the keyring ------------------------------------------------------------------------


@dataclass(frozen=True)
class KeyEntry:
    public: PublicKey
    locked: LockedKey | None  # present when we hold the private half
    path: Path

    @property
    def has_private(self) -> bool:
        return self.locked is not None


class Keyring:
    """The folder of keys this app knows: your own pairs and other people's public keys."""

    def __init__(self, directory: Path) -> None:
        self.directory = Path(directory)
        self._entries: list[KeyEntry] | None = None

    def reload(self) -> None:
        self._entries = None

    def entries(self) -> list[KeyEntry]:
        if self._entries is None:
            found: dict[bytes, KeyEntry] = {}
            paths = sorted(self.directory.glob("*.fc*")) if self.directory.is_dir() else []
            for path in paths:
                if path.suffix not in (PUBLIC_SUFFIX, PRIVATE_SUFFIX):
                    continue
                try:
                    key = load(path)
                except (OSError, FileCryptError):
                    continue  # not ours to fix; just do not list it
                if isinstance(key, LockedKey):
                    found[key.public.fingerprint] = KeyEntry(key.public, key, path)
                else:
                    found.setdefault(key.fingerprint, KeyEntry(key, None, path))
            self._entries = sorted(found.values(), key=lambda e: (e.public.name.lower(), e.path))
        return list(self._entries)

    def find(self, fingerprint: bytes) -> KeyEntry | None:
        return next((e for e in self.entries() if e.public.fingerprint == fingerprint), None)

    def create(self, name: str, kind: KeyKind, password: str) -> KeyEntry:
        return self.add(generate(name, kind).lock(password))

    def add(self, key: PublicKey | LockedKey) -> KeyEntry:
        """Store a key. A public key never replaces a pair we already hold."""
        public = key.public if isinstance(key, LockedKey) else key
        existing = self.find(public.fingerprint)
        if existing is not None and (existing.has_private or isinstance(key, PublicKey)):
            return existing
        self.directory.mkdir(parents=True, exist_ok=True, mode=0o700)
        suffix = PRIVATE_SUFFIX if isinstance(key, LockedKey) else PUBLIC_SUFFIX
        path = self.directory / (public.fingerprint.hex()[:32] + suffix)
        write_private(path, key.dumps())
        if existing is not None and existing.path != path:
            existing.path.unlink(missing_ok=True)  # the public-only copy is now redundant
        self.reload()
        entry = self.find(public.fingerprint)
        assert entry is not None
        return entry


def write_private(path: Path, text: str) -> None:
    """Write a file readable only by its owner, replacing atomically."""
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=".filecrypt-", suffix=".part")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            stream.write(text)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise

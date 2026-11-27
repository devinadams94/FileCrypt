"""FileCrypt's own container (.fcx), version 2.

Layout (integers big-endian):

    offset  size  field
    0       4     magic "FCX2"
    4       4     N: length of the header body
    8       N     header body (below)
    8+N     32    HMAC-SHA256 of bytes 0 .. 8+N-1 under the header key
    40+N    ...   payload: STREAM chunks (see stream.py)

Header body:

    0       1     cipher: 1 = AES-256-GCM, 2 = ChaCha20-Poly1305,
                          3 = both: AES-256-GCM, then ChaCha20-Poly1305 over the result
    1       1     log2 of the plaintext chunk size
    2       1     lock: 1 = password, 2 = key pair
    3       1     reserved, 0
    then, for a password lock:
    4       4     Argon2id memory in KiB
    8       4     Argon2id iterations
    12      4     Argon2id lanes
    16      16    salt
    or, for a key lock:
    4       32    fingerprint of the recipient's public key
    36      1     number of KEM ciphertexts, then for each:
            1       KEM id (see keys.py)
            4       ciphertext length
            ...     ciphertext

Key schedule. A 32-byte master secret comes from the lock:

    password   Argon2id(password, salt)
    key pair   HKDF-SHA256(all KEM shared secrets concatenated,
                           salt = SHA-256(bytes 0 .. 8+N-1), info = "filecrypt/fcx2/kem")

The salt binds every ciphertext and the recipient's fingerprint into the result, so the
master secret is safe as long as any one KEM is. Each working key is then
HKDF-Expand(master, label): one for the header MAC, one per payload cipher. With cipher 3
the two payload keys are independent, so both ciphers must be broken to read the file.
"""

from __future__ import annotations

import hashlib
import hmac
import os
import struct
from dataclasses import dataclass
from typing import BinaryIO

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDF, HKDFExpand

from .. import kdf
from ..errors import CorruptFile, FileCryptError, UnsupportedFormat, WrongPassword
from ..keys import short_id
from . import stream
from .base import Format, Progress, Secrets, read_exact

MAGIC = b"FCX2"
_PREFIX = struct.Struct(">4sI")
_FIXED = struct.Struct(">BBBB")
_PASSWORD_LOCK = struct.Struct(">III16s")
_KEM_ENTRY = struct.Struct(">BI")
_MAC_SIZE = 32
_MAX_HEADER = 64 * 1024
_FINGERPRINT_SIZE = 32

LOCK_PASSWORD, LOCK_KEY = 1, 2
AES, CHACHA, DOUBLE = 1, 2, 3
LOG2_CHUNK = 20

_DAMAGED = "The file's header is damaged."


@dataclass(frozen=True)
class _Cipher:
    slug: str
    name: str
    short: str
    overhead: int  # bytes added to every chunk


_CIPHERS = {
    AES: _Cipher("aes", "AES-256-GCM", "AES-256", 16),
    CHACHA: _Cipher("chacha", "ChaCha20-Poly1305", "ChaCha20", 16),
    DOUBLE: _Cipher("double", "AES-256-GCM + ChaCha20-Poly1305", "Double", 32),
}


class _Cascade:
    """Seal with one AEAD, then seal the result with another under an independent key."""

    def __init__(self, inner: stream.Aead, outer: stream.Aead) -> None:
        self._inner, self._outer = inner, outer

    def encrypt(self, nonce: bytes, data: bytes, associated_data: bytes | None) -> bytes:
        sealed = self._inner.encrypt(nonce, data, associated_data)
        return self._outer.encrypt(nonce, sealed, associated_data)

    def decrypt(self, nonce: bytes, data: bytes, associated_data: bytes | None) -> bytes:
        sealed = self._outer.decrypt(nonce, data, associated_data)
        return self._inner.decrypt(nonce, sealed, associated_data)


def _expand(master: bytes, label: bytes) -> bytes:
    return HKDFExpand(hashes.SHA256(), 32, b"filecrypt/fcx2/" + label).derive(master)


def _payload_aead(cipher_id: int, master: bytes) -> stream.Aead:
    aes = AESGCM(_expand(master, b"payload/aes-256-gcm"))
    chacha = ChaCha20Poly1305(_expand(master, b"payload/chacha20-poly1305"))
    return {AES: aes, CHACHA: chacha, DOUBLE: _Cascade(aes, chacha)}[cipher_id]


def _header_mac(master: bytes, header: bytes) -> bytes:
    return hmac.digest(_expand(master, b"header"), header, "sha256")


def _combine(shared_secrets: bytes, header: bytes) -> bytes:
    return HKDF(
        hashes.SHA256(), 32, salt=hashlib.sha256(header).digest(), info=b"filecrypt/fcx2/kem"
    ).derive(shared_secrets)


def _parse_key_lock(lock: bytes) -> tuple[bytes, list[int], list[bytes]]:
    """Split a key lock into (recipient fingerprint, KEM ids, ciphertexts)."""
    if len(lock) < _FINGERPRINT_SIZE + 1:
        raise CorruptFile(_DAMAGED)
    fingerprint = lock[:_FINGERPRINT_SIZE]
    count = lock[_FINGERPRINT_SIZE]
    offset = _FINGERPRINT_SIZE + 1
    ids, ciphertexts = [], []
    for _ in range(count):
        if offset + _KEM_ENTRY.size > len(lock):
            raise CorruptFile(_DAMAGED)
        kem_id, size = _KEM_ENTRY.unpack_from(lock, offset)
        offset += _KEM_ENTRY.size
        if offset + size > len(lock):
            raise CorruptFile(_DAMAGED)
        ids.append(kem_id)
        ciphertexts.append(lock[offset : offset + size])
        offset += size
    if offset != len(lock) or not ids:
        raise CorruptFile(_DAMAGED)
    return fingerprint, ids, ciphertexts


class FcxFormat(Format):
    extension = ".fcx"
    supports_keys = True

    def __init__(self, cipher_id: int) -> None:
        cipher = _CIPHERS[cipher_id]
        self._cipher_id = cipher_id
        self.id = f"fcx-{cipher.slug}"
        if cipher_id == DOUBLE:
            self.name = f"FileCrypt · Double ({cipher.name})"
            self.summary = "Two independent ciphers, one inside the other. Safe unless both are broken."
            how = (
                "Every 1 MiB chunk is sealed with AES-256-GCM and then again with "
                "ChaCha20-Poly1305, under separate keys. About a third the speed of AES alone."
            )
        else:
            self.name = f"FileCrypt · {cipher.name}"
            self.summary = (
                "Strongest default. Fast on any computer with AES hardware."
                if cipher_id == AES
                else "Same protection as AES; faster on devices without AES hardware."
            )
            how = f"{cipher.name} in 1 MiB authenticated chunks."
        self.details = (
            f"{how} Lock it with a password (stretched with Argon2id, 64 MiB × 3) or to a "
            "post-quantum key. Detects any modification. The file's name and approximate "
            "size stay visible. Only FileCrypt opens .fcx files."
        )

    def sniff(self, head: bytes) -> str | None:
        if not head.startswith(MAGIC):
            return None
        if len(head) < _PREFIX.size + _FIXED.size:
            return "FileCrypt"
        cipher_id, _, lock, _ = _FIXED.unpack_from(head, _PREFIX.size)
        cipher = _CIPHERS.get(cipher_id)
        label = f"FileCrypt · {cipher.short}" if cipher else "FileCrypt"
        return label + " · key" if lock == LOCK_KEY else label

    def recipient(self, head: bytes) -> bytes | None:
        start = _PREFIX.size + _FIXED.size
        if (
            head.startswith(MAGIC)
            and len(head) >= start + _FINGERPRINT_SIZE
            and head[_PREFIX.size + 2] == LOCK_KEY
        ):
            return head[start : start + _FINGERPRINT_SIZE]
        return None

    def encrypt_stream(
        self,
        source: BinaryIO,
        dest: BinaryIO,
        secrets: Secrets,
        *,
        name: str,
        size: int,
        mtime: float,
        progress: Progress,
    ) -> None:
        if secrets.recipient is None:
            password = secrets.require_password()
            salt = os.urandom(16)
            body = _FIXED.pack(self._cipher_id, LOG2_CHUNK, LOCK_PASSWORD, 0) + _PASSWORD_LOCK.pack(
                kdf.MEMORY_KIB, kdf.ITERATIONS, kdf.LANES, salt
            )
            header = _PREFIX.pack(MAGIC, len(body)) + body
            master = kdf.stretch(password, salt, kdf.MEMORY_KIB, kdf.ITERATIONS, kdf.LANES)
        else:
            key = secrets.recipient
            ciphertexts, shared = key.encapsulate()
            body = (
                _FIXED.pack(self._cipher_id, LOG2_CHUNK, LOCK_KEY, 0)
                + key.fingerprint
                + bytes([len(ciphertexts)])
                + b"".join(
                    _KEM_ENTRY.pack(kem.id, len(ciphertext)) + ciphertext
                    for kem, ciphertext in zip(key.kind.kems, ciphertexts)
                )
            )
            header = _PREFIX.pack(MAGIC, len(body)) + body
            master = _combine(shared, header)

        dest.write(header)
        dest.write(_header_mac(master, header))
        progress.check()
        stream.seal(_payload_aead(self._cipher_id, master), source, dest, 1 << LOG2_CHUNK, progress)

    def decrypt_stream(
        self, source: BinaryIO, dest: BinaryIO, secrets: Secrets, *, progress: Progress
    ) -> None:
        prefix = read_exact(source, _PREFIX.size)
        if len(prefix) != _PREFIX.size or not prefix.startswith(MAGIC):
            raise CorruptFile("This is not a FileCrypt file.")
        length = _PREFIX.unpack(prefix)[1]
        if not _FIXED.size <= length <= _MAX_HEADER:
            raise CorruptFile(_DAMAGED)
        body = read_exact(source, length)
        mac = read_exact(source, _MAC_SIZE)
        if len(body) != length or len(mac) != _MAC_SIZE:
            raise CorruptFile("The file is incomplete: its header is cut short.")
        header = prefix + body
        cipher_id, log2_chunk, lock, _reserved = _FIXED.unpack_from(body)
        if cipher_id not in _CIPHERS or lock not in (LOCK_PASSWORD, LOCK_KEY):
            raise UnsupportedFormat("This file needs a newer version of FileCrypt.")
        if not 12 <= log2_chunk <= 26:
            raise CorruptFile(_DAMAGED)

        if lock == LOCK_PASSWORD:
            if length != _FIXED.size + _PASSWORD_LOCK.size:
                raise CorruptFile(_DAMAGED)
            memory, iterations, lanes, salt = _PASSWORD_LOCK.unpack_from(body, _FIXED.size)
            master = kdf.stretch(secrets.require_password(), salt, memory, iterations, lanes)
            if not hmac.compare_digest(mac, _header_mac(master, header)):
                raise WrongPassword("Wrong password.")
        else:
            fingerprint, kem_ids, ciphertexts = _parse_key_lock(body[_FIXED.size :])
            if secrets.find_private_key is None:
                raise FileCryptError(
                    f"This file is locked to a key ({short_id(fingerprint)}), not a password."
                )
            private = secrets.find_private_key(fingerprint)
            if kem_ids != [kem.id for kem in private.public.kind.kems]:
                raise CorruptFile(_DAMAGED)
            try:
                shared = private.decapsulate(ciphertexts)
            except ValueError:
                raise CorruptFile(_DAMAGED) from None
            master = _combine(shared, header)
            if not hmac.compare_digest(mac, _header_mac(master, header)):
                raise CorruptFile(_DAMAGED)

        progress.check()
        stream.unseal(
            _payload_aead(cipher_id, master),
            source,
            dest,
            1 << log2_chunk,
            progress,
            _CIPHERS[cipher_id].overhead,
        )

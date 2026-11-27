"""age v1 passphrase-encrypted files (https://age-encryption.org/v1).

Written and read natively, so files interoperate with the `age` and `rage` tools.
Only the scrypt (passphrase) recipient type is supported, in the binary encoding.
"""

from __future__ import annotations

import base64
import binascii
import hmac
import os
import re
from typing import BinaryIO

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

from ..errors import CorruptFile, UnsupportedFormat, WrongPassword
from . import stream
from .base import Format, Progress, Secrets, read_exact

INTRO = b"age-encryption.org/v1\n"
ARMOR = b"-----BEGIN AGE ENCRYPTED FILE-----"
_SCRYPT_LABEL = b"age-encryption.org/v1/scrypt"
_CHUNK = 64 * 1024
_WORK_FACTOR = 18  # scrypt N = 2**18, the age default
_MAX_WORK_FACTOR = 22  # refuse files demanding more than ~4 GiB / many seconds
_MAX_LINE = 4096
_MAX_HEADER = 64 * 1024
_DECIMAL = re.compile(rb"[1-9][0-9]*")

_DAMAGED = "The file's age header is damaged."


def _b64(data: bytes) -> bytes:
    return base64.b64encode(data).rstrip(b"=")


def _unb64(text: bytes) -> bytes:
    try:
        raw = base64.b64decode(text + b"=" * (-len(text) % 4), validate=True)
    except (binascii.Error, ValueError):
        raise CorruptFile(_DAMAGED) from None
    if _b64(raw) != text:  # age requires canonical, unpadded base64
        raise CorruptFile(_DAMAGED)
    return raw


def _hkdf(key: bytes, salt: bytes | None, info: bytes) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=salt, info=info).derive(key)


def _wrapping_key(password: str, salt: bytes, work_factor: int) -> bytes:
    return Scrypt(salt=_SCRYPT_LABEL + salt, length=32, n=1 << work_factor, r=8, p=1).derive(
        password.encode("utf-8")
    )


def _line(source: BinaryIO) -> bytes:
    line = source.readline(_MAX_LINE)
    if not line.endswith(b"\n"):
        raise CorruptFile(_DAMAGED)
    return line


def _read_header(source: BinaryIO) -> tuple[list[tuple[list[bytes], bytes]], bytes, bytes]:
    """Return (stanzas, the bytes covered by the header MAC, the MAC)."""
    covered = bytearray(_line(source))
    if bytes(covered) != INTRO:
        raise CorruptFile("This is not an age file.")
    stanzas: list[tuple[list[bytes], bytes]] = []
    while True:
        line = _line(source)
        if line.startswith(b"---"):
            if not line.startswith(b"--- "):
                raise CorruptFile(_DAMAGED)
            covered += b"---"
            return stanzas, bytes(covered), _unb64(line[4:-1])
        if not line.startswith(b"-> "):
            raise CorruptFile(_DAMAGED)
        covered += line
        body = bytearray()
        while True:  # base64 body wrapped at 64 columns, ended by a shorter line
            wrapped = _line(source)
            covered += wrapped
            if len(wrapped) - 1 > 64:
                raise CorruptFile(_DAMAGED)
            body += _unb64(wrapped[:-1])
            if len(wrapped) - 1 < 64:
                break
        stanzas.append((line[3:-1].split(b" "), bytes(body)))
        if len(covered) > _MAX_HEADER:
            raise CorruptFile(_DAMAGED)


class AgeFormat(Format):
    id = "age"
    name = "age · ChaCha20-Poly1305"
    extension = ".age"
    summary = "Open standard. Works with the age and rage command-line tools."
    details = (
        "The age v1 format: ChaCha20-Poly1305 in 64 KiB authenticated chunks, key "
        "derived with scrypt. A good choice when the recipient does not have this app. "
        "The file's name and approximate size stay visible."
    )
    opens_with = "age --decrypt -o report.pdf report.pdf.age"

    def sniff(self, head: bytes) -> str | None:
        if head.startswith(INTRO):
            return "age"
        if head.startswith(ARMOR):
            return "age (text-armored)"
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
        password = secrets.require_password()
        file_key = os.urandom(16)
        salt = os.urandom(16)
        wrapped = ChaCha20Poly1305(_wrapping_key(password, salt, _WORK_FACTOR)).encrypt(
            bytes(12), file_key, None
        )
        header = b"".join(
            (INTRO, b"-> scrypt ", _b64(salt), b" %d\n" % _WORK_FACTOR, _b64(wrapped), b"\n---")
        )
        mac = hmac.digest(_hkdf(file_key, None, b"header"), header, "sha256")
        nonce = os.urandom(16)
        dest.write(header + b" " + _b64(mac) + b"\n" + nonce)
        payload = ChaCha20Poly1305(_hkdf(file_key, nonce, b"payload"))
        stream.seal(payload, source, dest, _CHUNK, progress)

    def decrypt_stream(
        self, source: BinaryIO, dest: BinaryIO, secrets: Secrets, *, progress: Progress
    ) -> None:
        if source.peek(len(ARMOR))[: len(ARMOR)] == ARMOR:  # type: ignore[attr-defined]
            raise UnsupportedFormat(
                "This age file is text-armored. Convert it to binary with the age tool first."
            )
        password = secrets.require_password()
        stanzas, covered, mac = _read_header(source)
        kinds = [args[0] for args, _ in stanzas]
        if b"scrypt" not in kinds:
            raise UnsupportedFormat(
                "This age file is locked to a key, not a password, so it cannot be opened here."
            )
        # The spec requires a scrypt stanza to be the only one.
        if len(stanzas) != 1:
            raise CorruptFile(_DAMAGED)
        args, body = stanzas[0]
        if len(args) != 3 or not _DECIMAL.fullmatch(args[2]) or len(body) != 32:
            raise CorruptFile(_DAMAGED)
        salt = _unb64(args[1])
        if len(salt) != 16:
            raise CorruptFile(_DAMAGED)
        work_factor = int(args[2])
        if work_factor > _MAX_WORK_FACTOR:
            raise UnsupportedFormat(
                f"This age file demands too much memory to unlock (work factor {work_factor})."
            )

        try:
            file_key = ChaCha20Poly1305(_wrapping_key(password, salt, work_factor)).decrypt(
                bytes(12), body, None
            )
        except InvalidTag:
            raise WrongPassword("Wrong password.") from None
        expected = hmac.digest(_hkdf(file_key, None, b"header"), covered, "sha256")
        if not hmac.compare_digest(mac, expected):
            raise CorruptFile(_DAMAGED)
        nonce = read_exact(source, 16)
        if len(nonce) != 16:
            raise CorruptFile("The file is incomplete or damaged.")
        progress.check()
        payload = ChaCha20Poly1305(_hkdf(file_key, nonce, b"payload"))
        stream.unseal(payload, source, dest, _CHUNK, progress)

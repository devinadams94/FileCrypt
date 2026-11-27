"""Files compatible with `openssl enc -aes-256-cbc -pbkdf2`.

Layout: "Salted__", an 8-byte salt, then AES-256-CBC ciphertext with PKCS#7 padding.
Key and IV are PBKDF2-HMAC-SHA256(password, salt). The format carries no integrity
check and does not record the iteration count, so both sides must agree on it.
"""

from __future__ import annotations

import os
from typing import BinaryIO

from cryptography.hazmat.primitives import hashes, padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

from ..errors import CorruptFile, WrongPassword
from .base import IO_CHUNK, Format, Progress, Secrets, read_exact

MAGIC = b"Salted__"
ITERATIONS = 600_000

_WRONG = "Wrong password, or the file is damaged. This format cannot tell which."


def _cipher(password: str, salt: bytes) -> Cipher:
    material = PBKDF2HMAC(
        algorithm=hashes.SHA256(), length=48, salt=salt, iterations=ITERATIONS
    ).derive(password.encode("utf-8"))
    return Cipher(algorithms.AES(material[:32]), modes.CBC(material[32:]))


class OpenSSLFormat(Format):
    id = "openssl"
    name = "OpenSSL · AES-256-CBC"
    extension = ".enc"
    summary = "For exchanging files with the openssl command. No tamper detection."
    details = (
        "The layout written by “openssl enc”: AES-256-CBC, key derived with "
        f"PBKDF2-SHA256 ({ITERATIONS:,} rounds). It keeps the contents secret but cannot "
        "detect modification, and a wrong password is usually but not always caught. "
        "Choose it only when the other side needs OpenSSL."
    )
    opens_with = (
        f"openssl enc -d -aes-256-cbc -pbkdf2 -iter {ITERATIONS} -md sha256 "
        "-in report.pdf.enc -out report.pdf"
    )
    authenticated = False

    def sniff(self, head: bytes) -> str | None:
        return "OpenSSL" if head.startswith(MAGIC) else None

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
        salt = os.urandom(8)
        encryptor = _cipher(secrets.require_password(), salt).encryptor()
        padder = padding.PKCS7(128).padder()
        dest.write(MAGIC + salt)
        progress.check()
        while chunk := read_exact(source, IO_CHUNK):
            dest.write(encryptor.update(padder.update(chunk)))
            progress.advance(len(chunk))
        dest.write(encryptor.update(padder.finalize()) + encryptor.finalize())

    def decrypt_stream(
        self, source: BinaryIO, dest: BinaryIO, secrets: Secrets, *, progress: Progress
    ) -> None:
        header = read_exact(source, 16)
        if len(header) != 16 or not header.startswith(MAGIC):
            raise CorruptFile("This is not an OpenSSL-encrypted file.")
        decryptor = _cipher(secrets.require_password(), header[8:]).decryptor()
        unpadder = padding.PKCS7(128).unpadder()
        progress.check()
        total = 0
        while chunk := read_exact(source, IO_CHUNK):
            total += len(chunk)
            dest.write(unpadder.update(decryptor.update(chunk)))
            progress.advance(len(chunk))
        if total == 0 or total % 16:
            raise CorruptFile("The file is incomplete or damaged.")
        try:
            dest.write(unpadder.update(decryptor.finalize()) + unpadder.finalize())
        except ValueError:
            raise WrongPassword(_WRONG) from None

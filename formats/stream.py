"""Chunked authenticated encryption (the STREAM construction, as used by age).

The plaintext is split into fixed-size chunks, each sealed with an AEAD under a nonce
made of an 11-byte big-endian chunk counter and a final-chunk flag. Reordering, dropping,
duplicating or truncating chunks all fail authentication, and memory use stays at one
chunk regardless of file size. The key must be unique per file.
"""

from __future__ import annotations

from typing import BinaryIO, Protocol

from cryptography.exceptions import InvalidTag

from ..errors import CorruptFile
from .base import Progress, read_exact

TAG_SIZE = 16


class Aead(Protocol):
    def encrypt(self, nonce: bytes, data: bytes, associated_data: bytes | None) -> bytes: ...
    def decrypt(self, nonce: bytes, data: bytes, associated_data: bytes | None) -> bytes: ...


def _nonce(counter: int, last: bool) -> bytes:
    return counter.to_bytes(11, "big") + (b"\x01" if last else b"\x00")


def seal(
    aead: Aead, source: BinaryIO, dest: BinaryIO, chunk_size: int, progress: Progress
) -> None:
    """Encrypt `source` to `dest`. Works for any AEAD, including a cascade of several."""
    counter = 0
    chunk = read_exact(source, chunk_size)
    while True:
        following = read_exact(source, chunk_size)
        last = not following
        dest.write(aead.encrypt(_nonce(counter, last), chunk, None))
        progress.advance(len(chunk))
        if last:
            return
        chunk = following
        counter += 1


def unseal(
    aead: Aead,
    source: BinaryIO,
    dest: BinaryIO,
    chunk_size: int,
    progress: Progress,
    overhead: int = TAG_SIZE,
) -> None:
    """Decrypt `source` to `dest`. `overhead` is how many bytes the AEAD adds per chunk."""
    sealed_size = chunk_size + overhead
    counter = 0
    chunk = read_exact(source, sealed_size)
    while True:
        following = read_exact(source, sealed_size)
        last = not following
        # An empty final chunk is only legal when the whole file is empty.
        if len(chunk) < overhead or (last and counter > 0 and len(chunk) == overhead):
            raise CorruptFile("The file is incomplete or damaged.")
        try:
            plain = aead.decrypt(_nonce(counter, last), chunk, None)
        except InvalidTag:
            raise CorruptFile(
                "The file is damaged or was modified after it was encrypted."
            ) from None
        dest.write(plain)
        progress.advance(len(chunk))
        if last:
            return
        chunk = following
        counter += 1

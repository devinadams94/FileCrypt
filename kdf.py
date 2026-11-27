"""Password stretching shared by .fcx files and private-key files."""

from __future__ import annotations

import unicodedata

from cryptography.hazmat.primitives.kdf.argon2 import Argon2id

from .errors import CorruptFile

# RFC 9106's second recommended parameter set.
MEMORY_KIB = 64 * 1024
ITERATIONS = 3
LANES = 4

# Ceilings for what a file may ask of us, so a hostile header cannot exhaust the machine.
_MAX_MEMORY_KIB = 2 * 1024 * 1024
_MAX_ITERATIONS = 64
_MAX_LANES = 64


def stretch(password: str, salt: bytes, memory_kib: int, iterations: int, lanes: int) -> bytes:
    """Argon2id(password, salt) -> 32 bytes. The password is NFC-normalised first, so the
    same characters typed on different keyboards or systems give the same key."""
    if (
        not 1 <= iterations <= _MAX_ITERATIONS
        or not 1 <= lanes <= _MAX_LANES
        or not 8 * lanes <= memory_kib <= _MAX_MEMORY_KIB
        or len(salt) < 8
    ):
        raise CorruptFile("The file's header is damaged (impossible key settings).")
    secret = unicodedata.normalize("NFC", password).encode("utf-8")
    return Argon2id(
        salt=salt, length=32, iterations=iterations, lanes=lanes, memory_cost=memory_kib
    ).derive(secret)

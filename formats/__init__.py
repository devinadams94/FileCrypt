"""The registry of encryption formats, in the order the format picker shows them."""

from __future__ import annotations

from pathlib import Path
from typing import NamedTuple

from . import fcx
from .age import AgeFormat
from .base import SNIFF_BYTES, Format, Progress, Secrets
from .fcx import FcxFormat
from .openssl import OpenSSLFormat
from .zipaes import ZipAesFormat

FORMATS: tuple[Format, ...] = (
    FcxFormat(fcx.AES),
    FcxFormat(fcx.CHACHA),
    FcxFormat(fcx.DOUBLE),
    AgeFormat(),
    ZipAesFormat(),
    OpenSSLFormat(),
)

DEFAULT_FORMAT = FORMATS[0]


def by_id(format_id: str) -> Format:
    for fmt in FORMATS:
        if fmt.id == format_id:
            return fmt
    raise KeyError(format_id)


class Detected(NamedTuple):
    format: Format
    label: str  # human-readable, e.g. "FileCrypt · Double · key"
    recipient: bytes | None  # fingerprint of the key the file is locked to, if any


def detect(head: bytes) -> Detected | None:
    """Identify an encrypted file from its first bytes."""
    for fmt in FORMATS:
        label = fmt.sniff(head)
        if label is not None:
            return Detected(fmt, label, fmt.recipient(head))
    return None


def detect_path(path: Path) -> Detected | None:
    try:
        with open(path, "rb") as stream:
            return detect(stream.read(SNIFF_BYTES))
    except OSError:
        return None


__all__ = [
    "DEFAULT_FORMAT",
    "FORMATS",
    "Detected",
    "Format",
    "Progress",
    "Secrets",
    "by_id",
    "detect",
    "detect_path",
]

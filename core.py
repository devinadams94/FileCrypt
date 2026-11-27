"""The two operations the app performs. Everything here is GUI-free and thread-safe."""

from __future__ import annotations

from pathlib import Path
from typing import Callable

from .errors import FileCryptError, UnsupportedFormat
from .formats import Format, Progress, Secrets, detect_path
from .keys import PrivateKey, PublicKey


def _check(source: Path) -> None:
    if not source.is_file():
        raise FileCryptError("The file no longer exists or is not a regular file.")


def encrypt_file(
    source: Path,
    out_dir: Path,
    fmt: Format,
    password: str = "",
    progress: Progress | None = None,
    *,
    recipient: PublicKey | None = None,
) -> Path:
    """Encrypt `source` into `out_dir` and return the new file. Never overwrites.

    Lock it with `password`, or - for formats with `supports_keys` - to `recipient`,
    in which case only the holder of that key pair can decrypt it.
    """
    _check(source)
    if recipient is not None and not fmt.supports_keys:
        raise FileCryptError(f"{fmt.name} files can only be locked with a password.")
    if recipient is None and not password:
        raise FileCryptError("Enter a password.")
    secrets = Secrets(password=password, recipient=recipient)
    return fmt.encrypt_path(source, out_dir, secrets, progress or Progress())


def decrypt_file(
    source: Path,
    out_dir: Path,
    password: str = "",
    progress: Progress | None = None,
    *,
    find_private_key: Callable[[bytes], PrivateKey] | None = None,
) -> list[Path]:
    """Decrypt `source` (format auto-detected) into `out_dir`; return what was created.

    `find_private_key(fingerprint)` supplies the unlocked key for files locked to one.
    """
    _check(source)
    found = detect_path(source)
    if found is None:
        raise UnsupportedFormat("This file is not in a format FileCrypt can decrypt.")
    secrets = Secrets(password=password, find_private_key=find_private_key)
    return found.format.decrypt_path(source, out_dir, secrets, progress or Progress())

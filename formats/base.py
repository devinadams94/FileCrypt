"""Plumbing shared by every format: progress, safe output files, the Format interface."""

from __future__ import annotations

import os
import tempfile
from abc import ABC, abstractmethod
from contextlib import contextmanager, suppress
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, BinaryIO, Callable, Iterator

from ..errors import Cancelled, FileCryptError

if TYPE_CHECKING:
    from ..keys import PrivateKey, PublicKey

IO_CHUNK = 1 << 20
SNIFF_BYTES = 64

_UMASK = os.umask(0)
os.umask(_UMASK)


@dataclass(frozen=True)
class Secrets:
    """What the user supplies to lock or unlock a file."""

    password: str = ""
    # Encrypting: lock to this key instead of a password (formats with supports_keys).
    recipient: PublicKey | None = None
    # Decrypting: returns the unlocked private key for a fingerprint, or raises
    # FileCryptError explaining why it cannot (not in the keyring, wrong key password).
    find_private_key: Callable[[bytes], PrivateKey] | None = None

    def require_password(self) -> str:
        if not self.password:
            raise FileCryptError("Enter a password.")
        return self.password


class Progress:
    """Counts work done on one file and is the single place cancellation is checked."""

    def __init__(
        self,
        callback: Callable[[int, int], None] | None = None,
        cancelled: Callable[[], bool] | None = None,
    ) -> None:
        self._callback = callback
        self._cancelled = cancelled
        self.total = 0
        self.done = 0

    def start(self, total: int) -> None:
        self.total = total
        self.done = 0
        self.check()

    def check(self) -> None:
        if self._cancelled is not None and self._cancelled():
            raise Cancelled()

    def advance(self, amount: int) -> None:
        self.check()
        self.done += amount
        if self._callback is not None:
            self._callback(self.done, self.total)


def read_exact(stream: BinaryIO, size: int) -> bytes:
    """Read `size` bytes; the result is shorter only at end of file."""
    data = stream.read(size)
    if len(data) == size or not data:
        return data
    parts = [data]
    have = len(data)
    while have < size:
        more = stream.read(size - have)
        if not more:
            break
        parts.append(more)
        have += len(more)
    return b"".join(parts)


def unique_path(directory: Path, name: str, tail: str = "") -> Path:
    """`directory/name+tail`, or `stem (1).ext+tail`, ... - whichever does not exist yet."""
    candidate = directory / (name + tail)
    if not os.path.lexists(candidate):
        return candidate
    stem, suffix = os.path.splitext(name)
    counter = 1
    while True:
        candidate = directory / f"{stem} ({counter}){suffix}{tail}"
        if not os.path.lexists(candidate):
            return candidate
        counter += 1


def commit_file(tmp: str, directory: Path, name: str, tail: str = "") -> Path:
    """Give a finished temp file its final name without ever replacing an existing file."""
    while True:
        final = unique_path(directory, name, tail)
        try:
            os.link(tmp, final)
        except FileExistsError:
            continue
        except OSError:
            # Filesystem without hard links (FAT/exFAT, some network shares).
            os.replace(tmp, final)
            return final
        os.unlink(tmp)
        return final


class Output:
    """Handle yielded by `atomic_output`; `path` is set once the file is committed."""

    def __init__(self, stream: BinaryIO) -> None:
        self.stream = stream
        self.path: Path | None = None


@contextmanager
def atomic_output(
    directory: Path, name: str, tail: str = "", *, private: bool
) -> Iterator[Output]:
    """Write to a hidden temp file; rename into place on success, delete on any failure.

    A half-written or wrong-password result is therefore never left behind under a real
    name. `private` keeps the file owner-only (decrypted data); otherwise it gets the
    normal permissions for new files.
    """
    directory.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=directory, prefix=".filecrypt-", suffix=".part")
    stream = os.fdopen(fd, "w+b")
    output = Output(stream)
    try:
        yield output
        stream.flush()
        os.fsync(stream.fileno())
        if not private:
            os.chmod(tmp, 0o666 & ~_UMASK)
        stream.close()
        output.path = commit_file(tmp, directory, name, tail)
    except BaseException:
        stream.close()
        with suppress(OSError):
            os.unlink(tmp)
        raise


class Format(ABC):
    """One way of encrypting a file with a password."""

    id: str
    name: str  # label in the format picker
    extension: str  # appended to the file name, e.g. ".age"
    summary: str  # one line: what it is good for
    details: str  # a few sentences: what it protects and what it does not
    opens_with: str = ""  # how to decrypt it without this app
    authenticated: bool = True  # detects tampering and wrong passwords reliably
    supports_keys: bool = False  # can be locked to a key pair instead of a password

    @abstractmethod
    def sniff(self, head: bytes) -> str | None:
        """Describe the file if its first bytes belong to this format, else None."""

    def recipient(self, head: bytes) -> bytes | None:
        """Fingerprint of the key the file is locked to, if it is locked to one."""
        return None

    @abstractmethod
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
    ) -> None: ...

    @abstractmethod
    def decrypt_stream(
        self, source: BinaryIO, dest: BinaryIO, secrets: Secrets, *, progress: Progress
    ) -> None: ...

    def decrypted_name(self, source_name: str) -> str:
        if source_name.lower().endswith(self.extension) and len(source_name) > len(
            self.extension
        ):
            return source_name[: -len(self.extension)]
        return source_name + ".decrypted"

    def encrypt_path(
        self, source: Path, out_dir: Path, secrets: Secrets, progress: Progress
    ) -> Path:
        stat = source.stat()
        progress.start(stat.st_size)
        with open(source, "rb") as fin, atomic_output(
            out_dir, source.name, self.extension, private=False
        ) as out:
            self.encrypt_stream(
                fin,
                out.stream,
                secrets,
                name=source.name,
                size=stat.st_size,
                mtime=stat.st_mtime,
                progress=progress,
            )
        assert out.path is not None
        return out.path

    def decrypt_path(
        self, source: Path, out_dir: Path, secrets: Secrets, progress: Progress
    ) -> list[Path]:
        progress.start(source.stat().st_size)
        with open(source, "rb") as fin, atomic_output(
            out_dir, self.decrypted_name(source.name), private=True
        ) as out:
            self.decrypt_stream(fin, out.stream, secrets, progress=progress)
        assert out.path is not None
        return [out.path]

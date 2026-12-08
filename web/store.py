"""Finished results waiting to be downloaded, and the scratch space jobs run in.

Each job gets its own directory under a private root. A finished job leaves exactly one
file there, reachable only through an unguessable token that works once. Whatever is
not collected is deleted when its time is up, and everything goes when the server stops.
"""

from __future__ import annotations

import os
import secrets
import shutil
import tempfile
import threading
import time
from dataclasses import dataclass
from pathlib import Path

# A claimed result may still be streaming to a slow client; give it this long before
# the sweep removes its files regardless.
_DRAIN_SECONDS = 3600.0


@dataclass
class Result:
    directory: Path  # the job's scratch directory; removed with the result
    path: Path
    name: str
    size: int
    expires: float


class StoreFull(Exception):
    pass


class Store:
    def __init__(self, root: Path | None, ttl: float, max_bytes: int) -> None:
        self.ttl = ttl
        self.max_bytes = max_bytes
        self._owns_root = root is None
        if root is None:
            self.root = Path(tempfile.mkdtemp(prefix="filecrypt-web-"))  # created 0700
        else:
            self.root = Path(root)
            self.root.mkdir(parents=True, exist_ok=True, mode=0o700)
        self._lock = threading.Lock()
        self._waiting: dict[str, Result] = {}
        self._draining: list[Result] = []
        self._reserved = 0

    @property
    def pending_bytes(self) -> int:
        with self._lock:
            return self._reserved + sum(result.size for result in self._waiting.values())

    def reserve(self, size: int) -> None:
        """Set aside room for a job's output before it starts, or raise StoreFull."""
        with self._lock:
            used = self._reserved + sum(result.size for result in self._waiting.values())
            if used + size > self.max_bytes:
                raise StoreFull()
            self._reserved += size

    def release(self, size: int) -> None:
        with self._lock:
            self._reserved = max(0, self._reserved - size)

    def new_job(self) -> Path:
        return Path(tempfile.mkdtemp(dir=self.root, prefix="job-"))  # created 0700

    def add(self, directory: Path, path: Path) -> tuple[str, Result]:
        """Offer `path` for download. Returns the one-time token and the result."""
        token = secrets.token_urlsafe(32)
        result = Result(directory, path, path.name, path.stat().st_size, time.monotonic() + self.ttl)
        with self._lock:
            self._waiting[token] = result
        return token, result

    def claim(self, token: object) -> Result | None:
        """Take a result out of the store: its token stops working immediately."""
        if not isinstance(token, str):
            return None
        with self._lock:
            result = self._waiting.pop(token, None)
            if result is None:
                return None
            if result.expires <= time.monotonic():
                self._draining.append(result)
                result.expires = 0.0
                return None
            result.expires = time.monotonic() + _DRAIN_SECONDS
            self._draining.append(result)
            return result

    def discard(self, result: Result) -> None:
        """Delete a result's files (after it was sent, or because it was abandoned)."""
        with self._lock:
            if result in self._draining:
                self._draining.remove(result)
        shutil.rmtree(result.directory, ignore_errors=True)

    def sweep(self) -> None:
        now = time.monotonic()
        with self._lock:
            expired = [token for token, result in self._waiting.items() if result.expires <= now]
            gone = [self._waiting.pop(token) for token in expired]
            gone += [result for result in self._draining if result.expires <= now]
            self._draining = [result for result in self._draining if result.expires > now]
        for result in gone:
            shutil.rmtree(result.directory, ignore_errors=True)

    def close(self) -> None:
        with self._lock:
            self._waiting.clear()
            self._draining.clear()
        if self._owns_root:
            shutil.rmtree(self.root, ignore_errors=True)
        else:
            for entry in os.scandir(self.root):
                if entry.is_dir(follow_symlinks=False) and entry.name.startswith("job-"):
                    shutil.rmtree(entry.path, ignore_errors=True)

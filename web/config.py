"""Server settings. The defaults suit one person running it on their own machine."""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

MIB = 1024 * 1024
GIB = 1024 * MIB


def _default_jobs() -> int:
    return max(1, min(4, os.cpu_count() or 2))


@dataclass(frozen=True)
class Settings:
    # Largest file accepted for encryption or decryption.
    max_upload_bytes: int = 1 * GIB
    # Largest result one job may write. Only decryption can exceed its input (a ZIP
    # that expands), so this is what stops a decompression bomb filling the disk.
    max_output_bytes: int = 4 * GIB
    # Results waiting to be downloaded, in total. New jobs are refused beyond this.
    max_pending_bytes: int = 8 * GIB
    # Seconds a result waits to be downloaded before it is deleted.
    result_ttl: float = 600.0
    # Encrypt/decrypt jobs running at once. A password job needs 64 MiB for Argon2id,
    # so this also bounds memory.
    max_jobs: int = field(default_factory=_default_jobs)
    # The sealed channel: session lifetime and how many may exist.
    session_ttl: float = 3600.0
    max_sessions: int = 10_000
    # Refuse requests that did not arrive over TLS. `loopback_exempt` lets a browser on
    # this machine use plain http://localhost; it must be off behind a reverse proxy,
    # where every request appears to come from the proxy's own (loopback) address.
    require_tls: bool = True
    loopback_exempt: bool = True
    # Host names this server answers to; empty means any. Stops DNS-rebinding attacks
    # on a server meant only for localhost.
    allowed_hosts: tuple[str, ...] = ()
    # Where uploads and results are kept while a job runs. Default: a private temp dir.
    work_dir: Path | None = None

    def __post_init__(self) -> None:
        for name in ("max_upload_bytes", "max_output_bytes", "max_pending_bytes", "max_jobs"):
            if getattr(self, name) < 1:
                raise ValueError(f"{name} must be positive")


def parse_size(text: str) -> int:
    """'500M', '2G', '1048576' -> bytes."""
    text = text.strip().upper().removesuffix("B").removesuffix("I")
    units = {"K": 1024, "M": MIB, "G": GIB}
    try:
        if text and text[-1] in units:
            return int(float(text[:-1]) * units[text[-1]])
        return int(text)
    except ValueError:
        raise ValueError(f"not a size: {text!r} (use a number of bytes, or e.g. 500M, 2G)") from None

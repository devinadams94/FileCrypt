"""Runs a batch of encrypt/decrypt operations off the GUI thread."""

from __future__ import annotations

import threading
import time
import traceback
from dataclasses import dataclass
from pathlib import Path

from PySide6.QtCore import QFile, QThread, Signal

from ..core import decrypt_file, encrypt_file
from ..errors import Cancelled, FileCryptError
from ..formats import Format, Progress
from ..keys import Keyring, PrivateKey, PublicKey, short_id

ENCRYPT = "encrypt"
DECRYPT = "decrypt"

# Row states shared with the window.
PENDING, WORKING, DONE, FAILED, CANCELLED = "pending", "working", "done", "failed", "cancelled"


@dataclass
class JobItem:
    index: int  # row in the window's list
    path: Path
    out_dir: Path
    size: int


@dataclass
class Job:
    mode: str
    fmt: Format | None  # None when decrypting: the format is detected per file
    password: str  # when decrypting, also tried as the password of the user's own keys
    items: list[JobItem]
    trash_originals: bool
    recipient: PublicKey | None = None  # encrypting: lock to this key, not the password
    keyring: Keyring | None = None  # decrypting: where private keys are looked up


class CryptoThread(QThread):
    item_started = Signal(int)
    item_progress = Signal(int, float)
    overall_progress = Signal(float)
    # index, state, message, list of created paths
    item_finished = Signal(int, str, str, object)

    def __init__(self, job: Job, parent=None) -> None:
        super().__init__(parent)
        self._job = job
        self._cancel = threading.Event()
        # Unlocking a key costs a full password stretch, so do it once per key per run.
        self._unlocked: dict[bytes, PrivateKey | FileCryptError] = {}

    def cancel(self) -> None:
        self._cancel.set()

    def run(self) -> None:
        job = self._job
        total_bytes = sum(item.size for item in job.items)
        bytes_before = 0
        try:
            for position, item in enumerate(job.items):
                if self._cancel.is_set():
                    self.item_finished.emit(item.index, CANCELLED, "", [])
                    continue
                self.item_started.emit(item.index)
                state, message, outputs = self._process(item, position, bytes_before, total_bytes)
                self.item_finished.emit(item.index, state, message, outputs)
                bytes_before += item.size
        finally:
            job.password = ""
            self._unlocked.clear()

    def _find_private_key(self, fingerprint: bytes) -> PrivateKey:
        result = self._unlocked.get(fingerprint)
        if result is None:
            entry = self._job.keyring.find(fingerprint) if self._job.keyring else None
            try:
                if entry is None or entry.locked is None:
                    raise FileCryptError(
                        f"The private key for this file ({short_id(fingerprint)}) is not in your keys."
                    )
                result = entry.locked.unlock(self._job.password)
            except FileCryptError as error:
                result = error
            self._unlocked[fingerprint] = result
        if isinstance(result, FileCryptError):
            raise result
        return result

    def _process(
        self, item: JobItem, position: int, bytes_before: int, total_bytes: int
    ) -> tuple[str, str, list[Path]]:
        job = self._job
        last_emit = 0.0

        def on_progress(done: int, total: int) -> None:
            nonlocal last_emit
            now = time.monotonic()
            if done < total and now - last_emit < 0.05:
                return
            last_emit = now
            fraction = min(done / total, 1.0) if total else 1.0
            self.item_progress.emit(item.index, fraction)
            if total_bytes:
                self.overall_progress.emit((bytes_before + fraction * item.size) / total_bytes)
            else:
                self.overall_progress.emit((position + fraction) / len(job.items))

        progress = Progress(on_progress, self._cancel.is_set)
        try:
            if job.mode == ENCRYPT:
                assert job.fmt is not None
                outputs = [
                    encrypt_file(
                        item.path, item.out_dir, job.fmt, job.password, progress,
                        recipient=job.recipient,
                    )
                ]
            else:
                outputs = decrypt_file(
                    item.path, item.out_dir, job.password, progress,
                    find_private_key=self._find_private_key,
                )
        except Cancelled:
            return CANCELLED, "", []
        except FileCryptError as error:
            return FAILED, str(error), []
        except MemoryError:
            return FAILED, "Not enough free memory to process this file.", []
        except OSError as error:
            return FAILED, f"{error.strerror or error}.", []
        except Exception as error:  # a bug: report it rather than freezing the batch
            traceback.print_exc()
            return FAILED, f"Unexpected error: {error}", []

        message = ""
        if job.trash_originals and not QFile.moveToTrash(str(item.path)):
            message = "the original could not be moved to the Trash"
        return DONE, message, outputs

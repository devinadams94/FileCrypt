"""Password-protected ZIP archives using WinZip AES-256 (AE-2).

Opens in 7-Zip, WinZip, Keka, The Unarchiver, bsdtar and most other archivers. ZIP
only encrypts file contents: names, sizes and dates remain readable by anyone.
"""

from __future__ import annotations

import os
import shutil
import tempfile
import time
import zipfile
import zlib
from contextlib import contextmanager
from pathlib import Path, PurePosixPath
from typing import BinaryIO, Iterator

import pyzipper

from ..errors import CorruptFile, FileCryptError, UnsupportedFormat, WrongPassword
from .base import IO_CHUNK, Format, Progress, Secrets, atomic_output, read_exact, unique_path

_LOCAL_HEADER = b"PK\x03\x04"
_EMPTY_ARCHIVE = b"PK\x05\x06"
_ENCRYPTED = 0x1
_METHOD_AES = 99


def _safe_parts(member_name: str) -> tuple[str, ...]:
    """Split an archive member name into path parts that cannot escape the output folder."""
    parts = [p for p in PurePosixPath(member_name.replace("\\", "/")).parts if p not in ("/", ".")]
    if not parts or any(p == ".." or "\x00" in p or ":" in p for p in parts):
        raise CorruptFile(f"The archive contains an unsafe file name: {member_name!r}")
    return tuple(parts)


@contextmanager
def _translate_errors() -> Iterator[None]:
    try:
        yield
    except FileCryptError:
        raise
    except RuntimeError as error:
        if "password" in str(error).lower():
            raise WrongPassword("Wrong password.") from None
        raise CorruptFile("The archive is damaged.") from None
    except NotImplementedError:
        raise UnsupportedFormat(
            "The archive uses a compression or encryption method that is not supported."
        ) from None
    except (zipfile.BadZipFile, pyzipper.BadZipFile, zlib.error, EOFError):
        raise CorruptFile("The archive is damaged or was modified.") from None


class ZipAesFormat(Format):
    id = "zip-aes"
    name = "ZIP · AES-256"
    extension = ".zip"
    summary = "Opens almost anywhere (7-Zip, WinZip, Keka). File names stay visible."
    details = (
        "A standard ZIP archive with WinZip AES-256 encryption. The contents are "
        "encrypted and checked for modification, but the file's name, size and date are "
        "not hidden, and ZIP stretches passwords only weakly — use a long passphrase. "
        "The built-in Windows and macOS extractors may not open AES ZIPs; 7-Zip and Keka do."
    )
    opens_with = "7z x report.pdf.zip"

    def sniff(self, head: bytes) -> str | None:
        if head.startswith(_EMPTY_ARCHIVE):
            return "ZIP archive"
        if not head.startswith(_LOCAL_HEADER) or len(head) < 10:
            return None
        flags = int.from_bytes(head[6:8], "little")
        method = int.from_bytes(head[8:10], "little")
        if not flags & _ENCRYPTED:
            return "ZIP archive"
        return "ZIP (AES)" if method == _METHOD_AES else "ZIP (legacy encryption)"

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
        stamp = time.localtime(mtime)[:6]
        if stamp[0] < 1980:  # ZIP timestamps start in 1980
            stamp = (1980, 1, 1, 0, 0, 0)
        with pyzipper.AESZipFile(
            dest, "w", compression=pyzipper.ZIP_DEFLATED, encryption=pyzipper.WZ_AES
        ) as archive:
            archive.setpassword(secrets.require_password().encode("utf-8"))
            archive.setencryption(pyzipper.WZ_AES, nbits=256)
            info = archive.zipinfo_cls(name, date_time=stamp)
            info.compress_type = pyzipper.ZIP_DEFLATED
            info.external_attr = 0o644 << 16
            with archive.open(info, "w", force_zip64=size > 1 << 30) as member:
                while chunk := read_exact(source, IO_CHUNK):
                    member.write(chunk)
                    progress.advance(len(chunk))

    def decrypt_stream(
        self, source: BinaryIO, dest: BinaryIO, secrets: Secrets, *, progress: Progress
    ) -> None:
        raise NotImplementedError("ZIP archives are extracted with decrypt_path")

    def decrypt_path(
        self, source: Path, out_dir: Path, secrets: Secrets, progress: Progress
    ) -> list[Path]:
        with _translate_errors(), pyzipper.AESZipFile(source) as archive:
            members = archive.infolist()
            files = [m for m in members if not m.is_dir()]
            if not any(m.flag_bits & _ENCRYPTED for m in files):
                raise UnsupportedFormat(
                    "This ZIP archive is not password-protected, so there is nothing to decrypt."
                )
            archive.setpassword(secrets.require_password().encode("utf-8"))
            progress.start(sum(m.file_size for m in files))

            if len(files) == 1:
                name = _safe_parts(files[0].filename)[-1]
                with atomic_output(out_dir, name, private=True) as out:
                    self._extract(archive, files[0], out.stream, progress)
                assert out.path is not None
                return [out.path]

            # Several entries: unpack into a folder named after the archive.
            out_dir.mkdir(parents=True, exist_ok=True)
            staging = Path(tempfile.mkdtemp(dir=out_dir, prefix=".filecrypt-", suffix=".part"))
            try:
                for member in members:
                    target = staging.joinpath(*_safe_parts(member.filename))
                    if member.is_dir():
                        target.mkdir(parents=True, exist_ok=True)
                        continue
                    target.parent.mkdir(parents=True, exist_ok=True)
                    with open(target, "xb") as stream:
                        self._extract(archive, member, stream, progress)
                while True:
                    final = unique_path(out_dir, self.decrypted_name(source.name))
                    try:
                        os.rename(staging, final)
                        return [final]
                    except OSError:
                        if not os.path.lexists(final):
                            raise
            except BaseException:
                shutil.rmtree(staging, ignore_errors=True)
                raise

    @staticmethod
    def _extract(
        archive: pyzipper.AESZipFile, member: zipfile.ZipInfo, dest: BinaryIO, progress: Progress
    ) -> None:
        with archive.open(member) as stream:
            while chunk := stream.read(IO_CHUNK):
                dest.write(chunk)
                progress.advance(len(chunk))

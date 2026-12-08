"""The FastAPI application: the browser interface and the API behind it.

    GET  /                        the interface
    GET  /api/info                formats, key kinds, limits
    POST /api/channel             open a sealed channel (see channel.py)
    POST /api/passphrases         a new random passphrase, sealed
    POST /api/passwords/strength  how guessable a (sealed) password is
    POST /api/keys                a new key pair; the private half comes back sealed
    POST /api/detect              identify an encrypted file from its first bytes
    POST /api/encrypt             upload a file, get a one-time download token
    POST /api/decrypt             the same, the other way (a key file arrives sealed)
    POST /api/download            collect a result; its token then stops working

Rules this module enforces, because the server handles other people's secrets:

- No secret crosses the wire outside the sealed channel. Passwords arrive sealed;
  generated passphrases and private keys leave sealed. The only way to encrypt without
  a channel is to a public key, which involves no secret at all.
- Nothing is kept. No accounts, no keys, no passwords; a result waits for one download
  and is deleted, collected or not.
- A decrypted result is offered only after the whole file has been verified, never
  streamed out as it is produced.
- Requests must arrive over TLS unless they come from this machine, and every size,
  count and duration an outsider controls has a limit.
"""

from __future__ import annotations

import asyncio
import contextlib
import functools
import ipaddress
import logging
import os
import shutil
import zipfile
from importlib import metadata
from pathlib import Path
from typing import Annotated, Any, AsyncIterator, BinaryIO, Callable

import anyio
import anyio.to_thread
from fastapi import APIRouter, FastAPI, File, Form, Request, UploadFile
from fastapi.exceptions import RequestValidationError
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field
from starlette.background import BackgroundTask
from starlette.datastructures import Headers, MutableHeaders
from starlette.exceptions import HTTPException
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from .. import keys, password as passwords
from ..core import decrypt_file, encrypt_file
from ..errors import CorruptFile, FileCryptError, UnsupportedFormat, WrongPassword
from ..formats import FORMATS, Progress, by_id, detect, detect_path
from ..formats.base import IO_CHUNK, SNIFF_BYTES
from .channel import VERSION as CHANNEL_VERSION
from .channel import ChannelError, Session, Sessions, unb64
from .config import MIB, Settings
from .store import Result, Store, StoreFull

logger = logging.getLogger("filecrypt.web")

STATIC = Path(__file__).parent / "static"

MAX_PASSWORD_CHARS = 1024
# Room in an upload request for everything that is not the file: the multipart framing,
# the sealed password, and a key file (the legacy Classic McEliece one is about 1.4 MB).
_UPLOAD_OVERHEAD = 4 * MIB
_SMALL_BODY = 64 * 1024
_UPLOAD_PATHS = ("/api/encrypt", "/api/decrypt")
# An archive's table of contents is read into memory whole, so cap it: this allows
# tens of thousands of entries, far beyond anything this app would have created.
_MAX_ZIP_DIRECTORY = 8 * MIB
_MAX_ZIP_ENTRIES = 20_000
# A sealed key file as uploaded: base64 of (nonce + key file + tag).
_MAX_SEALED_KEY = _UPLOAD_OVERHEAD - 64 * 1024
# Multipart requests carry at most the file, a key, and three short fields.
_FORM_LIMITS = {"max_files": 2, "max_fields": 4, "max_part_size": 16 * 1024}

_CSP = (
    "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
    "connect-src 'self'; form-action 'none'; base-uri 'none'; frame-ancestors 'none'"
)
_HEADERS = {
    "Content-Security-Policy": _CSP,
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Cross-Origin-Resource-Policy": "same-origin",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=(), payment=()",
}


# --- errors -----------------------------------------------------------------------------


class ApiError(Exception):
    """A refusal with a stable `code` for programs and a sentence for people."""

    def __init__(self, status: int, code: str, message: str) -> None:
        super().__init__(message)
        self.status = status
        self.code = code
        self.message = message


class BodyTooLarge(HTTPException):
    # An HTTPException so that FastAPI lets it through while it is parsing the body.
    def __init__(self) -> None:
        super().__init__(413, "The upload is larger than this server accepts.")


class OutputTooLarge(FileCryptError):
    def __init__(self) -> None:
        super().__init__("The decrypted result is larger than this server allows.")


def _error(status: int, code: str, message: str) -> JSONResponse:
    return JSONResponse({"error": {"code": code, "message": message}}, status_code=status)


_HTTP_CODES = {
    400: "bad_request",
    404: "not_found",
    405: "method_not_allowed",
    413: "too_large",
    415: "unsupported_media_type",
}


async def _on_api_error(request: Request, error: ApiError) -> JSONResponse:
    return _error(error.status, error.code, error.message)


async def _on_filecrypt_error(request: Request, error: FileCryptError) -> JSONResponse:
    if isinstance(error, WrongPassword):
        return _error(400, "wrong_password", str(error))
    if isinstance(error, CorruptFile):
        return _error(422, "corrupt_file", str(error))
    if isinstance(error, UnsupportedFormat):
        return _error(415, "unsupported_format", str(error))
    if isinstance(error, OutputTooLarge):
        return _error(413, "output_too_large", str(error))
    return _error(400, "rejected", str(error))


async def _on_channel_error(request: Request, error: ChannelError) -> JSONResponse:
    return _error(400, "bad_seal", "A sealed value could not be opened. Reload the page and try again.")


async def _on_invalid(request: Request, error: RequestValidationError) -> JSONResponse:
    # Name the fields, never echo their values: they may be secrets.
    problems = "; ".join(
        f"{'.'.join(str(part) for part in item.get('loc', ())[1:]) or 'body'}: {item.get('msg', 'invalid')}"
        for item in error.errors()[:5]
    )
    return _error(422, "invalid_request", f"The request is not valid ({problems}).")


async def _on_http_error(request: Request, error: HTTPException) -> JSONResponse:
    code = _HTTP_CODES.get(error.status_code, "error")
    return _error(error.status_code, code, str(error.detail))


async def _on_crash(request: Request, error: Exception) -> JSONResponse:
    logger.exception("unexpected error in %s %s", request.method, request.url.path)
    return _error(500, "internal_error", "Something went wrong on the server.")


# --- the gate: what every request passes before it reaches a route --------------------------


def _is_loopback(client: object) -> bool:
    try:
        address = ipaddress.ip_address(client[0])  # type: ignore[index]
    except (TypeError, ValueError, IndexError):
        return False
    mapped = getattr(address, "ipv4_mapped", None)
    return (mapped or address).is_loopback


def _host_name(header: str) -> str:
    """The host part of a Host header: 'Example.com:8443' -> 'example.com'."""
    host = header.strip().lower()
    if host.startswith("["):  # an IPv6 literal, '[::1]:8000'
        return host.partition("]")[0] + "]"
    return host.rpartition(":")[0] if ":" in host else host


class Gate:
    """TLS-only, known hosts, same-site, bounded bodies, security headers."""

    def __init__(self, app: ASGIApp, settings: Settings) -> None:
        self.app = app
        self.settings = settings
        self.hosts = {host.lower() for host in settings.allowed_hosts}

    def _limit(self, path: str) -> int:
        if path in _UPLOAD_PATHS:
            return self.settings.max_upload_bytes + _UPLOAD_OVERHEAD
        return _SMALL_BODY

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        settings = self.settings
        path: str = scope["path"]
        headers = Headers(scope=scope)
        secure = scope.get("scheme") == "https"
        is_api = path.startswith("/api/")

        async def send_with_headers(message: Message) -> None:
            if message["type"] == "http.response.start":
                message.setdefault("headers", [])
                out = MutableHeaders(scope=message)
                for name, value in _HEADERS.items():
                    out[name] = value
                # Nothing from the API may be written to a browser or proxy cache.
                out["Cache-Control"] = "no-store" if is_api else "no-cache"
                if secure:
                    out["Strict-Transport-Security"] = "max-age=31536000"
            await send(message)

        async def refuse(status: int, code: str, message: str) -> None:
            await _error(status, code, message)(scope, receive, send_with_headers)

        if settings.require_tls and not secure:
            if not (settings.loopback_exempt and _is_loopback(scope.get("client"))):
                await refuse(
                    403,
                    "tls_required",
                    "This server only accepts connections over HTTPS.",
                )
                return
        if self.hosts and _host_name(headers.get("host", "")) not in self.hosts:
            await refuse(400, "unknown_host", "This server does not answer to that host name.")
            return
        if is_api:
            # Browsers say where a request came from. Another website has no business
            # driving this API through a visitor's browser, even though it could not
            # read the answers.
            if headers.get("sec-fetch-site", "same-origin") not in ("same-origin", "none"):
                await refuse(403, "cross_site", "Requests from other websites are not accepted.")
                return
            limit = self._limit(path)
            declared = headers.get("content-length")
            if declared is not None:
                if not declared.isdecimal():
                    await refuse(400, "bad_request", "Invalid Content-Length.")
                    return
                if int(declared) > limit:
                    await refuse(413, "too_large", BodyTooLarge().detail)
                    return
            received = 0

            async def limited_receive() -> Message:
                nonlocal received
                message = await receive()
                if message["type"] == "http.request":
                    received += len(message.get("body", b""))
                    if received > limit:
                        raise BodyTooLarge()
                return message

            await self.app(scope, limited_receive, send_with_headers)
            return
        await self.app(scope, receive, send_with_headers)


# --- request bodies ---------------------------------------------------------------------


class Hello(BaseModel):
    x25519: str = Field(max_length=64)
    ml_kem_1024: str = Field(max_length=2200)


class SessionRef(BaseModel):
    session: str = Field(max_length=64)


class SealedPassword(SessionRef):
    password: str = Field(max_length=8192)


class NewKey(SessionRef):
    name: str = Field(max_length=200)
    kind: str = Field(max_length=32)
    password: str = Field(max_length=8192)


class Head(BaseModel):
    head: str = Field(max_length=4096)


class Claim(BaseModel):
    token: str = Field(max_length=128)


# --- helpers ----------------------------------------------------------------------------


class State:
    """What the routes share. One per application."""

    def __init__(self, settings: Settings) -> None:
        self.settings = settings
        self.sessions = Sessions(settings.session_ttl, settings.max_sessions)
        self.store = Store(settings.work_dir, settings.result_ttl, settings.max_pending_bytes)
        self.jobs = anyio.CapacityLimiter(settings.max_jobs)


def _state(request: Request) -> State:
    return request.app.state.filecrypt


def _session(request: Request, session_id: str | None) -> Session:
    session = _state(request).sessions.get(session_id)
    if session is None:
        raise ApiError(
            400,
            "session_expired",
            "The secure session has expired. Reload the page and try again.",
        )
    return session


def _open_password(session: Session, sealed: str) -> str:
    try:
        text = session.open("password", sealed).decode("utf-8")
    except UnicodeDecodeError:
        raise ChannelError("password is not text") from None
    if not text:
        raise ApiError(400, "rejected", "Enter a password.")
    if len(text) > MAX_PASSWORD_CHARS:
        raise ApiError(400, "rejected", f"Passwords can be at most {MAX_PASSWORD_CHARS} characters.")
    return text


def safe_name(name: str | None, fallback: str = "file") -> str:
    """A client-supplied file name reduced to one harmless path component."""
    name = (name or "").replace("\\", "/").rsplit("/", 1)[-1]
    name = "".join(c for c in name if c.isprintable() and c not in '<>:"|?*').strip()
    if not name.strip(". "):
        return fallback
    stem, suffix = os.path.splitext(name)
    suffix = suffix[:32]
    while len((stem + suffix).encode("utf-8")) > 200 and stem:
        stem = stem[:-1]
    return (stem + suffix) or fallback


async def _read_key(upload: UploadFile) -> keys.PublicKey | keys.LockedKey:
    data = await upload.read(keys.MAX_KEY_FILE + 1)
    if len(data) > keys.MAX_KEY_FILE:
        raise CorruptFile("This is not a valid FileCrypt key file.")
    try:
        return keys.parse(data.decode("utf-8"))
    except UnicodeDecodeError:
        raise CorruptFile("This is not a valid FileCrypt key file.") from None


def _describe_key(public: keys.PublicKey) -> dict[str, str]:
    return {
        "name": public.name,
        "kind": public.kind.id,
        "kind_label": public.kind.label,
        "algorithms": public.kind.algorithms,
        "fingerprint": public.fingerprint.hex(),
        "short_id": public.short_id,
    }


def _describe_result(token: str, result: Result, ttl: float) -> dict[str, object]:
    return {"name": result.name, "size": result.size, "token": token, "expires_in": int(ttl)}


async def _in_job(request: Request, work: Callable[[], Any]) -> Any:
    """Run CPU- and memory-heavy work off the event loop, a few at a time."""
    return await anyio.to_thread.run_sync(work, limiter=_state(request).jobs)


# --- the jobs (plain functions; they run in worker threads) -----------------------------


def _save_upload(source: BinaryIO, directory: Path, name: str) -> Path:
    directory.mkdir(mode=0o700)
    path = directory / name
    with open(path, "xb") as dest:
        shutil.copyfileobj(source, dest, IO_CHUNK)
    return path


def _progress(limit: int) -> Progress:
    def watch(done: int, total: int) -> None:
        if done > limit:
            raise OutputTooLarge()

    return Progress(watch)


def check_zip(path: Path) -> None:
    """Refuse archives whose table of contents alone would exhaust memory."""
    with open(path, "rb") as stream:
        try:
            end = zipfile._EndRecData(stream)  # type: ignore[attr-defined]
        except OSError:
            end = None
    if end is None:
        return  # not a readable archive: decryption reports that properly
    size = end[zipfile._ECD_SIZE]  # type: ignore[attr-defined]
    entries = end[zipfile._ECD_ENTRIES_TOTAL]  # type: ignore[attr-defined]
    if size > _MAX_ZIP_DIRECTORY or entries > _MAX_ZIP_ENTRIES:
        raise FileCryptError(
            "This archive has too many entries to decrypt on the server. "
            "Use the FileCrypt desktop app for it."
        )


def _pack_folder(folder: Path) -> Path:
    """Several decrypted files become one plain ZIP, so there is one thing to download."""
    archive = folder.with_name(f"{folder.name} (decrypted).zip")
    with zipfile.ZipFile(archive, "x", zipfile.ZIP_DEFLATED, compresslevel=1) as out:
        for path in sorted(folder.rglob("*")):
            if path.is_file() and not path.is_symlink():
                out.write(path, path.relative_to(folder).as_posix())
    shutil.rmtree(folder)
    return archive


def _run(
    state: State, upload: BinaryIO, name: str, size: int, work: Callable[[Path, Path], Path]
) -> tuple[str, Result]:
    """Common shape of both jobs: save the upload, do `work`, offer the one result."""
    try:
        state.store.reserve(size)
    except StoreFull:
        raise ApiError(
            503,
            "busy",
            "The server is holding as many results as it can. Try again in a few minutes.",
        ) from None
    directory = state.store.new_job()
    try:
        source = _save_upload(upload, directory / "in", name)
        output = work(source, directory / "out")
        shutil.rmtree(directory / "in", ignore_errors=True)
        return state.store.add(directory, output)
    except BaseException:
        shutil.rmtree(directory, ignore_errors=True)
        raise
    finally:
        state.store.release(size)


def _encrypt_job(
    state: State,
    upload: BinaryIO,
    name: str,
    size: int,
    fmt_id: str,
    password: str,
    recipient: keys.PublicKey | None,
) -> tuple[str, Result]:
    fmt = by_id(fmt_id)

    def work(source: Path, out_dir: Path) -> Path:
        progress = _progress(state.settings.max_output_bytes)
        return encrypt_file(source, out_dir, fmt, password, progress, recipient=recipient)

    return _run(state, upload, name, size, work)


def _decrypt_job(
    state: State,
    upload: BinaryIO,
    name: str,
    size: int,
    password: str,
    locked: keys.LockedKey | None,
) -> tuple[str, Result, str]:
    label = ""

    def find_private_key(fingerprint: bytes) -> keys.PrivateKey:
        wanted = keys.short_id(fingerprint)
        if locked is None:
            raise FileCryptError(
                f"This file is locked to the key {wanted}. Add that key's .fckey file to decrypt it."
            )
        if locked.public.fingerprint != fingerprint:
            raise FileCryptError(
                f"This file is locked to the key {wanted}, not to “{locked.public.name}” "
                f"({locked.public.short_id})."
            )
        return locked.unlock(password)

    def work(source: Path, out_dir: Path) -> Path:
        nonlocal label
        found = detect_path(source)
        if found is None:
            raise UnsupportedFormat("This file is not in a format FileCrypt can decrypt.")
        label = found.label
        if found.format.id == "zip-aes":
            check_zip(source)
        progress = _progress(state.settings.max_output_bytes)
        outputs = decrypt_file(
            source, out_dir, password, progress, find_private_key=find_private_key
        )
        path = outputs[0]
        return _pack_folder(path) if path.is_dir() else path

    token, result = _run(state, upload, name, size, work)
    return token, result, label


def _new_key_job(name: str, kind: keys.KeyKind, password: str) -> keys.LockedKey:
    return keys.generate(name, kind).lock(password)


# --- routes -----------------------------------------------------------------------------

router = APIRouter()


@router.api_route("/", methods=["GET", "HEAD"], include_in_schema=False)
async def index() -> FileResponse:
    return FileResponse(STATIC / "index.html", media_type="text/html")


@router.get("/api/info")
async def info(request: Request) -> dict[str, object]:
    settings = _state(request).settings
    return {
        "name": "FileCrypt",
        "version": request.app.version,
        "formats": [
            {
                "id": fmt.id,
                "name": fmt.name,
                "extension": fmt.extension,
                "summary": fmt.summary,
                "details": fmt.details,
                "opens_with": fmt.opens_with,
                "authenticated": fmt.authenticated,
                "supports_keys": fmt.supports_keys,
            }
            for fmt in FORMATS
        ],
        "key_kinds": [
            {
                "id": kind.id,
                "label": kind.label,
                "algorithms": kind.algorithms,
                "summary": kind.summary,
                "creatable": kind.creatable,
            }
            for kind in keys.KINDS
        ],
        "limits": {
            "max_upload_bytes": settings.max_upload_bytes,
            "result_ttl": int(settings.result_ttl),
            "max_password_chars": MAX_PASSWORD_CHARS,
        },
        "channel": {"version": CHANNEL_VERSION, "algorithms": "X25519 + ML-KEM-1024"},
        "connection": {
            "tls": request.url.scheme == "https",
            "local": _is_loopback(request.scope.get("client")),
        },
    }


@router.post("/api/channel")
async def open_channel(request: Request, hello: Hello) -> dict[str, object]:
    return _state(request).sessions.accept(hello.model_dump())


@router.post("/api/passphrases")
async def new_passphrase(request: Request, body: SessionRef) -> dict[str, str]:
    session = _session(request, body.session)
    return {"passphrase": session.seal("passphrase", passwords.generate().encode())}


@router.post("/api/passwords/strength")
async def password_strength(request: Request, body: SealedPassword) -> dict[str, object]:
    session = _session(request, body.session)
    try:
        text = session.open("password", body.password).decode("utf-8")
    except UnicodeDecodeError:
        raise ChannelError("password is not text") from None
    if not text:
        return {"score": -1, "label": "", "advice": "", "weak": True}
    # zxcvbn is pure Python and takes a few milliseconds: keep it off the event loop.
    result = await anyio.to_thread.run_sync(passwords.strength, text[:MAX_PASSWORD_CHARS])
    return {
        "score": result.score,
        "label": result.label,
        "advice": result.advice,
        "weak": result.score <= 1,
    }


@router.post("/api/keys")
async def new_key(request: Request, body: NewKey) -> dict[str, object]:
    session = _session(request, body.session)
    kind = next((k for k in keys.KINDS if k.id == body.kind and k.creatable), None)
    if kind is None:
        raise ApiError(422, "unknown_kind", "That kind of key pair cannot be created.")
    name = keys.clean_name(body.name)
    password = _open_password(session, body.password)
    locked: keys.LockedKey = await _in_job(
        request, functools.partial(_new_key_job, name, kind, password)
    )
    # The key file is already sealed under the user's password; sealing it again for
    # the journey means a recording of this response is useless even to someone who
    # later learns that password.
    return {
        "key": _describe_key(locked.public),
        "public_key": locked.public.dumps(),
        "private_key": session.seal("private-key", locked.dumps().encode()),
    }


@router.post("/api/detect")
async def detect_format(body: Head) -> dict[str, object]:
    try:
        head = unb64(body.head, limit=2048)
    except ChannelError:
        raise ApiError(422, "invalid_request", "head must be base64.") from None
    found = detect(head[:SNIFF_BYTES])
    if found is None:
        return {"encrypted": False, "label": "", "recipient": None}
    recipient = None
    if found.recipient is not None:
        recipient = {
            "fingerprint": found.recipient.hex(),
            "short_id": keys.short_id(found.recipient),
        }
    return {"encrypted": True, "label": found.label, "recipient": recipient}


@router.post("/api/encrypt", form_limits=_FORM_LIMITS)
async def encrypt(
    request: Request,
    file: Annotated[UploadFile, File()],
    format: Annotated[str, Form(max_length=32)],
    session: Annotated[str | None, Form(max_length=64)] = None,
    password: Annotated[str | None, Form(max_length=8192)] = None,
    public_key: Annotated[UploadFile | None, File()] = None,
) -> dict[str, object]:
    state = _state(request)
    try:
        fmt = by_id(format)
    except KeyError:
        raise ApiError(422, "unknown_format", "Unknown format.") from None
    if (password is None) == (public_key is None):
        raise ApiError(
            422, "invalid_request", "Send either a sealed password or a public key, not both."
        )
    recipient: keys.PublicKey | None = None
    secret = ""
    if public_key is not None:
        if not fmt.supports_keys:
            raise ApiError(
                422, "rejected", f"{fmt.name} files can only be locked with a password."
            )
        key = await _read_key(public_key)
        if isinstance(key, keys.LockedKey):
            # It would work, but a private key file has no reason to be here, and this
            # field is not sealed. Refusing keeps clients from getting into the habit.
            raise ApiError(
                422,
                "rejected",
                "That is a private key file. Encrypting needs only the public key (.fcpub).",
            )
        recipient = key
    else:
        assert password is not None
        secret = _open_password(_session(request, session), password)
    token, result = await _in_job(
        request,
        functools.partial(
            _encrypt_job,
            state,
            file.file,
            safe_name(file.filename),
            file.size or 0,
            fmt.id,
            secret,
            recipient,
        ),
    )
    return {
        "file": _describe_result(token, result, state.settings.result_ttl),
        "format": fmt.id,
        "lock": "key" if recipient is not None else "password",
        "key": _describe_key(recipient) if recipient is not None else None,
    }


@router.post("/api/decrypt", form_limits=_FORM_LIMITS)
async def decrypt(
    request: Request,
    file: Annotated[UploadFile, File()],
    session: Annotated[str, Form(max_length=64)],
    password: Annotated[str, Form(max_length=8192)],
    key: Annotated[UploadFile | None, File()] = None,
) -> dict[str, object]:
    state = _state(request)
    channel = _session(request, session)
    secret = _open_password(channel, password)
    locked: keys.LockedKey | None = None
    if key is not None:
        # A .fckey is sealed under its password, but that password may be weaker than
        # the channel, so the file does not travel bare either.
        sealed = await key.read(_MAX_SEALED_KEY + 1)
        if len(sealed) > _MAX_SEALED_KEY:
            raise CorruptFile("This is not a valid FileCrypt key file.")
        try:
            text = channel.open("private-key", sealed.decode("ascii")).decode("utf-8")
        except UnicodeDecodeError:
            raise ChannelError("key is not sealed text") from None
        parsed = keys.parse(text)
        if not isinstance(parsed, keys.LockedKey):
            raise ApiError(
                422,
                "rejected",
                "That is a public key. Decrypting needs the private key file (.fckey).",
            )
        locked = parsed
    token, result, label = await _in_job(
        request,
        functools.partial(
            _decrypt_job,
            state,
            file.file,
            safe_name(file.filename, "encrypted"),
            file.size or 0,
            secret,
            locked,
        ),
    )
    return {
        "file": _describe_result(token, result, state.settings.result_ttl),
        "detected": label,
    }


@router.post("/api/download")
async def download(request: Request, claim: Claim) -> FileResponse:
    store = _state(request).store
    result = store.claim(claim.token)
    if result is None:
        raise ApiError(
            404, "no_such_download", "This download has expired or was already collected."
        )
    return FileResponse(
        result.path,
        media_type="application/octet-stream",
        filename=result.name,
        background=BackgroundTask(store.discard, result),
    )


# --- assembly ---------------------------------------------------------------------------


def _version() -> str:
    try:
        return metadata.version("filecrypt")
    except metadata.PackageNotFoundError:
        return "0"


def create_app(settings: Settings | None = None) -> FastAPI:
    settings = settings or Settings()
    state = State(settings)

    @contextlib.asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        async def janitor() -> None:
            while True:
                await asyncio.sleep(30)
                await anyio.to_thread.run_sync(state.store.sweep)
                state.sessions.sweep()

        task = asyncio.create_task(janitor())
        try:
            yield
        finally:
            task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await task
            state.sessions.clear()
            state.store.close()

    app = FastAPI(
        title="FileCrypt",
        version=_version(),
        lifespan=lifespan,
        # The interactive docs pages load scripts from a CDN, which this app's content
        # security policy (rightly) forbids. The machine-readable schema stays.
        docs_url=None,
        redoc_url=None,
        openapi_url="/api/openapi.json",
        # FastAPI can report requests, validation failures and exception messages to an
        # OpenTelemetry collector named in the environment. Whatever the environment
        # says, this application's requests are nobody else's business.
        telemetry={
            "tracing": False,
            "metrics": False,
            "logs": False,
            "operation_spans": False,
            "auto_configure": False,
        },
    )
    app.state.filecrypt = state
    app.add_middleware(Gate, settings=settings)
    app.add_exception_handler(ApiError, _on_api_error)  # type: ignore[arg-type]
    app.add_exception_handler(FileCryptError, _on_filecrypt_error)  # type: ignore[arg-type]
    app.add_exception_handler(ChannelError, _on_channel_error)  # type: ignore[arg-type]
    app.add_exception_handler(RequestValidationError, _on_invalid)  # type: ignore[arg-type]
    app.add_exception_handler(HTTPException, _on_http_error)  # type: ignore[arg-type]
    app.add_exception_handler(Exception, _on_crash)
    app.include_router(router)
    app.mount("/static", StaticFiles(directory=STATIC), name="static")
    return app

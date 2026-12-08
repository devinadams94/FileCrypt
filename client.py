"""A Python client for the FileCrypt web API.

    from pathlib import Path
    from filecrypt.client import Client

    with Client("https://files.example.com") as fc:
        password = fc.new_passphrase()
        key = fc.new_key("Work laptop", "max", password=password)
        Path("work.fckey").write_text(key.dumps())            # keep this, and the password

        encrypted = fc.encrypt(Path("report.pdf"), Path("."), recipient=key.public)
        fc.decrypt(encrypted, Path("restored"), password=password, key=key)

It speaks the sealed channel (web/channel.py), so passwords and private keys are never
sent or received in the clear, even inside TLS. Like the server, it refuses to talk to
anything but this machine without TLS: the files themselves depend on it.
"""

from __future__ import annotations

import ipaddress
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import httpx2 as httpx

from . import keys
from .errors import CorruptFile, FileCryptError, UnsupportedFormat, WrongPassword
from .formats.base import atomic_output
from .web.channel import ChannelError, Session, client_hello

_ERRORS: dict[str, type[FileCryptError]] = {
    "wrong_password": WrongPassword,
    "corrupt_file": CorruptFile,
    "unsupported_format": UnsupportedFormat,
}


class ServerError(FileCryptError):
    """The server refused a request. `code` is its machine-readable reason."""

    def __init__(self, message: str, code: str, status: int) -> None:
        super().__init__(message)
        self.code = code
        self.status = status


def _is_local(host: str | None) -> bool:
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host or "").is_loopback
    except ValueError:
        return False


def _download_name(name: object) -> str:
    """Never trust a server-supplied file name with more than one path component."""
    text = str(name or "").replace("\\", "/").rsplit("/", 1)[-1]
    text = "".join(c for c in text if c.isprintable())
    return text if text.strip(". ") else "download"


class Client:
    def __init__(
        self,
        base_url: str = "",
        *,
        verify: Any = True,
        timeout: float = 600.0,
        http: httpx.Client | None = None,
    ) -> None:
        """Connect to a server. `verify` is passed to the HTTP client (a CA bundle path, or an
        ssl.SSLContext, for a private certificate authority). `http` supplies a ready
        httpx.Client instead; the caller then answers for where it points."""
        if http is None:
            parts = urlsplit(base_url)
            if parts.scheme != "https" and not (parts.scheme == "http" and _is_local(parts.hostname)):
                raise FileCryptError(
                    "Use an https:// address. Files are uploaded as they are, so without "
                    "TLS anyone on the network path could read them."
                )
            http = httpx.Client(base_url=base_url, verify=verify, timeout=timeout)
        self._http = http
        self._session: Session | None = None

    def __enter__(self) -> Client:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    def close(self) -> None:
        self._session = None
        self._http.close()

    # --- plumbing -----------------------------------------------------------------------

    @staticmethod
    def _check(response: httpx.Response) -> httpx.Response:
        if response.is_success:
            return response
        code, message = "error", f"The server answered {response.status_code}."
        try:
            error = response.json()["error"]
            code, message = str(error["code"]), str(error["message"])
        except (ValueError, KeyError, TypeError):
            pass
        if code in _ERRORS:
            raise _ERRORS[code](message)
        raise ServerError(message, code, response.status_code)

    def _channel(self) -> Session:
        if self._session is None:
            hello = client_hello()
            reply = self._check(self._http.post("/api/channel", json=hello.message)).json()
            try:
                self._session = hello.finish(reply)
            except ChannelError as error:
                raise FileCryptError(f"Could not open a sealed channel: {error}.") from None
        return self._session

    def _sealed(self, call: Any) -> Any:
        """Run `call(session)`; if the server has forgotten the session, renew it once."""
        try:
            return call(self._channel())
        except ServerError as error:
            if error.code != "session_expired":
                raise
            self._session = None
            return call(self._channel())

    def _open(self, session: Session, label: str, sealed: object) -> str:
        try:
            return session.open(label, sealed).decode("utf-8")
        except (ChannelError, UnicodeDecodeError):
            raise FileCryptError("The server's sealed reply could not be opened.") from None

    def _collect(self, described: dict, out_dir: Path, *, private: bool) -> Path:
        """Download a finished result into `out_dir` without overwriting anything."""
        with self._http.stream("POST", "/api/download", json={"token": described["token"]}) as response:
            if not response.is_success:
                response.read()
                self._check(response)
            with atomic_output(out_dir, _download_name(described.get("name")), private=private) as out:
                for chunk in response.iter_bytes(1 << 20):
                    out.stream.write(chunk)
        assert out.path is not None
        return out.path

    # --- the API ------------------------------------------------------------------------

    def info(self) -> dict:
        return self._check(self._http.get("/api/info")).json()

    def new_passphrase(self) -> str:
        """A random passphrase from the server (about 99 bits), delivered sealed."""

        def call(session: Session) -> str:
            reply = self._check(self._http.post("/api/passphrases", json={"session": session.id}))
            return self._open(session, "passphrase", reply.json()["passphrase"])

        return self._sealed(call)

    def password_strength(self, password: str) -> dict:
        def call(session: Session) -> dict:
            body = {"session": session.id, "password": session.seal("password", password.encode())}
            return self._check(self._http.post("/api/passwords/strength", json=body)).json()

        return self._sealed(call)

    def new_key(self, name: str, kind: str = "hybrid", *, password: str) -> keys.LockedKey:
        """Have the server create a key pair. The server does not keep it: write
        `.dumps()` of the result to a .fckey file, and `.public.dumps()` to a .fcpub."""

        def call(session: Session) -> keys.LockedKey:
            body = {
                "session": session.id,
                "name": name,
                "kind": kind,
                "password": session.seal("password", password.encode()),
            }
            reply = self._check(self._http.post("/api/keys", json=body)).json()
            key = keys.parse(self._open(session, "private-key", reply["private_key"]))
            if not isinstance(key, keys.LockedKey):
                raise FileCryptError("The server did not return a private key.")
            return key

        return self._sealed(call)

    def encrypt(
        self,
        source: Path,
        out_dir: Path,
        *,
        format: str = "fcx-aes",
        password: str | None = None,
        recipient: keys.PublicKey | None = None,
    ) -> Path:
        """Encrypt `source` on the server; the result is saved in `out_dir`.

        Lock it with `password`, or to `recipient` (then no secret is sent at all).
        """
        if (password is None) == (recipient is None):
            raise FileCryptError("Give either a password or a recipient key.")
        source = Path(source)

        def send(session: Session | None) -> dict:
            data = {"format": format}
            with open(source, "rb") as stream:
                files: dict[str, Any] = {"file": (source.name, stream, "application/octet-stream")}
                if recipient is not None:
                    files["public_key"] = ("key.fcpub", recipient.dumps().encode(), "application/json")
                else:
                    assert session is not None and password is not None
                    data["session"] = session.id
                    data["password"] = session.seal("password", password.encode())
                return self._check(self._http.post("/api/encrypt", data=data, files=files)).json()

        reply = send(None) if recipient is not None else self._sealed(send)
        return self._collect(reply["file"], Path(out_dir), private=False)

    def decrypt(
        self,
        source: Path,
        out_dir: Path,
        *,
        password: str,
        key: keys.LockedKey | None = None,
    ) -> Path:
        """Decrypt `source` on the server; the result is saved in `out_dir`.

        `password` is the file's password or, for a file locked to a key pair, the
        password of `key`. An archive of several files comes back as one plain ZIP.
        """
        source = Path(source)

        def send(session: Session) -> dict:
            data = {"session": session.id, "password": session.seal("password", password.encode())}
            with open(source, "rb") as stream:
                files: dict[str, Any] = {"file": (source.name, stream, "application/octet-stream")}
                if key is not None:
                    sealed = session.seal("private-key", key.dumps().encode())
                    files["key"] = ("key.fckey.sealed", sealed.encode(), "application/octet-stream")
                return self._check(self._http.post("/api/decrypt", data=data, files=files)).json()

        reply = self._sealed(send)
        return self._collect(reply["file"], Path(out_dir), private=True)

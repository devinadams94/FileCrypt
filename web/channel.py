"""The sealed channel: how passwords and keys travel between a client and the server.

TLS protects the whole connection, but the secrets this app handles outlive the
connection: a key pair may protect files for decades. So they get a second envelope of
their own, built from the same post-quantum pieces as a Hybrid key pair:

    client                                              server
    ------                                              ------
    makes a one-time X25519 key and a one-time
    ML-KEM-1024 key, sends the two public halves  --->  encapsulates to both
                                                  <---  sends the two ciphertexts, a
    decapsulates, checks the confirmation               session id and a confirmation

Both sides now hold two shared secrets. They are combined exactly as a key pair's are
(HKDF-SHA256 over their concatenation, salted with a hash of everything exchanged), so
an attacker has to break X25519 *and* ML-KEM-1024. From that come three keys:

    client-to-server   AES-256-GCM, seals passwords the user types
    server-to-client   AES-256-GCM, seals generated passphrases and private keys
    confirm            HMAC-SHA256, proves the server derived the same keys

A sealed value is base64(nonce || ciphertext || tag); its associated data binds it to
the session, the direction and the field it was meant for, so it cannot be replayed
into a different field or session.

What this does and does not add: someone who records the traffic and later breaks the
TLS key exchange (a future quantum computer, a leaked server certificate key on a
non-forward-secret setup, a logging middlebox) still learns no password and no key.
It does not replace TLS. Without TLS an active attacker can swap the page's scripts or
sit in the middle of this handshake, and the files themselves travel under TLS alone.

This module is used by the server and by the Python client; channel.js is its mirror.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import os
import secrets
import threading
import time
from dataclasses import dataclass

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from ..keys import ML_KEM_1024, X25519

VERSION = "filecrypt/web/v1"
KEMS = (X25519, ML_KEM_1024)
# Field names in the handshake messages, in KEM order.
FIELDS = ("x25519", "ml_kem_1024")

CLIENT_TO_SERVER = "client-to-server"
SERVER_TO_CLIENT = "server-to-client"
_NONCE = 12
_TAG = 16
# Nothing sealed is large: the biggest is a legacy key file of about 1.4 MB.
MAX_SEALED = 4 * 1024 * 1024


class ChannelError(Exception):
    """The handshake or a sealed value was malformed, forged, or from another session."""


def b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def unb64(text: object, *, limit: int = MAX_SEALED) -> bytes:
    if not isinstance(text, str) or len(text) > limit * 4 // 3 + 4:
        raise ChannelError("not base64")
    try:
        return base64.b64decode(text, validate=True)
    except (ValueError, binascii.Error):
        raise ChannelError("not base64") from None


def _derive(secret: bytes, transcript: bytes, label: str) -> bytes:
    return HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=hashlib.sha256(transcript).digest(),
        info=f"{VERSION}/{label}".encode(),
    ).derive(secret)


def _transcript(publics: list[bytes], ciphertexts: list[bytes]) -> bytes:
    return VERSION.encode() + b"\x00" + b"".join(publics) + b"".join(ciphertexts)


def _confirmation(key: bytes, session_id: str) -> bytes:
    return hmac.new(key, b"server:" + session_id.encode(), hashlib.sha256).digest()


@dataclass(frozen=True)
class Session:
    """One end of an established channel."""

    id: str
    is_server: bool
    _to_server: bytes
    _to_client: bytes
    expires: float = float("inf")

    def _aad(self, direction: str, label: str) -> bytes:
        return f"{VERSION}|{direction}|{self.id}|{label}".encode()

    def seal(self, label: str, data: bytes) -> str:
        """Seal `data` for the other end, as the value of the field called `label`."""
        if self.is_server:
            key, direction = self._to_client, SERVER_TO_CLIENT
        else:
            key, direction = self._to_server, CLIENT_TO_SERVER
        nonce = os.urandom(_NONCE)
        return b64(nonce + AESGCM(key).encrypt(nonce, data, self._aad(direction, label)))

    def open(self, label: str, sealed: object) -> bytes:
        """Open a value the other end sealed for the field called `label`."""
        if self.is_server:
            key, direction = self._to_server, CLIENT_TO_SERVER
        else:
            key, direction = self._to_client, SERVER_TO_CLIENT
        blob = unb64(sealed)
        if len(blob) < _NONCE + _TAG:
            raise ChannelError("sealed value is too short")
        try:
            return AESGCM(key).decrypt(blob[:_NONCE], blob[_NONCE:], self._aad(direction, label))
        except InvalidTag:
            raise ChannelError("sealed value does not belong to this session or field") from None


def _session(
    session_id: str,
    is_server: bool,
    secret: bytes,
    transcript: bytes,
    expires: float = float("inf"),
) -> tuple[Session, bytes]:
    session = Session(
        session_id,
        is_server,
        _derive(secret, transcript, CLIENT_TO_SERVER),
        _derive(secret, transcript, SERVER_TO_CLIENT),
        expires,
    )
    return session, _confirmation(_derive(secret, transcript, "confirm"), session_id)


# --- the client's half ------------------------------------------------------------------


@dataclass(frozen=True)
class ClientHello:
    """One-time keys for a single handshake. `message` is what goes to the server."""

    message: dict[str, str]
    _publics: tuple[bytes, ...]
    _privates: tuple[bytes, ...]

    def finish(self, reply: dict) -> Session:
        """Complete the handshake from the server's reply, or raise ChannelError."""
        try:
            session_id = reply["id"]
            ciphertexts = [unb64(reply[field], limit=4096) for field in FIELDS]
            confirm = unb64(reply["confirm"], limit=64)
        except (KeyError, TypeError):
            raise ChannelError("the server's handshake reply is incomplete") from None
        if not isinstance(session_id, str) or not 8 <= len(session_id) <= 64:
            raise ChannelError("the server's handshake reply is incomplete")
        parts = []
        for kem, private, ciphertext in zip(KEMS, self._privates, ciphertexts):
            if len(ciphertext) != kem.ciphertext_size:
                raise ChannelError(f"wrong {kem.name} ciphertext size")
            try:
                parts.append(kem.decapsulate(private, ciphertext))
            except ValueError:
                raise ChannelError(f"invalid {kem.name} ciphertext") from None
        transcript = _transcript(list(self._publics), ciphertexts)
        session, expected = _session(session_id, False, b"".join(parts), transcript)
        if not hmac.compare_digest(confirm, expected):
            raise ChannelError("the server could not prove it holds the session keys")
        return session


def client_hello() -> ClientHello:
    pairs = [kem.generate() for kem in KEMS]
    publics = tuple(public for public, _ in pairs)
    return ClientHello(
        {field: b64(public) for field, public in zip(FIELDS, publics)},
        publics,
        tuple(private for _, private in pairs),
    )


# --- the server's half ------------------------------------------------------------------


def server_accept(message: dict, ttl: float) -> tuple[Session, dict[str, object]]:
    """Answer a client's hello: (the server's session, the reply to send back)."""
    try:
        publics = [unb64(message[field], limit=4096) for field in FIELDS]
    except (KeyError, TypeError):
        raise ChannelError("the handshake is missing a public key") from None
    ciphertexts, parts = [], []
    for kem, public in zip(KEMS, publics):
        if len(public) != kem.public_size:
            raise ChannelError(f"wrong {kem.name} public key size")
        try:
            ciphertext, secret = kem.encapsulate(public)
        except ValueError:
            # A malformed ML-KEM key, or an X25519 point that forces an all-zero secret.
            raise ChannelError(f"invalid {kem.name} public key") from None
        ciphertexts.append(ciphertext)
        parts.append(secret)
    session_id = secrets.token_urlsafe(18)
    session, confirm = _session(
        session_id,
        True,
        b"".join(parts),
        _transcript(publics, ciphertexts),
        time.monotonic() + ttl,
    )
    reply: dict[str, object] = {field: b64(ct) for field, ct in zip(FIELDS, ciphertexts)}
    reply.update(id=session_id, confirm=b64(confirm), expires_in=int(ttl))
    return session, reply


class Sessions:
    """The server's table of live sessions. Bounded, so handshakes cannot exhaust memory."""

    def __init__(self, ttl: float, limit: int) -> None:
        self.ttl = ttl
        self.limit = limit
        self._lock = threading.Lock()
        self._sessions: dict[str, Session] = {}

    def __len__(self) -> int:
        return len(self._sessions)

    def accept(self, message: dict) -> dict[str, object]:
        session, reply = server_accept(message, self.ttl)
        with self._lock:
            if len(self._sessions) >= self.limit:
                self._sweep(time.monotonic())
            while len(self._sessions) >= self.limit:
                # Still full of live sessions: the oldest goes. Dicts keep insertion
                # order and expiry is creation + ttl, so the first entry is the oldest.
                del self._sessions[next(iter(self._sessions))]
            self._sessions[session.id] = session
        return reply

    def get(self, session_id: object) -> Session | None:
        if not isinstance(session_id, str):
            return None
        with self._lock:
            session = self._sessions.get(session_id)
            if session is not None and session.expires <= time.monotonic():
                del self._sessions[session_id]
                return None
            return session

    def sweep(self) -> None:
        with self._lock:
            self._sweep(time.monotonic())

    def _sweep(self, now: float) -> None:
        for session_id in [s for s, session in self._sessions.items() if session.expires <= now]:
            del self._sessions[session_id]

    def clear(self) -> None:
        with self._lock:
            self._sessions.clear()

"""`filecrypt-web`: run the server, and refuse to run it unsafely.

    filecrypt-web                                         this computer only, http://127.0.0.1:8000
    filecrypt-web --host 0.0.0.0 --tls-cert c.pem --tls-key k.pem
    filecrypt-web --behind-proxy                          behind nginx/Caddy that terminates TLS

Files are uploaded in the clear inside the connection, so the connection must be TLS
whenever it leaves this machine. There is deliberately no flag to turn that off.
"""

from __future__ import annotations

import argparse
import ipaddress
import ssl
import sys
from dataclasses import replace
from typing import Callable, Sequence

from .config import Settings, parse_size

_LOCAL_NAMES = ("localhost", "127.0.0.1", "[::1]")


def _is_loopback_host(host: str) -> bool:
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host.strip("[]")).is_loopback
    except ValueError:
        return False


def _parser() -> argparse.ArgumentParser:
    defaults = Settings()
    parser = argparse.ArgumentParser(
        prog="filecrypt-web",
        description="Run FileCrypt as a web application and API.",
    )
    parser.add_argument("--host", default="127.0.0.1", help="address to listen on (default: this computer only)")
    parser.add_argument("--port", type=int, default=8000)
    parser.add_argument("--tls-cert", metavar="FILE", help="certificate chain (PEM); serve HTTPS directly")
    parser.add_argument("--tls-key", metavar="FILE", help="private key for --tls-cert (PEM)")
    parser.add_argument(
        "--behind-proxy",
        action="store_true",
        help="a reverse proxy terminates TLS and forwards here; every request must then "
        "carry X-Forwarded-Proto: https from a trusted proxy address",
    )
    parser.add_argument(
        "--proxy-ip",
        action="append",
        metavar="ADDRESS",
        help="address the reverse proxy connects from (repeatable; default 127.0.0.1)",
    )
    parser.add_argument(
        "--allowed-host",
        action="append",
        metavar="NAME",
        help="host name this server answers to (repeatable). Default: localhost names when "
        "listening locally, any name otherwise",
    )
    parser.add_argument(
        "--max-upload",
        type=parse_size,
        default=defaults.max_upload_bytes,
        metavar="SIZE",
        help="largest file accepted, e.g. 500M or 2G (default 1G)",
    )
    parser.add_argument(
        "--jobs",
        type=int,
        default=defaults.max_jobs,
        help=f"encrypt/decrypt jobs at once; each may use 64 MiB (default {defaults.max_jobs})",
    )
    return parser


def plan(argv: Sequence[str] | None = None) -> tuple[Settings, dict[str, object], list[str]]:
    """Turn arguments into (settings, uvicorn options, notes to print), or exit with why not."""
    parser = _parser()
    args = parser.parse_args(argv)
    local = _is_loopback_host(args.host)
    if bool(args.tls_cert) != bool(args.tls_key):
        parser.error("--tls-cert and --tls-key go together")
    if args.tls_cert and args.behind_proxy:
        parser.error("use either --tls-cert/--tls-key or --behind-proxy, not both")
    if not local and not args.tls_cert and not args.behind_proxy:
        parser.error(
            f"refusing to listen on {args.host} without TLS: files and the page itself would "
            "cross the network unprotected.\n"
            "  Give it a certificate:      --tls-cert cert.pem --tls-key key.pem\n"
            "  Or put it behind a proxy:   --behind-proxy   (nginx, Caddy, ... terminating TLS)\n"
            "  Or keep it on this machine: --host 127.0.0.1"
        )

    hosts = tuple(args.allowed_host or ())
    if not hosts and local and not args.behind_proxy:
        hosts = _LOCAL_NAMES
    settings = replace(
        Settings(),
        max_upload_bytes=args.max_upload,
        max_output_bytes=max(Settings().max_output_bytes, args.max_upload),
        max_pending_bytes=max(Settings().max_pending_bytes, 2 * args.max_upload),
        max_jobs=args.jobs,
        require_tls=True,
        loopback_exempt=not args.behind_proxy,
        allowed_hosts=hosts,
    )

    options: dict[str, object] = {
        "host": args.host,
        "port": args.port,
        "server_header": False,
        # One process: sessions and pending results live in its memory.
        "workers": 1,
        "proxy_headers": bool(args.behind_proxy),
    }
    proxies = list(args.proxy_ip or ["127.0.0.1"])
    if args.behind_proxy:
        options["forwarded_allow_ips"] = proxies
    notes: list[str] = []
    scheme = "http"
    if args.tls_cert:
        scheme = "https"
        options.update(
            ssl_certfile=args.tls_cert, ssl_keyfile=args.tls_key, ssl_context_factory=_tls_context
        )
        notes.append("TLS 1.3 only. " + _key_exchange_note())
    elif args.behind_proxy:
        notes.append(
            "Behind a proxy: requests are refused unless the proxy at "
            f"{', '.join(proxies)} marks them X-Forwarded-Proto: https."
        )
    else:
        notes.append("Listening on this computer only, so no TLS is needed.")
    notes.append(
        "Passwords and keys are sealed with X25519 + ML-KEM-1024 on top of the connection."
    )
    if not hosts:
        notes.append("Answering to any host name. Use --allowed-host to restrict it.")
    shown = "localhost" if args.host in ("127.0.0.1", "::1") else args.host
    if args.behind_proxy:
        notes.insert(0, f"FileCrypt is listening for the proxy on {args.host}:{args.port}")
    else:
        notes.insert(0, f"FileCrypt is at {scheme}://{shown}:{args.port}")
    return settings, options, notes


def _key_exchange_note() -> str:
    if ssl.OPENSSL_VERSION_INFO >= (3, 5):
        return "This Python's OpenSSL offers post-quantum hybrid key exchange to browsers that support it."
    return (
        f"This Python's {' '.join(ssl.OPENSSL_VERSION.split()[:2])} has no post-quantum TLS key "
        "exchange (that needs OpenSSL 3.5), so the connection itself is classical."
    )


def _tls_context(config: object, default_factory: Callable[[], ssl.SSLContext]) -> ssl.SSLContext:
    context = default_factory()
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    return context


def main(argv: Sequence[str] | None = None) -> int:
    settings, options, notes = plan(argv)
    import uvicorn

    from .app import create_app

    for note in notes:
        print(note, file=sys.stderr)
    uvicorn.run(create_app(settings), **options)  # type: ignore[arg-type]
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

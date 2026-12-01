"""Exact HTTP host/origin admission and cache policy, not client authentication."""

from __future__ import annotations

import ipaddress
import os
import re

from starlette.types import ASGIApp, Receive, Scope, Send

from .http_boundary import _reject

DEFAULT_HOSTS = ("localhost", "127.0.0.1", "[::1]")
MAX_CONFIG_ITEMS = 32
MAX_CONFIG_BYTES = 8192
_DOMAIN_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\Z")
_SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}


def _header_text(raw: bytes, maximum: int) -> str:
    if not isinstance(raw, bytes) or not 1 <= len(raw) <= maximum:
        raise ValueError("invalid bounded HTTP header")
    return raw.decode("ascii")


def _authority(value: str) -> tuple[str, int | None]:
    """Parse an ASCII HTTP authority without userinfo, zones or URL normalization."""
    if (
        not isinstance(value, str)
        or not 1 <= len(value) <= 300
        or any(ord(c) <= 32 or ord(c) >= 127 for c in value)
    ):
        raise ValueError("invalid HTTP authority")
    if value.startswith("["):
        end = value.find("]")
        if end < 0 or "%" in value:
            raise ValueError("invalid HTTP authority")
        host = "[" + ipaddress.IPv6Address(value[1:end]).compressed + "]"
        suffix = value[end + 1 :]
        if suffix and not suffix.startswith(":"):
            raise ValueError("invalid HTTP authority")
        port_text = suffix[1:] if suffix else None
    else:
        if value.count(":") > 1:
            raise ValueError("invalid HTTP authority")
        host, separator, port_value = value.partition(":")
        host = host.lower()
        if len(host) > 253 or not all(_DOMAIN_LABEL.fullmatch(part) for part in host.split(".")):
            raise ValueError("invalid HTTP authority")
        port_text = port_value if separator else None
    port = None
    if port_text is not None:
        if (
            not port_text
            or len(port_text) > 5
            or not port_text.isascii()
            or not port_text.isdigit()
        ):
            raise ValueError("invalid HTTP authority")
        port = int(port_text)
        if not 1 <= port <= 65535:
            raise ValueError("invalid HTTP authority")
    return host, port


def _origin(value: str) -> tuple[str, str, int]:
    if not isinstance(value, str) or len(value) > 310 or "://" not in value:
        raise ValueError("invalid HTTP origin")
    scheme, authority = value.split("://", 1)
    if scheme not in {"http", "https"}:
        raise ValueError("invalid HTTP origin")
    host, port = _authority(authority)
    return scheme, host, port if port is not None else (443 if scheme == "https" else 80)


def _configured_list(name: str, default: tuple[str, ...]) -> tuple[str, ...]:
    raw = os.environ.get(name)
    if raw is None:
        return default
    if not 1 <= len(raw) <= MAX_CONFIG_BYTES:
        raise ValueError("invalid HTTP browser-boundary configuration")
    values = tuple(value.strip() for value in raw.split(","))
    if not 1 <= len(values) <= MAX_CONFIG_ITEMS or any(not value for value in values):
        raise ValueError("invalid HTTP browser-boundary configuration")
    return values


def _settings(hosts, origins):
    if (
        not isinstance(hosts, (tuple, list))
        or not 1 <= len(hosts) <= MAX_CONFIG_ITEMS
        or not isinstance(origins, (tuple, list))
        or len(origins) > MAX_CONFIG_ITEMS
    ):
        raise ValueError("invalid HTTP browser-boundary configuration")
    try:
        parsed_hosts = [_authority(value) for value in hosts]
        if any(port is not None for _, port in parsed_hosts):
            raise ValueError("host configuration must not contain ports")
        allowed = frozenset(host for host, _ in parsed_hosts)
        trusted = frozenset(_origin(value) for value in origins)
        if len(allowed) != len(hosts) or len(trusted) != len(origins):
            raise ValueError("duplicate normalized configuration")
    except (TypeError, ValueError):
        raise ValueError("invalid HTTP browser-boundary configuration") from None
    return allowed, trusted


def configured_browser_boundary() -> dict:
    """Capture explicit deployment settings at application construction."""
    hosts = _configured_list("LURESCOPE_HTTP_ALLOWED_HOSTS", DEFAULT_HOSTS)
    origins = _configured_list("LURESCOPE_HTTP_TRUSTED_ORIGINS", ())
    _settings(hosts, origins)
    return {"allowed_hosts": hosts, "trusted_origins": origins}


class BrowserRequestBoundary:
    """Reject unconfigured hosts and untrusted unsafe browser requests pre-body.

    Exact hostnames only; no wildcard, suffix matching, redirects, forwarded-host
    trust or DNS lookup. Requests without browser-origin metadata remain usable
    by non-browser clients and still require the deployment's authentication.
    """

    def __init__(self, app: ASGIApp, *, allowed_hosts=DEFAULT_HOSTS, trusted_origins=()):
        self.app = app
        self.allowed_hosts, self.trusted_origins = _settings(allowed_hosts, trusted_origins)

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        path = scope.get("path", "")
        is_api = path != "/" and not path.startswith("/static/")

        async def protected_send(message):
            if message["type"] == "http.response.start":
                no_store = is_api or message["status"] >= 400
                replaced = {b"x-content-type-options", b"referrer-policy"}
                if no_store:
                    replaced |= {b"cache-control", b"expires", b"pragma"}
                headers = [
                    (key, value)
                    for key, value in message.get("headers", [])
                    if key.lower() not in replaced
                ]
                headers.extend(
                    [(b"x-content-type-options", b"nosniff"), (b"referrer-policy", b"no-referrer")]
                )
                if no_store:
                    headers.append((b"cache-control", b"no-store"))
                message = {**message, "headers": headers}
            await send(message)

        values = {b"host": [], b"origin": [], b"sec-fetch-site": []}
        for key, value in scope.get("headers", []):
            if key.lower() in values:
                values[key.lower()].append(value)
        try:
            if len(values[b"host"]) != 1 or any(len(items) > 1 for items in values.values()):
                raise ValueError("ambiguous headers")
            host, port = _authority(_header_text(values[b"host"][0], 300))
            if host not in self.allowed_hosts or scope.get("scheme") not in {"http", "https"}:
                raise ValueError("untrusted target")
        except (UnicodeError, ValueError):
            await _reject(scope, receive, protected_send, 400, "request host is not allowed")
            return

        if scope.get("method") not in _SAFE_METHODS:
            try:
                origin = (
                    _origin(_header_text(values[b"origin"][0], 310)) if values[b"origin"] else None
                )
                site = (
                    _header_text(values[b"sec-fetch-site"][0], 16)
                    if values[b"sec-fetch-site"]
                    else None
                )
                if site is not None and site not in {
                    "none",
                    "same-origin",
                    "same-site",
                    "cross-site",
                }:
                    raise ValueError("invalid fetch metadata")
                scheme = scope["scheme"]
                target = (
                    scheme,
                    host,
                    port if port is not None else (443 if scheme == "https" else 80),
                )
                explicitly_trusted = origin is not None and origin in self.trusted_origins
                if origin is not None and origin != target and not explicitly_trusted:
                    raise ValueError("untrusted origin")
                if site in {"same-site", "cross-site"} and not explicitly_trusted:
                    raise ValueError("untrusted browser site")
            except (UnicodeError, ValueError):
                await _reject(scope, receive, protected_send, 403, "request origin is not allowed")
                return
        await self.app(scope, receive, protected_send)

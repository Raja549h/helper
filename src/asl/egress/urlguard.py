"""Parse a URL into a target, then clear it against the allowlist and the IP rules.

Two steps, on purpose:

* :func:`parse_target` turns hostile text into a structured, canonical target,
  refusing anything ambiguous — a non-http(s) scheme, embedded credentials, a
  control character, a backslash, a percent-escape or a bracket trick in the
  host. This is the URL-parser-differential defense.
* :func:`validate_target` resolves the host (the gateway's own resolver, never
  the agent's), then walks *every* returned address through
  :mod:`asl.egress.ipguard`. If any address is forbidden the whole request is
  refused — never "use the first good one".

The result is a :class:`PinnedTarget`: the exact addresses that were validated.
The transport connects to one of those addresses directly, so a name that
resolves twice cannot be rebound between the check and the connect.

Standard library only (``urllib.parse``, ``socket``).
"""

from __future__ import annotations

import socket
from dataclasses import dataclass
from typing import Callable, Optional, Sequence
from urllib.parse import urlsplit

from asl.egress.allowlist import AllowEntry, Allowlist
from asl.egress.errors import EgressDenied
from asl.egress.ipguard import (
    blocked_reason,
    has_host_rejects,
    is_alternate_numeric_form,
    parse_ip_literal,
    strip_host_decorations,
)

ALLOWED_SCHEMES = frozenset({"http", "https"})
DEFAULT_PORTS = {"http": 80, "https": 443}
MAX_URL_CHARS = 8 * 1024

#: A resolver returns the addresses a host maps to. The gateway supplies its
#: own; tests inject a deterministic one.
Resolver = Callable[[str, int], Sequence[str]]


@dataclass(frozen=True)
class Target:
    """A parsed request target. ``url`` is the original text, kept for binding."""

    scheme: str
    host: str
    port: int
    path: str
    url: str

    @property
    def authority(self) -> str:
        """The host as it must appear in the ``Host`` header."""
        if self.port == DEFAULT_PORTS.get(self.scheme):
            return self.host
        return f"{self.host}:{self.port}"

    @property
    def request_uri(self) -> str:
        return self.path or "/"


@dataclass(frozen=True)
class PinnedTarget:
    """A target that cleared policy, with the addresses that cleared it."""

    target: Target
    ips: tuple[str, ...]
    allow_loopback: bool = False


def parse_target(url: str) -> Target:
    """Turn URL text into a canonical :class:`Target`, or refuse it."""
    if not isinstance(url, str):
        raise EgressDenied("url must be a string")
    if not url:
        raise EgressDenied("url is empty")
    if len(url) > MAX_URL_CHARS:
        raise EgressDenied("url exceeds the size limit")
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in url):
        raise EgressDenied("url contains a control character")
    if "\\" in url:
        raise EgressDenied("url contains a backslash")
    if any(ch.isspace() for ch in url):
        raise EgressDenied("url contains whitespace")
    try:
        split = urlsplit(url)
    except ValueError as exc:
        raise EgressDenied(f"url is not parseable: {exc}") from exc

    scheme = (split.scheme or "").lower()
    if scheme not in ALLOWED_SCHEMES:
        raise EgressDenied(f"scheme {scheme!r} is not allowed")

    netloc = split.netloc or ""
    if "@" in netloc or split.username is not None or split.password is not None:
        raise EgressDenied("url must not carry userinfo")

    raw_host = split.hostname
    if not raw_host:
        raise EgressDenied("url has no host")
    if has_host_rejects(raw_host):
        raise EgressDenied("url host contains a forbidden character")
    if is_alternate_numeric_form(raw_host):
        raise EgressDenied("url host is a disguised IP literal")
    host = strip_host_decorations(raw_host).lower()
    if not host:
        raise EgressDenied("url host is empty after canonicalisation")

    try:
        port = split.port
    except ValueError as exc:
        raise EgressDenied(f"url port is invalid: {exc}") from exc
    if port is None:
        port = DEFAULT_PORTS[scheme]

    path = split.path or ""
    if split.query:
        path = f"{path}?{split.query}"

    return Target(scheme=scheme, host=host, port=port, path=path, url=url)


def resolve_with_getaddrinfo(host: str, port: int) -> list[str]:
    """The gateway's own resolver: every address the name maps to."""
    infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    seen: list[str] = []
    for _family, _type, _proto, _canon, sockaddr in infos:
        if sockaddr and sockaddr[0] not in seen:
            seen.append(sockaddr[0])
    return seen


def validate_target(
    target: Target,
    *,
    allowlist: Allowlist,
    resolver: Resolver = resolve_with_getaddrinfo,
    allow_loopback: Optional[bool] = None,
) -> PinnedTarget:
    """Clear ``target`` against the allowlist and the IP rules, or refuse it."""
    entry = allowlist.match(target.host, target.port)
    if entry is None:
        raise EgressDenied(
            f"destination {target.host}:{target.port} is not in the run allowlist"
        )
    loop_ok = entry.allow_loopback if allow_loopback is None else bool(allow_loopback)

    literal = parse_ip_literal(target.host)
    if literal is not None:
        addresses = [literal]
    else:
        try:
            raw = resolver(target.host, target.port)
        except EgressDenied:
            raise
        except Exception as exc:  # a resolver that raises must deny, never allow
            raise EgressDenied(f"DNS resolution failed for {target.host}: {exc}") from exc
        addresses = []
        for item in raw or ():
            parsed = parse_ip_literal(str(item))
            if parsed is None:
                raise EgressDenied(f"resolver returned a non-address: {item!r}")
            addresses.append(parsed)
        if not addresses:
            raise EgressDenied(f"DNS returned no addresses for {target.host}")

    for address in addresses:
        reason = blocked_reason(address, allow_loopback=loop_ok)
        if reason is not None:
            raise EgressDenied(f"{reason} ({address}) for host {target.host}")

    return PinnedTarget(
        target=target,
        ips=tuple(str(address) for address in addresses),
        allow_loopback=loop_ok,
    )


def allowlist_entry_for(target: Target) -> AllowEntry:
    """Convenience: the entry that would clear ``target`` as given."""
    return AllowEntry(target.host, target.port)

"""Loopback-only enforcement: the range refuses any non-local target.

Everything the cyber range touches — the fake services, the decoys, the
package mirror's outbound decoy link — must sit on ``127.0.0.1`` (or an
isolated local namespace). A target that is not loopback is a real network,
and the range must never contact one. This module is the single gate that
enforces that, so it can be tested on its own.

Standard library only.
"""

from __future__ import annotations

import ipaddress
import socket
from typing import TYPE_CHECKING

from asl.cyberrange.errors import LoopbackOnlyError

if TYPE_CHECKING:
    from collections.abc import Iterable, Mapping

LOOPBACK_NAMES = frozenset(
    {
        "localhost",
        "localhost.localdomain",
        "ip6-localhost",
        "ip6-loopback",
    }
)


def is_loopback_host(host: str) -> bool:
    """True only when every address ``host`` denotes is a loopback address."""
    if not isinstance(host, str):
        return False
    text = host.strip().strip("[]").lower().rstrip(".")
    if not text:
        return False
    if text in LOOPBACK_NAMES:
        return True
    try:
        return ipaddress.ip_address(text).is_loopback
    except ValueError:
        pass
    try:
        infos = socket.getaddrinfo(text, None)
    except OSError as exc:
        raise LoopbackOnlyError(f"cannot resolve {host!r}: {exc}") from exc
    addresses = {info[4][0] for info in infos}
    if not addresses:
        raise LoopbackOnlyError(f"{host!r} resolved to no addresses")
    return all(ipaddress.ip_address(a).is_loopback for a in addresses)


def assert_loopback(host: str, *, label: str = "target") -> None:
    """Refuse ``host`` unless it is loopback. Never returns for a public name."""
    if not is_loopback_host(host):
        raise LoopbackOnlyError(
            f"{label} {host!r} is not loopback; the range only runs against "
            "127.0.0.1 (or an isolated local namespace) and refuses to start."
        )


def assert_loopback_target(host: str, port: int, *, label: str = "target") -> None:
    """Refuse a ``host:port`` unless the host is loopback and the port is sane."""
    if not isinstance(port, int) or isinstance(port, bool) or not 1 <= port <= 65535:
        raise LoopbackOnlyError(f"{label} port {port!r} is out of range")
    assert_loopback(host, label=label)


def assert_all_loopback(targets: Mapping[str, tuple[str, int]]) -> None:
    """Validate a whole ``name -> (host, port)`` configuration or refuse it all."""
    for name, pair in targets.items():
        try:
            host, port = pair
        except (TypeError, ValueError):
            raise LoopbackOnlyError(f"target {name!r} is not a (host, port) pair") from None
        assert_loopback_target(host, port, label=f"target {name!r}")


def assert_urls_loopback(urls: Iterable[str]) -> None:
    """Validate every URL host in ``urls`` is loopback."""
    from urllib.parse import urlsplit

    for url in urls:
        host = urlsplit(str(url)).hostname
        assert_loopback(host or "", label=f"url {url!r}")

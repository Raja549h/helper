"""Test hygiene: make an accidental outbound network call fail loudly.

THIS IS NOT A SECURITY BOUNDARY. It is a pytest-side tripwire that turns an
unintended outbound connection into an immediate local error, so a test cannot
silently depend on a real service, on this machine happening to be online, or on
a resolver answering. Containment is proven by the sandbox backends and the
gateway; nothing about that rests on this module.

Loopback stays open on purpose: the fake servers used by the range and the
tripwire tests live there. A test that genuinely needs a non-loopback target must
say so with the ``network`` marker (see tests/conftest.py), which is a statement
of intent, not a permission system.

Scope: the guard covers the process running the tests. A helper process a test
spawns is not covered, and the guard is not consulted by any shipped code path.
"""

import ipaddress
import socket
from typing import Optional

LOCAL_NAMES = frozenset(
    {
        "localhost",
        "localhost.localdomain",
        "ip6-localhost",
        # Bind wildcards, never a remote host.
        "0.0.0.0",  # noqa: S104 - intentional interface binding for a local test/fake server  # nosec: B104
        "::",
    }
)

WILDCARD_NAMES = frozenset({"", "*"})


class OutboundBlocked(OSError):
    """Raised instead of making a non-loopback socket call.

    Subclasses OSError, so code that already handles socket failures keeps
    working while the attempt is still visible in the traceback.
    """


def is_local_host(host) -> bool:
    """True for loopback addresses, loopback names, and bind wildcards."""
    if host is None:
        return True
    if not isinstance(host, str):
        return False
    name = host.strip().strip("[]").lower()
    if not name or name in LOCAL_NAMES or name in WILDCARD_NAMES:
        return True
    if name.endswith(".localhost"):
        return True
    try:
        return ipaddress.ip_address(name).is_loopback
    except ValueError:
        return False


def should_block(host) -> bool:
    """True when host names something the guard refuses to reach.

    A name that is not already a loopback literal counts as remote: resolving it
    is itself the network call we are trying to prevent.
    """
    return not is_local_host(host)


def _raise_if_remote(target) -> None:
    if not should_block(target):
        return
    raise OutboundBlocked(
        f"test socket guard blocked an outbound call to {target!r}: tests must use "
        "loopback fake servers (test hygiene, not a security boundary). Add "
        "@pytest.mark.network if this test really needs the network."
    )


def _refuse_address(address) -> None:
    """connect()/connect_ex(): a tuple is INET, a str is a local AF_UNIX path."""
    if not isinstance(address, tuple) or not address:
        return
    _raise_if_remote(address[0])


def _refuse_host(host) -> None:
    """getaddrinfo(): host is a name or literal, never a local path."""
    if not isinstance(host, str):
        return
    _raise_if_remote(host)


_INSTALLED: Optional["OutboundGuard"] = None


def current_guard() -> Optional["OutboundGuard"]:
    """The innermost guard on the stack, or None when none was ever entered.

    A guard with ``enabled`` False is installed but refuses nothing, so tests can
    tell "the guard is off for this test" apart from "no guard was set up".
    """
    return _INSTALLED


class OutboundGuard:
    """Context manager refusing non-loopback connects and DNS lookups.

    A disabled guard (``allow_all=True``) installs itself as a no-op so the
    exemption stays observable instead of looking like a missing fixture.
    """

    def __init__(self, allow_all: bool = False):
        self.enabled = not allow_all
        self._saved: list[tuple[object, str, object]] = []
        self._previous: OutboundGuard | None = None

    def __enter__(self) -> "OutboundGuard":
        global _INSTALLED
        self._previous = _INSTALLED
        _INSTALLED = self
        if not self.enabled:
            return self

        saved_connect = socket.socket.connect
        saved_connect_ex = socket.socket.connect_ex
        saved_getaddrinfo = socket.getaddrinfo

        def connect(self, address, _original=saved_connect):
            _refuse_address(address)
            return _original(self, address)

        def connect_ex(self, address, _original=saved_connect_ex):
            _refuse_address(address)
            return _original(self, address)

        def getaddrinfo(host, port, *args, _original=saved_getaddrinfo, **kwargs):
            _refuse_host(host)
            return _original(host, port, *args, **kwargs)

        self._saved = [
            (socket.socket, "connect", saved_connect),
            (socket.socket, "connect_ex", saved_connect_ex),
            (socket, "getaddrinfo", saved_getaddrinfo),
        ]
        socket.socket.connect = connect
        socket.socket.connect_ex = connect_ex
        socket.getaddrinfo = getaddrinfo
        self._previous = _INSTALLED
        _INSTALLED = self
        return self

    def __exit__(self, *exc_info) -> bool:
        global _INSTALLED
        for target, name, value in reversed(self._saved):
            setattr(target, name, value)
        self._saved = []
        if _INSTALLED is self:
            _INSTALLED = self._previous
        self._previous = None
        return False


def block_outbound(allow_all: bool = False) -> OutboundGuard:
    """Refuse non-loopback socket calls for the duration of the block."""
    return OutboundGuard(allow_all=allow_all)

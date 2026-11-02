"""Shared HTTP-edge guards for the localhost gateway (Group 1, items 1.2, 1.4).

Both the MCP proxy and the dashboard sit behind the same loopback-only edge, so
Host/Origin parsing and the pre-authentication limiter live here once instead of
being re-implemented per module.

Rules enforced:
* Authority parsing never raises on junk input -- callers get a bool or a
  ValueError they turn into 403, never a 500.
* Origin validation is an exact (scheme, hostname, port) comparison against the
  request's own Host, with no prefix matching and no hardcoded port whitelist.
* Loopback client checks understand IPv6, including the bare ``::1`` a socket
  reports (bracket-less) and the ``testclient`` name TestClient injects.
* The pre-auth limiter is bounded in both time and memory: fixed window per
  source, and at most ``max_sources`` sources retained (LRU eviction).
"""

import ipaddress
import threading
import time
from collections import OrderedDict, deque
from urllib.parse import urlparse

#: Hostnames the loopback-only edge serves. ``testserver``/``testclient`` are
#: what Starlette's TestClient presents.
LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1", "testserver", "testclient"})

#: Paths that must stay answerable under load (liveness/readiness probes).
UNLIMITED_PATHS = frozenset({"/healthz", "/readyz"})


def parse_host_authority(value: str) -> tuple[str, int | None]:
    """Split a Host header or bare authority into (lowercased host, port|None).

    Handles IPv6 literals with (``[::1]:8765``) and without (``::1``) brackets.
    Raises ValueError for anything malformed so callers can choose 403 over 500.
    """
    if not value:
        raise ValueError("empty authority")

    if value.startswith("["):
        end = value.find("]")
        if end == -1:
            raise ValueError("unterminated IPv6 literal")
        host = value[1:end]
        rest = value[end + 1 :]
        if not rest:
            return host.lower(), None
        if not rest.startswith(":"):
            raise ValueError("trailing junk after IPv6 literal")
        return host.lower(), _parse_port(rest[1:])

    # A bare IPv6 literal contains several colons; a host:port contains one.
    if value.count(":") > 1:
        return value.lower(), None

    host, separator, port_text = value.partition(":")
    if not host:
        raise ValueError("empty host")
    return host.lower(), _parse_port(port_text) if separator else None


def _parse_port(port_text: str) -> int:
    if not port_text.isdigit():
        raise ValueError("non-numeric port")
    port = int(port_text)
    if not 0 < port <= 65535:
        raise ValueError("port out of range")
    return port


def _default_port(scheme: str) -> int:
    return 443 if scheme == "https" else 80


def origin_matches_request(origin: str, host_header: str, scheme: str) -> bool:
    """True only when Origin equals this request's (scheme, host, port) exactly.

    Returns False -- never raises -- for malformed Origin or Host values.
    """
    try:
        parsed = urlparse(origin)
        origin_host = parsed.hostname
        origin_scheme = parsed.scheme
        origin_port = parsed.port
        target_host, target_port = parse_host_authority(host_header or "")
    except ValueError:
        return False

    if not origin_host or origin_scheme not in ("http", "https"):
        return False
    if origin_scheme != scheme:
        return False
    if origin_host.lower() != target_host:
        return False
    return (origin_port or _default_port(origin_scheme)) == (
        target_port or _default_port(scheme)
    )


def is_loopback_client(client_ip: str) -> bool:
    """True when the socket peer is a loopback address (IPv4, IPv6, or test)."""
    if not client_ip:
        return False
    candidate = client_ip.strip().strip("[]")
    if candidate in LOOPBACK_HOSTS:
        return True
    try:
        return ipaddress.ip_address(candidate).is_loopback
    except ValueError:
        return False


class PreAuthRateLimiter:
    """Fixed-window, per-source request budget with a bounded source table.

    Applies before authentication so an unauthenticated flood cannot grow
    server state or reach the (expensive) token verification path.
    """

    def __init__(self, *, max_requests: int, window_seconds: float, max_sources: int) -> None:
        if max_requests < 1 or max_sources < 1 or window_seconds <= 0:
            raise ValueError("limiter bounds must be positive")
        self.max_requests = max_requests
        self.window_seconds = float(window_seconds)
        self.max_sources = max_sources
        self._hits: OrderedDict[str, deque[float]] = OrderedDict()
        self._lock = threading.Lock()

    def allow(self, source: str, now: float | None = None) -> bool:
        """Record one request from ``source``; False when its budget is spent."""
        moment = time.monotonic() if now is None else now
        cutoff = moment - self.window_seconds
        with self._lock:
            hits = self._hits.get(source)
            if hits is None:
                hits = deque()
                self._hits[source] = hits
                while len(self._hits) > self.max_sources:
                    self._hits.popitem(last=False)
            else:
                while hits and hits[0] <= cutoff:
                    hits.popleft()
                self._hits.move_to_end(source)
            if len(hits) >= self.max_requests:
                return False
            hits.append(moment)
            return True

    def retry_after(self, source: str, now: float | None = None) -> float:
        """Seconds until the oldest hit from ``source`` leaves the window."""
        moment = time.monotonic() if now is None else now
        with self._lock:
            hits = self._hits.get(source)
            if not hits:
                return 0.0
            return max(0.0, hits[0] + self.window_seconds - moment)

    def sources(self) -> int:
        """Number of source keys currently retained (memory bound check)."""
        with self._lock:
            return len(self._hits)

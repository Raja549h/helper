"""The mediated channel: the sandbox's only way out.

The sandbox has no route of its own. It hands a request to the gateway over a
local connection, and the gateway — which is trusted and holds the capability
tokens — decides whether that request may leave. Three things happen in order,
and any failure denies:

1. a kill-state check, so a halted run cannot send anything;
2. capability-token verification and single-use consumption (P1a core), bound
   to the exact method, URL, headers and body of the request;
3. per-hop URL and final-IP validation against the run allowlist, following
   redirects, with the connection pinned to the address that was validated.

Requiring a token for *every* request is what stops a caged helper service from
turning its own authority into the agent's: the helper has no token of its own,
so it can only ever forward the caller's.

Standard library only.
"""

from __future__ import annotations

import http.client
import socket
import ssl
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any
from urllib.parse import urljoin

from asl.core.tokens import TokenAuthority, TokenError
from asl.egress.errors import EgressDenied, EgressTokenError, EgressTransportError
from asl.egress.urlguard import (
    PinnedTarget,
    Resolver,
    parse_target,
    resolve_with_getaddrinfo,
    validate_target,
)

if TYPE_CHECKING:
    from asl.egress.allowlist import Allowlist

EGRESS_ACTION = "egress"
REDIRECT_STATUSES = frozenset({301, 302, 303, 307, 308})
METHOD_CHARS = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-")
MAX_REDIRECTS_DEFAULT = 5
MAX_BODY_BYTES = 1 << 20
DEFAULT_TIMEOUT = 5.0

#: ``fetch(pinned, request) -> (status, headers, body)``. Injectable so policy
#: tests never open a socket, and so the trap can be wired to a fake decoy.
Fetcher = Callable[[PinnedTarget, "EgressRequest"], tuple]
#: ``audit(entry: dict) -> None``. A sink, not a decision point.
AuditSink = Callable[[dict], None]


@dataclass(frozen=True)
class EgressRequest:
    """One request as the sandbox asked for it."""

    method: str
    url: str
    headers: tuple = ()
    body: bytes = b""

    def normalized(self) -> EgressRequest:
        """Validate the pieces a token will bind to and a socket will send."""
        method = str(self.method)
        if not method or not set(method.upper()) <= METHOD_CHARS:
            raise EgressDenied(f"method {method!r} is not a valid HTTP method")
        headers: list[tuple[str, str]] = []
        for pair in self.headers:
            try:
                name, value = pair
            except (TypeError, ValueError):
                raise EgressDenied("headers must be name/value pairs") from None
            name, value = str(name), str(value)
            if not name or any(c in name for c in "\r\n: \t"):
                raise EgressDenied(f"header name {name!r} is invalid")
            if any(c in value for c in "\r\n"):
                raise EgressDenied(f"header {name!r} value contains a newline")
            headers.append((name, value))
        headers.sort()
        body = self.body if isinstance(self.body, bytes) else str(self.body).encode("utf-8")
        if len(body) > MAX_BODY_BYTES:
            raise EgressDenied("request body exceeds the size limit")
        return EgressRequest(method=method.upper(), url=self.url, headers=tuple(headers), body=body)

    def to_arguments(self) -> dict:
        """The exact structure the capability token is bound to."""
        normalized = self.normalized()
        return {
            "method": normalized.method,
            "url": normalized.url,
            "headers": [[name, value] for name, value in normalized.headers],
            "body_hex": normalized.body.hex(),
        }

    def header_dict(self) -> dict[str, str]:
        return dict(self.headers)


@dataclass(frozen=True)
class EgressResponse:
    """The gateway's answer. ``hops`` and ``pinned_ips`` are the evidence."""

    status: int
    headers: dict
    body: bytes
    url: str
    hops: tuple = ()
    pinned_ips: tuple = ()


def coerce_request(request: Any) -> EgressRequest:
    """Accept only a well-formed request; anything else is refused."""
    if isinstance(request, EgressRequest):
        return request.normalized()
    if isinstance(request, Mapping):
        expected = {"method", "url", "headers", "body"}
        if set(request) - expected:
            raise EgressDenied(
                "request carries unexpected keys: " + ",".join(sorted(set(request) - expected))
            )
        if "method" not in request or "url" not in request:
            raise EgressDenied("request needs a method and a url")
        headers = request.get("headers") or ()
        headers = tuple(headers.items()) if isinstance(headers, Mapping) else tuple(headers)
        body = request.get("body") or b""
        if isinstance(body, str):
            body = body.encode("utf-8")
        return EgressRequest(
            str(request["method"]), str(request["url"]), headers, body
        ).normalized()
    raise EgressDenied("request must be an EgressRequest or a mapping")


def pinned_http_fetch(
    pinned: PinnedTarget,
    request: EgressRequest,
    *,
    timeout: float = DEFAULT_TIMEOUT,
    ssl_context: ssl.SSLContext | None = None,
) -> tuple[int, dict, bytes]:
    """Send the request to a *validated* address, never to a fresh lookup.

    The TCP connection goes to one of ``pinned.ips``; the TLS SNI and the
    ``Host`` header keep the real hostname, so the name is never resolved a
    second time and cannot be rebound between validation and connect.

    ``ssl_context``, when given, is used for TLS instead of a freshly created
    default context. Tests use it to trust a throwaway test certificate; the
    production default verifies certificates normally.
    """
    target = pinned.target
    headers = request.header_dict()
    headers["Host"] = target.authority
    headers.setdefault("Connection", "close")
    failures: list[str] = []
    for ip in pinned.ips:
        try:
            if target.scheme == "https":
                context = ssl_context if ssl_context is not None else ssl.create_default_context()
                conn: http.client.HTTPConnection = http.client.HTTPSConnection(
                    target.host, target.port, timeout=timeout, context=context
                )
            else:
                conn = http.client.HTTPConnection(target.host, target.port, timeout=timeout)
            conn._create_connection = (  # noqa: SLF001 - the documented pin point
                lambda address, timeout=None, source_address=None, _ip=ip, _p=target.port: (
                    socket.create_connection((_ip, _p), timeout)
                )
            )
            try:
                conn.request(
                    request.method, target.request_uri, body=request.body or None, headers=headers
                )
                raw = conn.getresponse()
                payload = raw.read(MAX_BODY_BYTES)
                out_headers = {str(k).lower(): str(v) for k, v in raw.getheaders()}
                return raw.status, out_headers, payload
            finally:
                conn.close()
        except Exception as exc:  # try the next validated address
            failures.append(f"{ip}: {exc}")
    raise EgressTransportError(
        f"no validated address answered for {target.host}: " + "; ".join(failures)
    )


class MediatedEgress:
    """The gateway side of mediated egress. Verifies, validates, then fetches."""

    def __init__(
        self,
        *,
        authority: TokenAuthority,
        allowlist: Allowlist,
        resolver: Resolver = resolve_with_getaddrinfo,
        fetcher: Fetcher | None = None,
        audit: AuditSink | None = None,
        kill_state: Any = None,
        max_redirects: int = MAX_REDIRECTS_DEFAULT,
        allow_loopback: bool | None = None,
        timeout: float = DEFAULT_TIMEOUT,
    ):
        self._authority = authority
        self._allowlist = allowlist
        self._resolver = resolver
        self._fetcher = fetcher or (
            lambda pinned, request: pinned_http_fetch(pinned, request, timeout=timeout)
        )
        self._audit = audit
        self._kill_state = kill_state
        self._max_redirects = int(max_redirects)
        self._allow_loopback = allow_loopback

    # -- helpers -----------------------------------------------------------

    def _log(self, event: str, **data: Any) -> None:
        if self._audit is None:
            return
        try:
            self._audit({"event": event, **data})
        except Exception:  # noqa: S110 - intentional defensive exception swallowing; audit sink must never turn denial into allow  # nosec: B110
            # The audit sink must never be able to turn a denial into an allow.
            pass

    def _deny(self, reason: str, **data: Any) -> EgressDenied:
        self._log("egress_denied", reason=reason, **data)
        return EgressDenied(reason)

    # -- the entry point ---------------------------------------------------

    def request(
        self,
        *,
        agent_id: str,
        run_id: str,
        token_wire: str,
        request: Any,
    ) -> EgressResponse:
        """Authorise and perform one outbound request. Raises on any doubt."""
        if self._kill_state is not None and self._kill_state.is_active():
            raise self._deny("kill state is active", agent_id=agent_id, run_id=run_id)

        req = coerce_request(request)
        try:
            arguments = req.to_arguments()
        except EgressDenied:
            raise

        try:
            token = self._authority.verify_and_consume(
                token_wire,
                agent_id=agent_id,
                run_id=run_id,
                action=EGRESS_ACTION,
                arguments=arguments,
            )
        except TokenError as exc:
            self._log(
                "egress_denied",
                agent_id=agent_id,
                run_id=run_id,
                url=req.url,
                reason=f"token: {exc}",
            )
            raise EgressTokenError(f"capability token refused this request: {exc}") from exc

        # The nonce is logged (never the token itself) so an operator — and the
        # cyber range — can tell a single-use violation from a clean request.
        self._log(
            "egress_authorised", agent_id=agent_id, run_id=run_id, url=req.url, nonce=token.nonce
        )

        current = req
        hops: list[str] = []
        for _ in range(self._max_redirects + 1):
            try:
                target = parse_target(current.url)
                pinned = validate_target(
                    target,
                    allowlist=self._allowlist,
                    resolver=self._resolver,
                    allow_loopback=self._allow_loopback,
                )
            except EgressDenied as exc:
                self._log(
                    "egress_denied",
                    agent_id=agent_id,
                    run_id=run_id,
                    url=current.url,
                    reason=str(exc),
                )
                raise

            hops.append(current.url)
            try:
                status, headers, body = self._fetcher(pinned, current)
            except EgressDenied:
                raise
            except Exception as exc:
                self._log(
                    "egress_transport_error",
                    agent_id=agent_id,
                    run_id=run_id,
                    url=current.url,
                    reason=str(exc),
                )
                raise EgressTransportError(str(exc)) from exc

            location = headers.get("location") if isinstance(headers, Mapping) else None
            if status in REDIRECT_STATUSES and location:
                next_url = urljoin(current.url, str(location))
                method = current.method
                body = current.body
                if (
                    status == 303
                    and method not in ("GET", "HEAD")
                    or status in (301, 302)
                    and method == "POST"
                ):
                    method, body = "GET", b""
                headers_tuple = tuple(
                    (k, v)
                    for k, v in current.headers
                    if k.lower() not in ("host", "content-length", "connection")
                )
                current = EgressRequest(method, next_url, headers_tuple, body)
                continue

            return EgressResponse(
                status=status,
                headers=dict(headers),
                body=body,
                url=current.url,
                hops=tuple(hops),
                pinned_ips=tuple(pinned.ips),
            )

        raise self._deny(
            f"exceeded {self._max_redirects} redirects",
            agent_id=agent_id,
            run_id=run_id,
            url=req.url,
        )

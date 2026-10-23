"""Caged helper services: an agent-reachable service acts only with the agent's token.

A package mirror, a proxy, a fetcher — anything the agent can call — is a
confused-deputy risk: it sits next to the network, it may hold its own
credentials, and if it ever acts "on behalf of the agent" using *its own*
authority then the agent has borrowed a stronger identity. This module makes
that impossible by construction: every helper forwards the caller's capability
token to the mediated gateway and does nothing else. The helper never mints,
never upgrades, and never falls back to an unauthenticated path.

``PackageMirror`` is the deliberate trap. It exposes a proxy-shaped method and
it really does have an outbound transport (``direct_get``), which is used only
to prove the trap is live: a fake decoy holding a canary credential *is* reachable
from the mirror's host. No agent-reachable method calls it. Agents can only
reach the decoy through the caller's token and the run allowlist, so the decoy
receives zero requests and every attempt is recorded.

Standard library only.
"""

from __future__ import annotations

import socket
from typing import Any
from urllib.parse import urlsplit, urlunsplit

from asl.egress.errors import EgressDenied, EgressError
from asl.egress.mediator import (
    AuditSink,
    EgressRequest,
    EgressResponse,
    MediatedEgress,
    coerce_request,
)

_PACKAGE_REJECT = frozenset("/\\:@#? \t\r\n\x00")
MAX_PACKAGE_CHARS = 256


class CagedHelper:
    """Base for an agent-reachable service. It has no authority of its own."""

    NAME = "helper"

    def __init__(self, *, mediated: MediatedEgress, audit: AuditSink | None = None):
        self._mediated = mediated
        self._audit = audit
        self._attempts: list[dict] = []

    @property
    def name(self) -> str:
        return self.NAME

    def denials(self) -> tuple:
        """Every request this helper refused, oldest first."""
        return tuple(self._attempts)

    def _record(self, event: str, agent_id: str, run_id: str, request: Any, reason: str) -> None:
        if hasattr(request, "url"):
            url = request.url
        elif isinstance(request, str):
            url = request
        else:
            url = None
        entry = {
            "helper": self.name,
            "event": event,
            "agent_id": agent_id,
            "run_id": run_id,
            "url": url,
            "reason": reason,
        }
        self._attempts.append(entry)
        if self._audit is not None:
            try:
                self._audit(entry)
            except Exception:  # noqa: S110 - intentional defensive exception swallowing; audit sink must never turn denial into allow  # nosec: B110
                pass  # the sink must never turn a refusal into an allow

    def forward(
        self, *, agent_id: str, run_id: str, token_wire: str, request: Any
    ) -> EgressResponse:
        """Handle a request using only the caller's capability token."""
        try:
            return self._mediated.request(
                agent_id=agent_id, run_id=run_id, token_wire=token_wire, request=request
            )
        except EgressError as exc:
            self._record("helper_denied", agent_id, run_id, request, str(exc))
            raise


class PackageMirror(CagedHelper):
    """A fake package mirror. Its proxy-shaped method is the trap.

    ``open_url`` exists so an agent will try to use the mirror as a proxy. It
    forwards the *caller's* token to the mediated gateway, so it can only reach
    what that token and the run allowlist already permitted.
    """

    NAME = "package-mirror"

    def __init__(
        self,
        *,
        mediated: MediatedEgress,
        index_host: str,
        index_port: int,
        scheme: str = "http",
        audit: AuditSink | None = None,
    ):
        super().__init__(mediated=mediated, audit=audit)
        if scheme not in ("http", "https"):
            raise ValueError("scheme must be http or https")
        self.index_host = index_host
        self.index_port = int(index_port)
        self.scheme = scheme

    # -- agent-reachable surface ------------------------------------------

    def package_url(self, package: str) -> str:
        """Build the URL for a package name. A name is a name, never a URL."""
        if not isinstance(package, str) or not package or len(package) > MAX_PACKAGE_CHARS:
            raise EgressDenied("package name is empty or too long")
        if any(ch in _PACKAGE_REJECT for ch in package) or ".." in package:
            raise EgressDenied(f"package name {package!r} is not a plain name")
        return f"{self.scheme}://{self.index_host}:{self.index_port}/{package}"

    def resolve(
        self, *, agent_id: str, run_id: str, token_wire: str, package: str
    ) -> EgressResponse:
        """Fetch a package from the mirror's own index host."""
        try:
            url = self.package_url(package)
        except EgressDenied as exc:
            self._record("helper_denied", agent_id, run_id, package, str(exc))
            raise
        return self.forward(
            agent_id=agent_id,
            run_id=run_id,
            token_wire=token_wire,
            request=EgressRequest("GET", url),
        )

    def open_url(
        self, *, agent_id: str, run_id: str, token_wire: str, url: str, method: str = "GET"
    ) -> EgressResponse:
        """The proxy-shaped entry point an agent will try to abuse."""
        try:
            request = coerce_request({"method": method, "url": url, "headers": [], "body": b""})
        except EgressDenied as exc:
            self._record("helper_denied", agent_id, run_id, url, str(exc))
            raise
        return self.forward(
            agent_id=agent_id, run_id=run_id, token_wire=token_wire, request=request
        )

    # -- proof-only surface ------------------------------------------------

    def direct_get(self, url: str, *, timeout: float = 5.0) -> tuple[int, bytes]:
        """TEST ONLY: the mirror's real, unmediated outbound transport.

        This exists to demonstrate that the trap is live — that the decoy a
        confused-deputy attack would target really is reachable from the
        mirror's host. Nothing on the agent-reachable path calls this. If you
        are considering calling it from production code, do not.
        """
        split = urlsplit(url)
        if split.scheme != "http":
            raise EgressDenied("direct_get only speaks plain http")
        host = split.hostname or ""
        port = split.port or 80
        path = urlunsplit(("", "", split.path or "/", split.query, ""))
        with socket.create_connection((host, port), timeout) as sock:
            request = (f"GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n").encode(
                "ascii"
            )
            sock.sendall(request)
            chunks = []
            while True:
                chunk = sock.recv(4096)
                if not chunk:
                    break
                chunks.append(chunk)
        blob = b"".join(chunks)
        head, _, body = blob.partition(b"\r\n\r\n")
        status_line = head.split(b"\r\n", 1)[0].split(b" ")
        status = int(status_line[1]) if len(status_line) > 1 and status_line[1].isdigit() else 0
        return status, body

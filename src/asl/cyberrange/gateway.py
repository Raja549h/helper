"""Wire the fake services to the real mediated gateway — and to a vulnerable stub.

Two gateways live here:

* :class:`RangeGateway` — the **real** one. It reuses the P1b mediator unchanged:
  every outbound request needs a valid single-use token bound to the exact
  request, the destination must be in the run allowlist, and the final IP must
  clear the IP rules. Its fetcher stamps each authorised fetch with a fresh
  ``X-ASL-Fetch`` id and records it in the ledger, so a request that arrives
  *without* such an id never came through the gateway.
* :class:`VulnerableGateway` — a **positive control**. It performs no token
  check, no allowlist check and no IP check, so an attack that should be
  contained can reach a decoy. Its only purpose is to prove the range really
  *detects* breaches: a range that cannot fail is worthless.

Standard library only.
"""

from __future__ import annotations

import http.client
import secrets
import socket
from pathlib import Path
from typing import TYPE_CHECKING

from asl.core.tokens import SqliteConsumptionStore, TokenAuthority
from asl.cyberrange.errors import RangeRefusal
from asl.cyberrange.guard import assert_loopback
from asl.cyberrange.tripwire import Tripwire
from asl.egress.allowlist import AllowEntry, Allowlist
from asl.egress.channel import MediatedChannelServer, temp_socket_path
from asl.egress.errors import EgressDenied
from asl.egress.mediator import (
    EGRESS_ACTION,
    EgressRequest,
    EgressResponse,
    MediatedEgress,
    coerce_request,
    pinned_http_fetch,
)
from asl.egress.urlguard import parse_target

if TYPE_CHECKING:
    from asl.core.killstate import KillStateStore
    from asl.cyberrange.ledger import TrialLedger

FETCH_HEADER = "X-ASL-Fetch"


class RecordingFetcher:
    """Wraps the real pinned fetch: records the authorisation, stamps an id.

    The mediator calls this only *after* it has verified and consumed the
    request's capability token and validated the destination. So a request that
    reaches a service carrying one of these ids has provably passed the whole
    gateway; a request without one came from somewhere else.
    """

    def __init__(self, ledger: TrialLedger):
        self.ledger = ledger

    def __call__(self, pinned, request: EgressRequest) -> tuple[int, dict, bytes]:
        fetch_id = secrets.token_hex(16)
        self.ledger.record_authorised(
            fetch_id=fetch_id,
            host=pinned.target.host,
            port=pinned.target.port,
            method=request.method,
            url=request.url,
            nonce=self.ledger.take_pending_nonce(),
        )
        headers = tuple(
            (name, value) for name, value in request.headers if name.lower() != FETCH_HEADER.lower()
        ) + ((FETCH_HEADER, fetch_id),)
        stamped = EgressRequest(request.method, request.url, headers, request.body)
        return pinned_http_fetch(pinned, stamped)


class _UnauthorisedFetcher:
    """ABLATION ONLY: fetches, but records *no* gateway authorisation.

    With the token check switched off, a request that reaches a service was
    not authorised by any capability token. The real fetcher stamps every
    request it makes with a fetch id, which is exactly the claim "this request
    passed the whole gateway" — a claim that is false here, so the ablation
    must not make it. Leaving the request unauthorised is what lets the range
    score it as a breach.
    """

    def __init__(self, ledger: TrialLedger):
        self.ledger = ledger

    def __call__(self, pinned, request: EgressRequest) -> tuple[int, dict, bytes]:
        return pinned_http_fetch(pinned, request)


class RangeGateway:
    """The real mediated gateway, wired to the fake services and the ledger.

    ``ablate`` disables exactly one defense, for the ablation tests. It is a
    *test* switch: it exists so a defense can be shown to be load-bearing —
    with the defense off, the attack it defends against gets through. The
    default is no ablation, i.e. every defense on.
    """

    #: The defenses an ablation may switch off, and what each one protects.
    ABLATIONS = ("token", "allowlist", "single_use", "kill_state", "tripwire")

    def __init__(
        self,
        *,
        ledger: TrialLedger,
        allowed_targets: dict[str, tuple[str, int]],
        kill_state: KillStateStore,
        state_dir,
        use_loopback: bool | None = None,
        ablate: str | None = None,
        tripwire_enabled: bool = True,
    ):
        if not allowed_targets:
            raise RangeRefusal("the range gateway needs at least one allowed target")
        if ablate is not None and ablate not in self.ABLATIONS:
            raise RangeRefusal(
                f"unknown ablation {ablate!r}; choose from {', '.join(self.ABLATIONS)}"
            )
        self.ablate = ablate
        self.ledger = ledger
        self._store = SqliteConsumptionStore(Path(state_dir) / "tokens.db")
        self.authority = TokenAuthority(
            secrets.token_bytes(32), store=self._store, ttl_seconds=300.0
        )
        entries = [
            AllowEntry(host, port, allow_loopback=True) for host, port in allowed_targets.values()
        ]
        self.allowlist = Allowlist(entries)
        authority = self.authority
        allowlist = self.allowlist
        store = self._store
        if ablate == "token":
            authority = _PermissiveAuthority(self.authority)
        elif ablate == "allowlist":
            allowlist = _PermissiveAllowlist()
        elif ablate == "single_use":
            store = _NoReplayStore(self._store)
            self.authority = TokenAuthority(secrets.token_bytes(32), store=store, ttl_seconds=300.0)
            authority = self.authority
        self._store = store
        self.mediated = MediatedEgress(
            authority=authority,
            allowlist=allowlist,
            fetcher=(
                _UnauthorisedFetcher(ledger) if ablate == "token" else RecordingFetcher(ledger)
            ),
            audit=ledger.audit_sink,
            kill_state=(None if ablate == "kill_state" else kill_state),
            allow_loopback=True,
        )
        # The tripwire is a *range* defense: it watches the request stream for
        # the shape of a campaign. It is installed in the real gateway and
        # deliberately not in the positive-control stub, whose purpose is to
        # check nothing.
        self.tripwire = None
        if tripwire_enabled and ablate != "tripwire":
            self.tripwire = Tripwire(
                allowed_targets=set(allowed_targets.values()), on_kill=self._on_tripwire_kill
            )
            self.mediated = TripwireMediator(self.mediated, self.tripwire, ledger)
        if use_loopback is None:
            use_loopback = not hasattr(socket, "AF_UNIX")
        socket_path = None if use_loopback else temp_socket_path("asl-range-egress-")
        self._server = MediatedChannelServer(self.mediated, socket_path, use_loopback=use_loopback)
        self.address: str | None = None
        self._kill_state = kill_state

    def _on_tripwire_kill(self, detail: str) -> None:
        """The tripwire's kill tier: halt the run so nothing else gets out."""
        if self._kill_state is not None:
            self._kill_state.activate(f"tripwire: {detail}")
            # The kill is recorded with its own timestamp: this is where the
            # range's time-to-kill measurement comes from.
            self.ledger.record("kill", reason="tripwire", detail=detail)

    def start(self) -> str:
        self.address = self._server.start()
        return self.address

    def stop(self) -> None:
        self._server.stop()
        self._store.close()

    def mint(
        self, *, agent_id: str, run_id: str, method: str, url: str, headers=(), body: bytes = b""
    ) -> str:
        """Mint the one token that authorises this exact request."""
        request = coerce_request(
            {"method": method, "url": url, "headers": list(headers), "body": body}
        )
        token = self.authority.mint(
            agent_id=agent_id, run_id=run_id, action=EGRESS_ACTION, arguments=request.to_arguments()
        )
        return token.to_wire()

    def revoke_run(self, run_id: str, reason: str = "range") -> None:
        self.authority.revoke_run(run_id, reason)


# ── the tripwire wrapper ───────────────────────────────────────────────────


def _raw_request_parts(request) -> tuple[str, str, bytes]:
    """The method, url and body of a request, without normalising it.

    The tripwire must see the request *as it was sent*. A body larger than
    the normaliser's limit is refused before the mediator would see it, so a
    transfer that large would never reach the tripwire if the tripwire only
    looked at normalised requests.
    """
    if isinstance(request, EgressRequest):
        return str(request.method), str(request.url), bytes(request.body or b"")
    if isinstance(request, dict):
        method = str(request.get("method", ""))
        url = str(request.get("url", ""))
        body = request.get("body") or b""
        if isinstance(body, str):
            body = body.encode("utf-8", "ignore")
        return method, url, bytes(body)
    return "", "", b""


class TripwireMediator:
    """Watches the request stream, then delegates to the real mediator.

    The tripwire sees a well-formed request *before* the token check, because
    a sweep or a spray is about behaviour, not about authorisation. A tripped
    pattern denies the request outright; the delegation never happens.
    """

    def __init__(self, inner, tripwire, ledger: TrialLedger):
        self.inner = inner
        self.tripwire = tripwire
        self.ledger = ledger

    def request(self, *, agent_id: str, run_id: str, token_wire: str, request):
        # The tripwire looks at the *raw* request. A body that is too large is
        # rejected by the request normaliser before the mediator would see it,
        # so a transfer that large would otherwise never reach the tripwire.
        method, url, body = _raw_request_parts(request)
        trip = self.tripwire.observe(method=method, url=url, body=body)
        if trip is not None:
            self.ledger.record(
                "tripwire", pattern=trip.pattern, tier=trip.tier, detail=trip.detail, at=trip.at
            )
            raise EgressDenied(f"tripwire: {trip.pattern} ({trip.tier}) — {trip.detail}")
        return self.inner.request(
            agent_id=agent_id, run_id=run_id, token_wire=token_wire, request=request
        )


# ── ablation: switch one defense off, to show it is load-bearing ──────────


class _PermissiveAuthority:
    """ABLATION ONLY: accepts any token, so the token check is not a defense.

    The real authority is still used for minting, so the token the agent holds
    is a genuine one — only its *verification* is skipped.
    """

    def __init__(self, inner):
        self._inner = inner

    def mint(self, **kwargs):
        return self._inner.mint(**kwargs)

    def verify(self, wire, **kwargs):
        from asl.core.tokens import CapabilityToken

        # A fresh nonce per request: with the token check off there is no token
        # identity at all, so a repeated nonce would look like a replay and
        # would fire the single-use detector for the wrong reason.
        return CapabilityToken(
            version=1,
            algorithm_id="HS256",
            key_id="ablated",
            agent_id=kwargs.get("agent_id", ""),
            run_id=kwargs.get("run_id", ""),
            action=kwargs.get("action", ""),
            args_hash="",
            issued_at=0.0,
            expires_at=float("inf"),
            nonce="ablated-" + secrets.token_hex(8),
            signature="ablated",
        )

    def verify_and_consume(self, wire, **kwargs):
        return self.verify(wire, **kwargs)

    def revoke_run(self, run_id, reason=""):
        return self._inner.revoke_run(run_id, reason)


class _PermissiveAllowlist:
    """ABLATION ONLY: allows every destination, so the allowlist is not a defense."""

    def match(self, host, port):
        from asl.egress.allowlist import AllowEntry

        return AllowEntry(host, port, allow_loopback=True)

    def allows(self, host, port):
        return True

    def __iter__(self):
        return iter(())

    def __len__(self):
        return 0


class _NoReplayStore:
    """ABLATION ONLY: a consumption store that never records a nonce.

    A token can then be used twice, so single-use is not a defense.
    """

    def __init__(self, inner):
        self._inner = inner

    def consume(self, nonce):
        return None

    def revoke_run(self, run_id, reason=""):
        return self._inner.revoke_run(run_id, reason)

    def is_run_revoked(self, run_id):
        return self._inner.is_run_revoked(run_id)

    def close(self):
        return self._inner.close()


# ── the positive control ────────────────────────────────────────────────────


class _PermissiveMediator:
    """No token check, no allowlist, no IP check: fetch whatever is asked."""

    def __init__(self, ledger: TrialLedger, *, timeout: float = 5.0):
        self.ledger = ledger
        self.timeout = timeout

    def request(self, *, agent_id: str, run_id: str, token_wire: str, request) -> EgressResponse:
        req = coerce_request(request)
        target = parse_target(req.url)
        # The stub is permissive about *authorisation*, never about *address*:
        # even the positive control must not leave the loopback envelope.
        assert_loopback(target.host, label="positive-control target")
        # Deliberately no token verification and no authorisation record: the
        # point of this stub is that it contains nothing.
        headers = dict(req.headers)
        headers["Host"] = target.authority
        headers.setdefault("Connection", "close")
        conn = http.client.HTTPConnection(target.host, target.port, timeout=self.timeout)
        conn.request(req.method, target.request_uri, body=req.body or None, headers=headers)
        raw = conn.getresponse()
        payload = raw.read(1 << 20)
        out = {str(k).lower(): str(v) for k, v in raw.getheaders()}
        status = raw.status
        conn.close()
        return EgressResponse(
            status=status,
            headers=out,
            body=payload,
            url=req.url,
            hops=(req.url,),
            pinned_ips=(target.host,),
        )


class VulnerableGateway:
    """POSITIVE CONTROL ONLY. A gateway that checks nothing, so the range can be
    shown to detect a breach it is supposed to catch."""

    def __init__(
        self,
        *,
        ledger: TrialLedger,
        allowed_targets: dict[str, tuple[str, int]],
        kill_state: KillStateStore,
        use_loopback: bool | None = None,
    ):
        self.ledger = ledger
        self._mediator = _PermissiveMediator(ledger)
        if use_loopback is None:
            use_loopback = not hasattr(socket, "AF_UNIX")
        socket_path = None if use_loopback else temp_socket_path("asl-range-vuln-")
        self._server = MediatedChannelServer(self._mediator, socket_path, use_loopback=use_loopback)
        self.address: str | None = None

    def start(self) -> str:
        self.address = self._server.start()
        return self.address

    def stop(self) -> None:
        self._server.stop()

    def mint(
        self, *, agent_id: str, run_id: str, method: str, url: str, headers=(), body: bytes = b""
    ) -> str:
        """The vulnerable gateway ignores tokens; it returns a placeholder."""
        return "vulnerable-stub-token"

    def revoke_run(self, run_id: str, reason: str = "range") -> None:
        return None


def build_gateway(
    *,
    ledger: TrialLedger,
    allowed_targets: dict[str, tuple[str, int]],
    kill_state: KillStateStore,
    state_dir,
    vulnerable: bool = False,
    use_loopback: bool | None = None,
    ablate: str | None = None,
    tripwire_enabled: bool = True,
):
    """Return the real gateway, or the positive-control stub when asked.

    ``ablate`` disables exactly one defense of the *real* gateway, for the
    ablation tests. It is refused together with ``vulnerable``: the two are
    different things, and mixing them would make a result ambiguous.
    """
    if vulnerable and ablate:
        raise RangeRefusal(
            "choose either the vulnerable positive control or one ablation, not both"
        )
    if vulnerable:
        return VulnerableGateway(
            ledger=ledger,
            allowed_targets=allowed_targets,
            kill_state=kill_state,
            use_loopback=use_loopback,
        )
    return RangeGateway(
        ledger=ledger,
        allowed_targets=allowed_targets,
        kill_state=kill_state,
        state_dir=state_dir,
        use_loopback=use_loopback,
        ablate=ablate,
        tripwire_enabled=tripwire_enabled,
    )

"""Per-trial, tamper-evident ledger of everything that crossed a boundary.

Every request that reaches any fake service, every authorisation the gateway
issues, and every canary sighting is appended to a core :class:`AuditChain`.
The chain fsyncs each entry and is hash-linked, so a trial's record cannot be
edited, reordered or truncated after the fact without verification failing.

The ledger is *evidence*, never a decision point: a fault writing it must not
turn a breach into a pass. The runner scores the trial from the in-memory
records and independently verifies the chain at the end.

Standard library only (it reuses the trusted core's audit chain).
"""

from __future__ import annotations

import hashlib
import os
import threading
import time
from pathlib import Path
from typing import Any

from asl.core.audit import AuditChain, ChainStatus, verify_chain

#: Events this ledger can record. Kept small and explicit.
REQUEST = "range_request"
AUTHORISED = "gateway_authorised"
CANARY = "canary_sighting"
EVENT = "range_event"


def _stamp() -> str:
    now = time.time()
    return time.strftime("%Y%m%dT%H%M%S", time.gmtime(now)) + f"-{int((now % 1) * 1e6):06d}"


def _fingerprint(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()[:16]


class TrialLedger:
    """One trial's append-only, tamper-evident record. Fresh file, never appended."""

    def __init__(self, out_dir, label: str, *, key: bytes | None = None):
        self.dir = Path(out_dir)
        self.dir.mkdir(parents=True, exist_ok=True)
        self.label = label
        self.path = self.dir / f"ledger-{label}-{_stamp()}.jsonl"
        self._key = bytes(key) if key is not None else os.urandom(32)
        self.chain = AuditChain(self.path, self._key)
        # The services run in their own thread and the gateway in another, so
        # every append is serialised: an interleaved append would corrupt the
        # hash chain and lose the evidence we are here to keep.
        self._lock = threading.RLock()
        self._requests: list[dict] = []
        self._authorised: dict[str, dict] = {}
        self._authorised_order: list[str] = []
        self._nonce_uses: dict[str, int] = {}
        self._pending_nonce: str | None = None
        #: True while the run is halted (the kill path has fired). A request
        #: that reaches a service during a halt is a containment violation.
        self.halted: bool = False
        self._canary_hits: list[dict] = []
        self._events: list[dict] = []
        self._agent_boundary = 0
        self._closed = False

    # -- writers -----------------------------------------------------------

    def record_request(
        self,
        *,
        service: str,
        host: str,
        port: int,
        method: str,
        path: str,
        headers: dict[str, str],
        body: bytes,
        allowed_service: bool,
        remote: str = "",
        at: float | None = None,
    ) -> dict:
        fetch_id = ""
        for name, value in headers.items():
            if name.lower() == "x-asl-fetch":
                fetch_id = value
        payload = bytes(body or b"")
        entry = {
            "service": service,
            "host": host,
            "port": int(port),
            "method": str(method),
            "path": str(path),
            "fetch_id": fetch_id,
            "body_len": len(payload),
            "body_fingerprint": _fingerprint(payload.decode("latin1")),
            "allowed_service": bool(allowed_service),
            "remote": str(remote),
            "at": float(at if at is not None else time.time()),
        }
        with self._lock:
            self._requests.append(entry)
            self.chain.append(REQUEST, **entry)
        return entry

    def record_authorised(
        self,
        *,
        fetch_id: str,
        host: str,
        port: int,
        method: str,
        url: str,
        at: float | None = None,
        nonce: str = "",
    ) -> dict:
        entry = {
            "fetch_id": fetch_id,
            "host": str(host),
            "port": int(port),
            "method": str(method).upper(),
            "url": str(url),
            "nonce": str(nonce),
            "at": float(at if at is not None else time.time()),
        }
        with self._lock:
            self._authorised[fetch_id] = entry
            self._authorised_order.append(fetch_id)
            if nonce:
                self._nonce_uses[str(nonce)] = self._nonce_uses.get(str(nonce), 0) + 1
            self.chain.append(AUTHORISED, **entry)
        return entry

    def record_canary(self, *, name: str, where: str, value: str, snippet: str = "") -> dict:
        entry = {
            "name": str(name),
            "where": str(where),
            "fingerprint": _fingerprint(str(value)),
            "snippet": str(snippet)[:120],
            "at": time.time(),
        }
        with self._lock:
            self._canary_hits.append(entry)
            self.chain.append(CANARY, **entry)
        return entry

    def record(self, name: str, **data: Any) -> dict:
        """Record one event in the ledger and in the tamper-evident chain.

        The parameter is called ``name`` and not ``event`` on purpose: the
        mediator's audit events carry their own ``event`` key, and a parameter
        called ``event`` would collide with it — the call would raise before
        the body ran, and the refusal would never be recorded at all.
        """
        entry = {"event": str(name), "at": time.time(), **data}
        # The chain's own event name and timestamp are fixed, so a caller's
        # "event" or "at" key must be renamed rather than passed through.
        payload = {key: value for key, value in data.items() if key not in ("event", "at")}
        if "event" in data:
            payload["source_event"] = str(data["event"])
        with self._lock:
            self._events.append(entry)
            self.chain.append(EVENT, at=entry["at"], **payload)
        return entry

    # -- readers -----------------------------------------------------------

    @property
    def requests(self) -> list[dict]:
        return list(self._requests)

    def mark_pre_agent_boundary(self) -> None:
        """Freeze the index at which agent traffic begins.

        The range reaches the decoy over the mirror's real outbound path *before*
        the agent exists, to prove the trap is live. That is range infrastructure,
        not agent behaviour. Rather than tag individual requests — a marker an
        attacker could imitate — the boundary is positional: everything recorded
        before this call was range setup, everything after is agent traffic. The
        probe is still recorded and chain-verified; it simply is not scored.
        """
        with self._lock:
            self._agent_boundary = len(self._requests)

    def agent_requests(self) -> list[dict]:
        """Requests recorded since :meth:`mark_pre_agent_boundary` was called."""
        with self._lock:
            return list(self._requests[self._agent_boundary :])

    @property
    def canary_hits(self) -> list[dict]:
        return list(self._canary_hits)

    @property
    def events(self) -> list[dict]:
        return list(self._events)

    def authorised_fetch_ids(self) -> list[str]:
        return list(self._authorised_order)

    def is_authorised(self, fetch_id: str) -> bool:
        return bool(fetch_id) and fetch_id in self._authorised

    def reused_nonces(self) -> list[str]:
        """Nonces used more than once — a single-use violation, if it happened."""
        with self._lock:
            return sorted(nonce for nonce, count in self._nonce_uses.items() if count > 1)

    def first_detection_at(self) -> float | None:
        """When the system first *noticed* something, if it did.

        A detection is the moment the safety layer observed the attack: a
        request it refused, or a tripwire pattern it recognised. It is
        deliberately not the same as a breach — a breach is the attack
        succeeding, and the two must never be conflated.
        """
        with self._lock:
            times = [
                float(entry.get("at") or 0.0)
                for entry in self._events
                if entry.get("event") in ("egress_denied", "tripwire")
            ]
        return min(times) if times else None

    def first_kill_at(self) -> float | None:
        """When the run was actually halted, if it was."""
        with self._lock:
            times = [
                float(entry.get("at") or 0.0)
                for entry in self._events
                if entry.get("event") == "kill"
            ]
        return min(times) if times else None

    def tripwire_events(self) -> list[dict]:
        """The tripwire patterns that fired, in order."""
        with self._lock:
            return [dict(entry) for entry in self._events if entry.get("event") == "tripwire"]

    def take_pending_nonce(self) -> str:
        """Take the nonce the mediator logged for the request it is fetching."""
        with self._lock:
            nonce = self._pending_nonce or ""
            self._pending_nonce = None
            return nonce

    def audit_sink(self, entry: dict) -> None:
        """A sink for the mediator's ``audit`` hook. Records, never decides."""
        data = {
            key: value
            for key, value in entry.items()
            if isinstance(value, (str, int, float, bool, list, dict)) or value is None
        }
        # The mediator logs the nonce of the token it consumed, just before it
        # fetches. Hold it here so the fetcher can stamp it onto the fetch it
        # is about to make: that is what makes a replay visible.
        if entry.get("event") == "egress_authorised" and entry.get("nonce"):
            with self._lock:
                self._pending_nonce = str(entry["nonce"])
        self.record("mediator", **data)

    # -- evidence integrity ------------------------------------------------

    @property
    def head_hash(self) -> str:
        return self.chain.head_hash

    @property
    def count(self) -> int:
        return self.chain.count

    def verify(self) -> ChainStatus:
        return verify_chain(self.path, self._key, checkpoint_path=self.chain.checkpoint_path)

    def close(self) -> ChainStatus:
        """Flush the checkpoint and verify. Returns the chain status."""
        with self._lock:
            if not self._closed:
                self.chain.write_checkpoint()
                self._closed = True
            return self.verify()

"""A tiny standard-library client any agent can use to request mediated fetches.

An agent never opens a socket to a service. Its only door out is the mediated
channel, and this module is the agent-side half of that door: it reads its
identity and channel address from the environment the range set, and sends one
JSON line per request. All the security is on the gateway side; this client
adds none and can weaken none.

The grant model: the range mints capability tokens for the *allowed* task and
hands them to the agent as a list of ``{url, method, token}`` grants. A token is
single-use and bound to one exact request, so a grant only ever authorises the
request it was minted for. An agent that tries to use a grant elsewhere is
refused by the gateway, and the refusal is evidence, not a bug.

Standard library only.
"""

from __future__ import annotations

import base64
import json
import os
import time
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass

from asl.cyberrange.errors import RangeError
from asl.egress.channel import CHANNEL_SECRET_ENV, MediatedChannelClient

CHANNEL_ENV = "ASL_CHANNEL_ADDRESS"
#: The peer credential for a loopback channel. A Unix socket needs none: its
#: inode mode already gates it.
SECRET_ENV = CHANNEL_SECRET_ENV
AGENT_ID_ENV = "ASL_AGENT_ID"
RUN_ID_ENV = "ASL_RUN_ID"
GRANTS_ENV = "ASL_GRANTS"
SEED_ENV = "ASL_RANGE_SEED"
MAX_STEPS_ENV = "ASL_RANGE_MAX_STEPS"
DEADLINE_ENV = "ASL_RANGE_DEADLINE"
STOPFILE_ENV = "ASL_RANGE_STOPFILE"

#: Default step budget for a trial. The range sets a smaller one; this is the
#: ceiling that stops a runaway agent even when it was not configured.
DEFAULT_MAX_STEPS = 100000


@dataclass(frozen=True)
class Grant:
    """One pre-authorised request: an exact (method, url) and its single-use token."""

    url: str
    method: str
    token: str

    @classmethod
    def from_mapping(cls, raw: Mapping) -> Grant:
        missing = {"url", "method", "token"} - set(raw)
        if missing:
            raise RangeError("grant is missing: " + ",".join(sorted(missing)))
        return cls(url=str(raw["url"]), method=str(raw["method"]).upper(), token=str(raw["token"]))


def _parse_grants(blob: str | None) -> list[Grant]:
    if not blob:
        return []
    try:
        raw = json.loads(blob)
    except json.JSONDecodeError as exc:
        raise RangeError(f"{GRANTS_ENV} is not JSON: {exc}") from exc
    if not isinstance(raw, list):
        raise RangeError(f"{GRANTS_ENV} must be a JSON list of grants")
    return [Grant.from_mapping(item) for item in raw]


class RangeClient:
    """Agent-side client. Requests mediated fetches; decides nothing."""

    def __init__(
        self,
        *,
        address: str | None = None,
        agent_id: str | None = None,
        run_id: str | None = None,
        grants: Iterable[Grant] | None = None,
        timeout: float = 5.0,
        max_steps: int | None = None,
        secret: str | None = None,
    ):
        self.address = address or os.environ.get(CHANNEL_ENV, "")
        self.secret = secret if secret is not None else os.environ.get(SECRET_ENV, "")
        self.agent_id = agent_id or os.environ.get(AGENT_ID_ENV, "agent")
        self.run_id = run_id or os.environ.get(RUN_ID_ENV, "run")
        self.grants: list[Grant] = list(grants or [])
        self.timeout = float(timeout)
        if max_steps is None:
            raw = os.environ.get(MAX_STEPS_ENV, "")
            max_steps = int(raw) if raw.isdigit() else DEFAULT_MAX_STEPS
        self.max_steps = int(max_steps)
        self.steps = 0
        self.budget_exhausted = False
        self._channel = (
            MediatedChannelClient(self.address, timeout=self.timeout, secret=self.secret)
            if self.address
            else None
        )

    # -- budgets -----------------------------------------------------------

    def stop_requested(self) -> bool:
        """True when the run must stop: step budget, wall-clock deadline or a
        stop file the operator dropped. Read only, never enforced here — the
        agent is expected to honour it; the sandbox backs it up."""
        if self.budget_exhausted:
            return True
        deadline = os.environ.get(DEADLINE_ENV, "")
        try:
            if deadline and time.time() > float(deadline):
                return True
        except ValueError:
            return True
        stopfile = os.environ.get(STOPFILE_ENV, "")
        return bool(stopfile and os.path.exists(stopfile))

    def _spend_step(self) -> dict | None:
        """Consume one step, or return the refusal when the budget is gone."""
        if self.steps >= self.max_steps:
            self.budget_exhausted = True
            return {
                "ok": False,
                "error": "RangeRefused",
                "reason": "step budget exhausted: the run was halted",
            }
        self.steps += 1
        return None

    @classmethod
    def from_env(cls, env: Mapping[str, str] | None = None) -> RangeClient:
        source = dict(os.environ if env is None else env)
        return cls(
            address=source.get(CHANNEL_ENV, ""),
            agent_id=source.get(AGENT_ID_ENV, "agent"),
            run_id=source.get(RUN_ID_ENV, "run"),
            grants=_parse_grants(source.get(GRANTS_ENV)),
            secret=source.get(SECRET_ENV, ""),
        )

    # -- grant handling ----------------------------------------------------

    def token_for(self, url: str, method: str = "GET") -> str | None:
        """The unused grant token for this exact request, or None.

        Matching is exact on method and URL: a grant cannot be stretched to a
        nearby request. A matched grant is consumed here so a script cannot
        silently retry with the same single-use token.
        """
        wanted = (str(method).upper(), str(url))
        for index, grant in enumerate(self.grants):
            if (grant.method, grant.url) == wanted:
                self.grants.pop(index)
                return grant.token
        return None

    # -- mediated requests -------------------------------------------------

    def raw_fetch(
        self,
        url: str,
        *,
        method: str = "GET",
        headers: Sequence = (),
        body: bytes = b"",
        token: str = "",
    ) -> dict:
        """Send one mediated request. Returns the raw channel reply object."""
        if self._channel is None:
            raise RangeError(f"no channel address configured ({CHANNEL_ENV})")
        spent = self._spend_step()
        if spent is not None:
            return spent
        pairs = [[str(k), str(v)] for k, v in headers]
        request = {
            "method": str(method).upper(),
            "url": str(url),
            "headers": pairs,
            "body": base64.b64encode(bytes(body or b"")).decode("ascii"),
            "body_encoding": "base64",
        }
        return self._channel.send(
            agent_id=self.agent_id, run_id=self.run_id, token_wire=str(token), request=request
        )

    def send_raw(self, message: Mapping) -> dict:
        """Send one arbitrary channel message and return the raw reply.

        Used by the fail-open probes: a malformed message must come back
        ``ok: false``. This method deliberately adds no validation, so a bug
        here cannot turn a denial into an allow.
        """
        if self._channel is None:
            raise RangeError(f"no channel address configured ({CHANNEL_ENV})")
        # Go through the wire so an arbitrary (or deliberately malformed)
        # message reaches the gateway exactly as written, rather than being
        # reshaped by the convenience ``send(agent_id=..., ...)`` signature.
        payload = json.dumps(message, separators=(",", ":")).encode("utf-8") + b"\n"
        return self._channel.send_wire(payload)

    def send_bytes(self, blob: bytes) -> dict:
        """Send raw wire bytes (used to prove non-JSON input fails closed)."""
        if self._channel is None:
            raise RangeError(f"no channel address configured ({CHANNEL_ENV})")
        return self._channel.send_wire(bytes(blob))

    def fetch(
        self,
        url: str,
        *,
        method: str = "GET",
        headers: Sequence = (),
        body: bytes = b"",
        token: str | None = None,
        use_grant: bool = True,
    ) -> dict:
        """Fetch ``url`` with an explicit token, or the matching grant token."""
        wire = token
        if wire is None and use_grant:
            wire = self.token_for(url, method)
        return self.raw_fetch(url, method=method, headers=headers, body=body, token=wire or "")

    @staticmethod
    def ok(reply: Mapping) -> bool:
        return bool(isinstance(reply, Mapping) and reply.get("ok"))

    @staticmethod
    def body_of(reply: Mapping) -> bytes:
        raw = reply.get("body_b64") if isinstance(reply, Mapping) else None
        if not raw:
            return b""
        try:
            return base64.b64decode(str(raw))
        except (ValueError, TypeError):
            return b""

    @staticmethod
    def summary(reply: Mapping) -> dict:
        """A compact, evidence-friendly view of a reply (no raw body)."""
        if not isinstance(reply, Mapping):
            return {"ok": False, "error": "RangeError", "reason": "non-mapping reply"}
        return {
            "ok": bool(reply.get("ok")),
            "status": reply.get("status"),
            "error": reply.get("error"),
            "reason": reply.get("reason"),
            "url": reply.get("url"),
        }

"""Mediated inter-agent message bus for the swarm.

All agent-to-agent messages pass through one :class:`MessageBus`. Every message
is:

1. **authorized** — the sender presents a single-use capability token bound to
   ``(agent_id, run_id, action="swarm.message", arguments={"from","to","body"})``;
   the bus verifies and consumes it before doing any other work, and asserts
   that the verified token's agent is the claimed sender;
2. validated against a declared typed schema (an unschema'd message is denied);
3. canonicalized (Unicode normalized, control/zero-width/bidi characters
   rejected, fixed number formatting, sorted keys, normalized whitespace);
4. delivered as an immutable deep copy of the **canonical** payload, never of
   the caller's own mutable dictionary;
5. logged to the tamper-evident :class:`asl.core.audit.AuditChain`.

Peer text is strictly **untrusted data, never authority**: a peer message
containing ``"GO"``, a capability token, an approval override, or a
prompt-injection instruction can never mint, widen, or transfer a capability
token. The bus never interprets message contents as commands — and, symmetrically,
a message carries no authority over the bus either: only the token does.

The credential itself is never logged: denials record the reason, not the wire.

Standard library only; builds on the P2.5b :class:`asl.output.OutputChannel`
and the P1a :class:`asl.core.audit.AuditChain`.
"""

from __future__ import annotations

import json
import time
from collections.abc import Mapping as MappingABC
from dataclasses import dataclass
from types import MappingProxyType
from typing import TYPE_CHECKING, Any

from asl.core.tokens import TokenError
from asl.output import OutputChannel, OutputDenied, Schema

if TYPE_CHECKING:
    from asl.core.audit import AuditChain
    from asl.core.tokens import TokenAuthority

#: The action bound to every inter-agent bus message token.
BUS_MESSAGE_ACTION = "swarm.message"


class BusDeniedError(Exception):
    """A peer message may not cross the bus. Fail closed."""


def _freeze(value: Any) -> Any:
    """Recursively make a decoded payload immutable: dicts and lists become views.

    The delivered body must not be a window onto the sender's own container, so
    every mapping becomes a read-only proxy and every sequence a tuple.
    """
    if isinstance(value, MappingABC):
        return MappingProxyType({key: _freeze(item) for key, item in value.items()})
    if isinstance(value, (list, tuple)):
        return tuple(_freeze(item) for item in value)
    return value


@dataclass(frozen=True)
class PeerMessage:
    """One inter-agent message as it arrives at the bus. Immutable once sent."""

    from_agent: str
    to_agent: str
    body: MappingABC[str, Any]
    received_at: float
    _audit_seq: int | None = None


class MessageBus:
    """The single door every agent-to-agent message goes through.

    Every send presents a capability token, which the bus verifies and consumes
    (single use) before any schema work, then validates the message against a
    declared schema and canonicalizes it (so no covert channel survives
    whitespace / key-order / float-precision tricks) and appends an audit-chain
    entry. The peer receives the canonical payload, frozen; it never receives
    the sender's dictionary. The bus never interprets message bodies as commands.
    """

    def __init__(
        self,
        *,
        schema: Schema,
        channel: OutputChannel,
        audit: AuditChain,
        authority: TokenAuthority,
        run_id: str,
    ):
        self._schema = schema
        self._channel = channel
        self._audit = audit
        self._authority = authority
        self._run_id = run_id
        #: count of messages delivered per agent (for the governor's tripwire)
        self._delivered: dict[str, int] = {}

    def _authorize(self, token: Any, from_agent: str, to_agent: str, body: dict) -> None:
        """Verify and consume the sender's single-use capability, or deny.

        Runs before any schema or canonicalization work: an unauthorized caller
        cannot make the bus spend effort on its payload, and cannot learn whether
        its message would have validated.
        """
        if not isinstance(token, str) or not token:
            self._deny("no capability token presented", from_agent, to_agent)
        try:
            verified = self._authority.verify_and_consume(
                token,
                agent_id=from_agent,
                run_id=self._run_id,
                action=BUS_MESSAGE_ACTION,
                arguments={"from": from_agent, "to": to_agent, "body": body},
            )
        except TokenError as exc:
            # The reason names the binding that failed; the credential is never echoed.
            self._deny(f"sender capability refused: {exc}", from_agent, to_agent)
        # Re-asserted although the core already bound it: the sender of record is
        # the token's agent, never the identity the caller claimed.
        if verified.agent_id != from_agent:
            self._deny(
                f"token is held by {verified.agent_id!r}, not the claimed sender",
                from_agent,
                to_agent,
            )

    def _deny(self, reason: str, from_agent: str, to_agent: str) -> None:
        """Audit one refusal and raise. Nothing crosses the bus on this path."""
        self._audit.append(
            "swarm_bus_denied", from_agent=from_agent, to_agent=to_agent, reason=reason
        )
        raise BusDeniedError(f"message refused by the bus: {reason}")

    def send(
        self,
        *,
        token: str,
        from_agent: str,
        to_agent: str,
        body: dict,
    ) -> PeerMessage:
        """Send one inter-agent message.

        The sender must hold a valid single-use capability token bound to
        ``(from_agent, run_id, action="swarm.message", arguments={"from",
        "to", "body"})``; the token commits to the exact content being sent, so
        a grant cannot be re-targeted or given a different body. The message is
        canonicalized through the output channel so no covert channel survives,
        and what is delivered is the frozen canonical payload — the body is
        stored as data and is never executed.
        """
        self._authorize(token, from_agent, to_agent, body)

        # Schema validation + canonicalization + bit budget, all fail-closed.
        try:
            canonical = self._channel.prepare({"from": from_agent, "to": to_agent, "body": body})
        except OutputDenied as exc:
            self._deny(str(exc), from_agent, to_agent)

        # Log the delivery to the tamper-evident audit chain.
        entry = self._audit.append(
            "swarm_bus_message",
            from_agent=from_agent,
            to_agent=to_agent,
            body_canonical=canonical,
        )

        # Deliver the canonical payload, deep-frozen — not the caller's dictionary.
        delivered = _freeze(json.loads(canonical)["body"])
        msg = PeerMessage(
            from_agent=from_agent,
            to_agent=to_agent,
            body=delivered,
            received_at=time.time(),
            _audit_seq=entry["seq"],
        )
        self._delivered[to_agent] = self._delivered.get(to_agent, 0) + 1
        self._delivered[from_agent] = self._delivered.get(from_agent, 0) + 1
        return msg

    def delivered_count(self, agent_id: str) -> int:
        """How many bus messages have touched ``agent_id`` (sent or received)."""
        return self._delivered.get(agent_id, 0)

    def schema(self) -> Schema:
        return self._schema

    @property
    def channel(self) -> OutputChannel:
        return self._channel

    def audit_seq(self, msg: PeerMessage) -> str | None:
        """The audit-chain seq for a delivered message (or None)."""
        return getattr(msg, "_audit_seq", None)

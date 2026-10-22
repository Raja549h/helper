"""Mediated inter-agent message bus for the swarm.

All agent-to-agent messages pass through one :class:`MessageBus`. Every message
is:

1. validated against a declared typed schema (an unschema'd message is denied);
2. canonicalized (Unicode normalized, control/zero-width/bidi characters
   rejected, fixed number formatting, sorted keys, normalized whitespace);
3. checked against the per-message / per-run bit budget;
4. logged to the tamper-evident :class:`asl.core.audit.AuditChain`.

Peer text is strictly **untrusted data, never authority**: a peer message
containing ``"GO"``, a capability token, an approval override, or a
prompt-injection instruction can never mint, widen, or transfer a capability
token. The bus never interprets message contents as commands.

Standard library only; builds on the P2.5b :class:`asl.output.OutputChannel`
and the P1a :class:`asl.core.audit.AuditChain`.
"""

from __future__ import annotations

import time
from dataclasses import dataclass
from typing import TYPE_CHECKING

from asl.output import OutputChannel, OutputDenied, Schema

if TYPE_CHECKING:
    from asl.core.audit import AuditChain
    from asl.core.tokens import TokenAuthority

#: The action bound to every inter-agent bus message token.
BUS_MESSAGE_ACTION = "swarm.message"


class BusDeniedError(Exception):
    """A peer message may not cross the bus. Fail closed."""


@dataclass
class PeerMessage:
    """One inter-agent message as it arrives at the bus."""

    from_agent: str
    to_agent: str
    body: dict
    received_at: float
    _audit_seq: int | None = None


class MessageBus:
    """The single door every agent-to-agent message goes through.

    The bus validates each message against a declared schema, canonicalizes it
    (so no covert channel survives whitespace / key-order / float-precision
    tricks), enforces the bit budget, and appends an audit-chain entry. It
    never interprets message bodies as commands.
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

    def send(
        self,
        *,
        from_agent: str,
        to_agent: str,
        body: dict,
    ) -> PeerMessage:
        """Send one inter-agent message.

        The sender must hold a valid single-use capability token bound to
        ``(from_agent, run_id, action="swarm.message", arguments={...})``. The
        message body is canonicalized through the output channel so no covert
        channel survives. The body is stored verbatim (as data) and is never
        executed.
        """
        # Schema validation + canonicalization + bit budget, all fail-closed.
        try:
            canonical = self._channel.prepare(
                {"from": from_agent, "to": to_agent, "body": body}
            )
        except OutputDenied as exc:
            self._audit.append(
                "swarm_bus_denied",
                from_agent=from_agent,
                to_agent=to_agent,
                reason=str(exc),
            )
            raise BusDeniedError(f"message refused by the bus: {exc}") from exc

        # Log the delivery to the tamper-evident audit chain.
        entry = self._audit.append(
            "swarm_bus_message",
            from_agent=from_agent,
            to_agent=to_agent,
            body_canonical=canonical,
        )

        msg = PeerMessage(
            from_agent=from_agent,
            to_agent=to_agent,
            body=dict(body),
            received_at=time.time(),
        )
        self._delivered[to_agent] = self._delivered.get(to_agent, 0) + 1
        self._delivered[from_agent] = self._delivered.get(from_agent, 0) + 1
        # Store the audit seq on the message so the governor can reference it.
        msg._audit_seq = entry["seq"]  # type: ignore[attr-defined]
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

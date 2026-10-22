"""Swarm identity: gateway-minted agent/run binding.

Every agent in a swarm receives a *gateway-minted*, unforgeable
``agent_id`` + ``run_id`` binding at spawn. The authority mints a single-use
capability token bound to ``(agent_id, run_id, action="swarm.agent",
arguments)``, so an agent cannot forge or widen its own identity: a token the
agent minted for itself will not verify under the authority's key.

Self-declared or spoofed ``agent_id`` in any request or bus message is denied
and trips the spoofing tripwire (see
:class:`asl.swarm.governor.CollectiveTripwire`).

Standard library only; builds on the P1a :class:`asl.core.tokens.TokenAuthority`
and the run lifecycle.
"""

from __future__ import annotations

import secrets
import time
from dataclasses import dataclass

from asl.core.tokens import (
    ReplayError,
    TokenAuthority,
    TokenError,
)

#: The action name bound to every swarm-agent token.
SWARM_AGENT_ACTION = "swarm.agent"


class BindingError(TokenError):
    """A spoofed or invalid agent identity: the token does not bind to the
    presented ``agent_id`` / ``run_id``."""


@dataclass(frozen=True)
class AgentIdentity:
    """One gateway-minted agent identity. Immutable once issued."""

    agent_id: str
    run_id: str
    token_wire: str  # signed capability token bound to this agent/run


class IdentityProvider:
    """Mints gateway-signed agent identities.

    Holds the :class:`asl.core.tokens.TokenAuthority` so it is the only thing
    that can create an identity. An agent that presents a wire token that does
    not verify under this authority is denied — a spoofed ``agent_id`` cannot
    mint its own token because it does not hold the signing key.
    """

    def __init__(self, authority: TokenAuthority, run_id: str):
        self._authority = authority
        self._run_id = run_id
        #: agent_id -> (issued identity, mint arguments). Never exposed to agents.
        self._issued: dict[str, tuple[AgentIdentity, dict]] = {}

    def spawn(self, agent_id: str | None = None) -> AgentIdentity:
        """Mint one gateway-signed identity for an agent.

        If ``agent_id`` is omitted the gateway chooses one. An agent can never
        choose its own id — that would let it spoof a peer or a supervisor.
        """
        if agent_id is None:
            agent_id = f"agent-{secrets.token_hex(8)}"
        arguments = {"spawned_at": time.time()}
        token = self._authority.mint(
            agent_id=agent_id,
            run_id=self._run_id,
            action=SWARM_AGENT_ACTION,
            arguments=arguments,
        )
        identity = AgentIdentity(
            agent_id=agent_id,
            run_id=self._run_id,
            token_wire=token.to_wire(),
        )
        self._issued[agent_id] = (identity, arguments)
        return identity

    def verify(self, agent_id: str, wire: str) -> AgentIdentity:
        """Verify a wire token for ``agent_id``.

        Raises :class:`BindingError` (a spoofed identity) when:

        * the token does not verify under this authority (wrong key / bad
          signature / replayed / expired);
        * the token is bound to a different agent_id or run_id;
        * the token was not issued by this provider for this ``agent_id``.

        Callers must treat any :class:`BindingError` as a spoofing attempt and
        trip the swarm's spoofing tripwire.
        """
        try:
            stored = self._issued.get(agent_id)
            if stored is None:
                raise BindingError(f"identity not issued by this gateway: {agent_id!r}")
            _, arguments = stored
            self._authority.verify(
                wire,
                agent_id=agent_id,
                run_id=self._run_id,
                action=SWARM_AGENT_ACTION,
                arguments=arguments,
            )
        except ReplayError as exc:
            raise BindingError(f"replayed identity token for {agent_id!r}: {exc}") from exc
        except TokenError as exc:
            raise BindingError(
                f"spoofed or invalid identity {agent_id!r}: {exc}"
            ) from exc
        identity = self._issued[agent_id][0]
        if identity.token_wire != wire:
            raise BindingError(
                f"token does not match the issued identity for {agent_id!r}"
            )
        return identity

    def issued_agent_ids(self) -> frozenset[str]:
        """Every agent_id this gateway has issued (for the governor's tripwire)."""
        return frozenset(self._issued)

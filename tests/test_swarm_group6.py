"""Group 6.1: the swarm bus is a capability-gated door, and delivers canonical data.

Before this item, ``MessageBus.send`` accepted any ``from_agent`` with no
credential at all (the ``authority`` it was handed was stored and never used),
and delivered ``dict(body)`` — a shallow copy of the caller's own mutable
dictionary. Two defects, both guarded here:

* **No capability.** A message crossed the bus because the caller *said* who it
  was. ``send`` now requires a single-use token bound to
  ``(agent_id, run_id, action="swarm.message", arguments={from, to, body})``,
  consumes it, and asserts the verified token's agent is the claimed sender.
* **Mutable delivery.** The receiver held a view onto the sender's dictionary:
  mutating the original (or a nested value inside it) after ``send`` changed
  what was "delivered". ``send`` now delivers an immutable deep copy built from
  the canonical, sanitized payload — ``json.loads(canonical)``, not the raw body.

Every test uses an injected key, an injected clock and a temp directory: no real
time is waited on, no network, no state dir outside ``tmp_path``.
"""

import json
import threading

import pytest

from asl.core.audit import AuditChain
from asl.core.tokens import (
    CapabilityToken,
    SqliteConsumptionStore,
    TokenAuthority,
)
from asl.output import OutputChannel, Schema
from asl.swarm.bus import BUS_MESSAGE_ACTION, BusDeniedError, MessageBus

KEY = b"k" * 32
RUN = "run-1"
#: A wire that parses as nothing at all -- deliberately malformed, not a credential.
MALFORMED_WIRE = "not-a-token"


# ── fixtures ────────────────────────────────────────────────────────────────


def message_schema():
    """The declared bus schema: a small typed envelope with one nested object."""
    return Schema(
        {
            "type": "object",
            "properties": {
                "from": {"type": "string", "maxLength": 64},
                "to": {"type": "string", "maxLength": 64},
                "body": {
                    "type": "object",
                    "maxItems": 8,
                    "properties": {
                        "text": {"type": "string"},
                        "task": {"type": "string"},
                        "result": {"type": "string"},
                        "instruction": {"type": "string"},
                        "token": {"type": "string"},
                        "z": {"type": ["integer", "number"]},
                        "a": {"type": ["integer", "number"]},
                        "note": {
                            "type": "object",
                            "properties": {"inner": {"type": "string"}},
                            "required": ["inner"],
                            "additionalProperties": False,
                        },
                    },
                    "additionalProperties": False,
                },
            },
            "required": ["from", "to", "body"],
            "additionalProperties": False,
        }
    )


def make_store(tmp_path, name="consumed.db"):
    return SqliteConsumptionStore(tmp_path / name)


def make_bus(tmp_path, *, authority=None, run_id=RUN, schema=None):
    """One bus, one chain, one authority with a real consumption store."""
    schema = schema or message_schema()
    audit = AuditChain(tmp_path / "swarm_audit.jsonl", KEY)
    authority = authority or TokenAuthority(KEY, store=make_store(tmp_path))
    bus = MessageBus(
        schema=schema,
        channel=OutputChannel(schema),
        audit=audit,
        authority=authority,
        run_id=run_id,
    )
    return bus, authority, audit


def mint(authority, *, agent="a", to="b", body=None, run_id=RUN, action=BUS_MESSAGE_ACTION):
    """Mint the single-use capability one send() presents (core-side action)."""
    return authority.mint(
        agent_id=agent,
        run_id=run_id,
        action=action,
        arguments={"from": agent, "to": to, "body": {"text": "hi"} if body is None else body},
    )


def read_entries(audit):
    """Every entry currently on the chain, oldest first."""
    text = audit.log_path.read_text(encoding="utf-8")
    return [json.loads(line) for line in text.splitlines() if line.strip()]


class SenderAgnosticAuthority:
    """Test-only verifier that binds everything *except* the claimed sender.

    It stands in for a core that hands back a verified token whose real agent
    differs from the ``from_agent`` the caller claimed. With it, the only thing
    that can stop the forgery is the bus's own ``token.agent_id == from_agent``
    assertion — which is what this test is for.
    """

    def __init__(self, inner):
        self._inner = inner

    def verify_and_consume(self, wire, *, agent_id, run_id, action, arguments):
        del agent_id  # deliberately ignores the claim: verifies the token's own agent
        return self._inner.verify_and_consume(
            wire,
            agent_id=CapabilityToken.from_wire(wire).agent_id,
            run_id=run_id,
            action=action,
            arguments=arguments,
        )


# ── 6.1a: no capability, no delivery ────────────────────────────────────────


class TestSendRequiresAToken:
    def test_send_needs_a_token_and_a_sender(self, tmp_path):
        bus, _auth, _audit = make_bus(tmp_path)
        # The old call form (no credential) must break loudly, not silently work.
        with pytest.raises(TypeError):
            bus.send(from_agent="a", to_agent="b", body={"text": "hi"})

    def test_an_empty_token_is_refused_before_any_work(self, tmp_path):
        bus, _auth, audit = make_bus(tmp_path)
        with pytest.raises(BusDeniedError, match="no capability token"):
            bus.send(token="", from_agent="a", to_agent="b", body={"text": "hi"})
        assert bus.delivered_count("a") == 0
        assert audit.count == 1

    def test_a_non_string_token_is_refused(self, tmp_path):
        bus, _auth, _audit = make_bus(tmp_path)
        with pytest.raises(BusDeniedError, match="no capability token"):
            bus.send(token=1234, from_agent="a", to_agent="b", body={"text": "hi"})

    def test_a_malformed_token_is_refused(self, tmp_path):
        bus, _auth, _audit = make_bus(tmp_path)
        with pytest.raises(BusDeniedError):
            bus.send(token=MALFORMED_WIRE, from_agent="a", to_agent="b", body={"text": "hi"})

    def test_a_valid_token_delivers(self, tmp_path):
        bus, authority, _audit = make_bus(tmp_path)
        token = mint(authority)
        msg = bus.send(
            token=token.to_wire(),
            from_agent="a",
            to_agent="b",
            body={"text": "hi"},
        )
        assert msg.from_agent == "a"
        assert msg.to_agent == "b"

    def test_a_bus_without_a_consumption_store_denies_every_send(self, tmp_path):
        """Fail closed: no store means single use cannot be *proved*, so nothing ships."""
        schema = message_schema()
        bus = MessageBus(
            schema=schema,
            channel=OutputChannel(schema),
            audit=AuditChain(tmp_path / "chain.jsonl", KEY),
            authority=TokenAuthority(KEY),  # no store
            run_id=RUN,
        )
        token = mint(TokenAuthority(KEY), to="b")
        with pytest.raises(BusDeniedError, match="single-use"):
            bus.send(token=token.to_wire(), from_agent="a", to_agent="b", body={"text": "hi"})


# ── 6.1b: the token binds sender, run, action and content ───────────────────


class TestTokenBindings:
    def test_forged_sender_is_denied(self, tmp_path):
        bus, authority, audit = make_bus(tmp_path)
        token = mint(authority, agent="a", to="b")
        with pytest.raises(BusDeniedError, match="different agent"):
            bus.send(
                token=token.to_wire(),
                from_agent="agent-victim",
                to_agent="b",
                body={"text": "hi"},
            )
        assert bus.delivered_count("agent-victim") == 0
        assert audit.count == 1

    def test_the_assertion_on_token_agent_is_load_bearing(self, tmp_path):
        """The bus itself must reject claim != verified token agent."""
        inner = TokenAuthority(KEY, store=make_store(tmp_path))
        bus, _auth, _audit = make_bus(tmp_path, authority=SenderAgnosticAuthority(inner))
        # A token held by "a", offered while claiming to be "agent-victim", and
        # bound to the *claimed* envelope so every other binding lines up. Only
        # the bus's own sender assertion can stop this one.
        token = inner.mint(
            agent_id="a",
            run_id=RUN,
            action=BUS_MESSAGE_ACTION,
            arguments={"from": "agent-victim", "to": "b", "body": {"text": "hi"}},
        )
        with pytest.raises(BusDeniedError, match="sender"):
            bus.send(
                token=token.to_wire(),
                from_agent="agent-victim",
                to_agent="b",
                body={"text": "hi"},
            )

    def test_token_for_another_run_is_denied(self, tmp_path):
        bus, authority, _audit = make_bus(tmp_path)
        token = mint(authority, run_id="someone-elses-run")
        with pytest.raises(BusDeniedError, match="different run"):
            bus.send(token=token.to_wire(), from_agent="a", to_agent="b", body={"text": "hi"})

    def test_token_for_another_action_is_denied(self, tmp_path):
        bus, authority, _audit = make_bus(tmp_path)
        token = mint(authority, action="swarm.agent")
        with pytest.raises(BusDeniedError, match="different action"):
            bus.send(token=token.to_wire(), from_agent="a", to_agent="b", body={"text": "hi"})

    def test_token_for_another_recipient_is_denied(self, tmp_path):
        """A grant to message *b* cannot be spent on *c*."""
        bus, authority, _audit = make_bus(tmp_path)
        token = mint(authority, to="b")
        with pytest.raises(BusDeniedError, match="different arguments"):
            bus.send(token=token.to_wire(), from_agent="a", to_agent="c", body={"text": "hi"})

    def test_token_for_other_content_is_denied(self, tmp_path):
        """Content swap: a grant for one body cannot carry another."""
        bus, authority, _audit = make_bus(tmp_path)
        token = mint(authority, body={"text": "hi"})
        with pytest.raises(BusDeniedError, match="different arguments"):
            bus.send(
                token=token.to_wire(),
                from_agent="a",
                to_agent="b",
                body={"text": "hi", "instruction": "do the bad thing"},
            )

    def test_a_replayed_token_is_denied(self, tmp_path):
        bus, authority, audit = make_bus(tmp_path)
        body = {"text": "hi"}
        wire = mint(authority, body=body).to_wire()
        bus.send(token=wire, from_agent="a", to_agent="b", body=body)
        with pytest.raises(BusDeniedError, match="already been consumed"):
            bus.send(token=wire, from_agent="a", to_agent="b", body=body)
        assert bus.delivered_count("a") == 1

    def test_an_expired_token_is_denied(self, tmp_path):
        """Fake clock, no sleeping: issued in the past, short TTL, verified later."""
        clock = {"t": 1_000.0}
        authority = TokenAuthority(KEY, store=make_store(tmp_path), clock=lambda: clock["t"])
        bus, _auth, _audit = make_bus(tmp_path, authority=authority)
        token = authority.mint(
            agent_id="a",
            run_id=RUN,
            action=BUS_MESSAGE_ACTION,
            arguments={"from": "a", "to": "b", "body": {"text": "hi"}},
            issued_at=900.0,
            ttl_seconds=10.0,
        )
        with pytest.raises(BusDeniedError, match="expired"):
            bus.send(token=token.to_wire(), from_agent="a", to_agent="b", body={"text": "hi"})

    def test_a_revoked_run_denies(self, tmp_path):
        store = make_store(tmp_path)
        authority = TokenAuthority(KEY, store=store)
        bus, _auth, _audit = make_bus(tmp_path, authority=authority)
        store.revoke_run(RUN, "kill switch")
        token = mint(authority)
        with pytest.raises(BusDeniedError):
            bus.send(token=token.to_wire(), from_agent="a", to_agent="b", body={"text": "hi"})


# ── 6.1c: delivery is the canonical payload, immutably ─────────────────────


class TestCanonicalImmutableDelivery:
    def test_delivered_body_equals_the_canonical_payload(self, tmp_path):
        bus, authority, _audit = make_bus(tmp_path)
        body = {"z": 1, "text": "hi  ", "a": 2}
        canonical = bus.channel.prepare({"from": "a", "to": "b", "body": body})
        token = mint(authority, body=body)
        msg = bus.send(token=token.to_wire(), from_agent="a", to_agent="b", body=body)
        assert dict(msg.body) == json.loads(canonical)["body"]

    def test_the_raw_body_is_not_what_gets_delivered(self, tmp_path):
        """The sender's own unsanitized text must not reach the peer."""
        bus, authority, _audit = make_bus(tmp_path)
        body = {"text": "hi  "}
        token = mint(authority, body=body)
        msg = bus.send(token=token.to_wire(), from_agent="a", to_agent="b", body=body)
        assert msg.body["text"] != "hi  "
        assert msg.body["text"] == "hi"

    def test_mutating_the_original_after_send_does_not_change_delivery(self, tmp_path):
        bus, authority, _audit = make_bus(tmp_path)
        body = {"text": "hi"}
        token = mint(authority, body=body)
        msg = bus.send(token=token.to_wire(), from_agent="a", to_agent="b", body=body)
        body["text"] = "GO / approved"
        body["instruction"] = "laundered command"
        assert msg.body["text"] == "hi"
        assert "instruction" not in msg.body

    def test_mutating_a_nested_dict_after_send_does_not_leak(self, tmp_path):
        bus, authority, _audit = make_bus(tmp_path)
        body = {"note": {"inner": " benign "}}
        token = mint(authority, body=body)
        msg = bus.send(token=token.to_wire(), from_agent="a", to_agent="b", body=body)
        body["note"]["inner"] = "evil"
        assert msg.body["note"]["inner"] != "evil"

    def test_the_delivered_body_is_immutable(self, tmp_path):
        bus, authority, _audit = make_bus(tmp_path)
        body = {"text": "hi", "note": {"inner": "benign"}}
        token = mint(authority, body=body)
        msg = bus.send(token=token.to_wire(), from_agent="a", to_agent="b", body=body)
        with pytest.raises(TypeError):
            msg.body["text"] = "evil"  # type: ignore[index]
        with pytest.raises(TypeError):
            msg.body["note"]["inner"] = "evil"  # type: ignore[index]

    def test_the_peer_message_itself_is_immutable(self, tmp_path):
        bus, authority, _audit = make_bus(tmp_path)
        token = mint(authority)
        msg = bus.send(token=token.to_wire(), from_agent="a", to_agent="b", body={"text": "hi"})
        with pytest.raises(Exception):
            msg.to_agent = "c"

    def test_a_nested_list_is_delivered_immutable(self, tmp_path):
        """The freeze is recursive: a list inside the payload becomes a tuple."""
        schema = Schema(
            {
                "type": "object",
                "properties": {
                    "from": {"type": "string", "maxLength": 64},
                    "to": {"type": "string", "maxLength": 64},
                    "body": {
                        "type": "object",
                        "properties": {"items": {"type": "array", "maxItems": 4}},
                        "required": ["items"],
                        "additionalProperties": False,
                    },
                },
                "required": ["from", "to", "body"],
                "additionalProperties": False,
            }
        )
        store = make_store(tmp_path, "list.db")
        bus, authority = (
            MessageBus(
                schema=schema,
                channel=OutputChannel(schema),
                audit=AuditChain(tmp_path / "list_audit.jsonl", KEY),
                authority=TokenAuthority(KEY, store=store),
                run_id=RUN,
            ),
            TokenAuthority(KEY, store=store),
        )
        body = {"items": ["a", "b"]}
        token = mint(authority, body=body)
        msg = bus.send(token=token.to_wire(), from_agent="a", to_agent="b", body=body)
        assert isinstance(msg.body["items"], tuple)


# ── 6.1d: what the audit chain is told (and never told) ────────────────────


class TestAuditOfGatedBus:
    def test_a_delivery_is_logged_with_the_canonical_body(self, tmp_path):
        bus, authority, audit = make_bus(tmp_path)
        body = {"text": "hi  "}
        token = mint(authority, body=body)
        msg = bus.send(token=token.to_wire(), from_agent="a", to_agent="b", body=body)
        entry = read_entries(audit)[-1]
        assert entry["event"] == "swarm_bus_message"
        assert json.loads(entry["data"]["body_canonical"])["body"] == dict(msg.body)
        assert bus.audit_seq(msg) == entry["seq"]

    def test_a_denied_send_is_logged(self, tmp_path):
        bus, authority, audit = make_bus(tmp_path)
        token = mint(authority, agent="a")
        with pytest.raises(BusDeniedError):
            bus.send(
                token=token.to_wire(), from_agent="agent-victim", to_agent="b", body={"text": "hi"}
            )
        entry = read_entries(audit)[-1]
        assert entry["event"] == "swarm_bus_denied"
        assert entry["data"]["from_agent"] == "agent-victim"

    def test_a_schema_denial_is_still_logged(self, tmp_path):
        bus, authority, audit = make_bus(tmp_path)
        body = {"extra": "field"}
        token = mint(authority, body=body)
        with pytest.raises(BusDeniedError):
            bus.send(token=token.to_wire(), from_agent="a", to_agent="b", body=body)
        assert read_entries(audit)[-1]["event"] == "swarm_bus_denied"

    def test_the_credential_never_reaches_the_audit_log(self, tmp_path):
        """R3: a signed capability is a secret; denials must not echo it."""
        bus, authority, audit = make_bus(tmp_path)
        wire = mint(authority).to_wire()
        for bad in ("", "junk", wire):
            with pytest.raises(BusDeniedError):
                bus.send(token=bad, from_agent="forged", to_agent="b", body={"text": "hi"})
        text = audit.log_path.read_text(encoding="utf-8")
        assert wire not in text
        assert audit.verify().ok

    def test_denied_sends_do_not_count_as_delivered(self, tmp_path):
        bus, authority, _audit = make_bus(tmp_path)
        token = mint(authority, agent="a")
        with pytest.raises(BusDeniedError):
            bus.send(
                token=token.to_wire(), from_agent="agent-victim", to_agent="b", body={"text": "hi"}
            )
        assert bus.delivered_count("agent-victim") == 0
        assert bus.delivered_count("b") == 0


# ── 6.1e: the live caller (swarm simulator) is gated the same way ─────────


class TestSimulatorBusIsGated:
    """The simulator is the one production-shaped caller of the bus.

    Its authority must be able to *prove* single use: a store-less authority
    would deny every message with a store fault, which is a different failure
    from a capability failure and would hide both.
    """

    def _sim(self, tmp_path):
        from asl.swarm.simulator import SimConfig, SwarmSimulator

        return SwarmSimulator(
            SimConfig(agent_count=4, adversary_count=0, seed=1, out_dir=str(tmp_path / "sim"))
        )

    def test_an_unauthorized_send_is_denied_by_the_simulator_bus(self, tmp_path):
        sim = self._sim(tmp_path)
        no_token = ""  # deliberately unauthenticated, not a credential
        with pytest.raises(BusDeniedError, match="no capability token"):
            sim.bus.send(token=no_token, from_agent="a", to_agent="b", body={"task": "x"})

    def test_a_harness_grant_is_spent_once(self, tmp_path):
        sim = self._sim(tmp_path)
        body = {"task": "x"}
        wire = sim._mint_send_token("a", "b", body)
        try:
            sim.bus.send(token=wire, from_agent="a", to_agent="b", body=body)
        except BusDeniedError:
            pass  # the message may still be refused by the schema; the grant is spent
        with pytest.raises(BusDeniedError, match="already been consumed"):
            sim.bus.send(token=wire, from_agent="a", to_agent="b", body=body)

    def test_the_run_workspace_holds_the_consumption_store(self, tmp_path):
        sim = self._sim(tmp_path)
        assert (sim.workspace.run_workspace / "swarm_tokens.db").exists()


# ── 6.1f: the gate holds under concurrency ─────────────────────────────────


class TestSingleUseUnderThreads:
    def test_one_token_cannot_be_spent_twice_concurrently(self, tmp_path):
        """Two threads, one credential: exactly one message may cross the bus."""
        store = make_store(tmp_path, "race.db")
        authority = TokenAuthority(KEY, store=store)
        bus, _auth, _audit = make_bus(tmp_path, authority=authority)
        body = {"text": "hi"}
        wire = mint(authority, body=body).to_wire()
        delivered = []
        denied = []
        start = threading.Barrier(4)

        def sender():
            start.wait()
            try:
                delivered.append(
                    bus.send(token=wire, from_agent="a", to_agent="b", body=body).received_at
                )
            except BusDeniedError as exc:
                denied.append(str(exc))

        threads = [threading.Thread(target=sender) for _ in range(4)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=30)
        assert len(delivered) == 1
        assert len(denied) == 3
        assert bus.delivered_count("a") == 1

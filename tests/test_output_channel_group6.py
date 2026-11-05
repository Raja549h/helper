"""Verified-identity accounting in the output channel (Group 6, item 6.6).

The per-run byte, bit and rate caps are the whole point of this door, but they
were keyed on the ``run_id`` string the *caller* supplied. A caller that could
rename its run could re-issue its own budget, and every new name cost the
channel a permanent entry in a dict nobody bounded. Accounting now keys on the
verified agent, and the account table is bounded and fail-closed: a full
channel refuses new agents rather than evicting one it already metered.

``docs/invariants.md`` A1 and I7.
"""

import pytest

from asl.gateway.core import Gateway
from asl.output import OutputChannel, OutputDenied, OutputResult, Schema
from asl.output.channel import (
    ACCOUNT_KEY_MAX_CHARS,
    AGENT_KEY_PREFIX,
    DEFAULT_MAX_RUN_ACCOUNTS,
    account_key,
)

REPORT_SCHEMA = {
    "type": "object",
    "properties": {
        "summary": {"type": "string", "maxLength": 200},
        "score": {"type": "number", "minimum": 0, "maximum": 100},
    },
    "required": ["summary", "score"],
    "additionalProperties": False,
}

MSG = {"summary": "done", "score": 1.0}

#: One canonical message, in bytes — the unit every budget test multiplies.
SIZE = len(OutputChannel(Schema(REPORT_SCHEMA)).prepare(MSG).encode("utf-8"))


def make_channel(**kwargs):
    kwargs.setdefault("rate_max_messages", 10_000)
    return OutputChannel(Schema(REPORT_SCHEMA), **kwargs)


class TestKeyIsTheVerifiedAgent:
    def test_the_verified_agent_is_the_key(self):
        assert account_key("agent-1", "run-1") == f"{AGENT_KEY_PREFIX}agent-1"

    def test_the_label_is_only_a_fallback(self):
        assert account_key(None, "run-1") == "run-1"

    def test_rotating_the_run_label_does_not_reissue_the_byte_cap(self):
        channel = make_channel(max_run_bytes=SIZE * 2 + 1)
        channel.send(MSG, run_id="run-1", verified_agent_id="agent-1")
        channel.send(MSG, run_id="run-2", verified_agent_id="agent-1")
        with pytest.raises(OutputDenied, match="per-run byte cap"):
            channel.send(MSG, run_id="run-3", verified_agent_id="agent-1")

    def test_rotating_the_run_label_does_not_reissue_the_bit_budget(self):
        channel = make_channel(max_run_bits=(SIZE * 2 + 1) * 8)
        channel.send(MSG, run_id="run-1", verified_agent_id="agent-1")
        channel.send(MSG, run_id="run-2", verified_agent_id="agent-1")
        with pytest.raises(OutputDenied, match="bit budget"):
            channel.send(MSG, run_id="run-3", verified_agent_id="agent-1")

    def test_rotating_the_run_label_does_not_reopen_the_rate_window(self):
        channel = make_channel(rate_max_messages=2, rate_window_seconds=60.0)
        channel.send(MSG, run_id="run-1", verified_agent_id="agent-1")
        channel.send(MSG, run_id="run-2", verified_agent_id="agent-1")
        with pytest.raises(OutputDenied, match="rate cap"):
            channel.send(MSG, run_id="run-3", verified_agent_id="agent-1")

    def test_each_agent_gets_its_own_budget(self):
        channel = make_channel(max_run_bytes=SIZE * 2 + 1)
        channel.send(MSG, run_id="run-1", verified_agent_id="agent-1")
        channel.send(MSG, run_id="run-1", verified_agent_id="agent-2")
        channel.send(MSG, run_id="run-2", verified_agent_id="agent-1")
        with pytest.raises(OutputDenied, match="per-run byte cap"):
            channel.send(MSG, run_id="run-3", verified_agent_id="agent-1")
        # agent-2 is not charged for agent-1: it still has its second message.
        channel.send(MSG, run_id="run-2", verified_agent_id="agent-2")

    def test_an_unattributed_send_is_keyed_on_the_label_and_counted(self):
        channel = make_channel()
        channel.send(MSG, run_id="run-1")
        assert channel.unattributable_sends == 1
        assert channel.accounting("run-1").messages == 1

    def test_a_verified_send_is_not_counted_as_unattributed(self):
        channel = make_channel()
        channel.send(MSG, run_id="run-1", verified_agent_id="agent-1")
        assert channel.unattributable_sends == 0
        assert channel.accounting(f"{AGENT_KEY_PREFIX}agent-1").messages == 1

    @pytest.mark.parametrize("bad", ["", 123, b"agent-1", ["agent-1"]])
    def test_a_bad_verified_id_is_refused_not_silently_dropped(self, bad):
        channel = make_channel()
        with pytest.raises(OutputDenied, match="verified_agent_id"):
            channel.send(MSG, run_id="run-1", verified_agent_id=bad)
        assert channel.unattributable_sends == 0
        assert len(channel._runs) == 0

    def test_an_overlong_verified_id_is_refused(self):
        channel = make_channel()
        with pytest.raises(OutputDenied, match="too long"):
            channel.send(
                MSG, run_id="run-1", verified_agent_id="a" * (ACCOUNT_KEY_MAX_CHARS + 1)
            )

    def test_an_overlong_run_label_is_refused(self):
        channel = make_channel()
        with pytest.raises(OutputDenied, match="run_id"):
            channel.send(MSG, run_id="r" * (ACCOUNT_KEY_MAX_CHARS + 1))


class TestAccountsAreBounded:
    def test_flooding_distinct_accounts_stops_at_the_cap(self):
        cap = 8
        channel = make_channel(max_run_accounts=cap)
        for index in range(cap):
            channel.send(MSG, run_id=f"run-{index}", verified_agent_id=f"agent-{index}")
        assert len(channel._runs) == cap
        with pytest.raises(OutputDenied, match="maximum"):
            channel.send(MSG, run_id="run-999", verified_agent_id="agent-999")
        assert len(channel._runs) == cap

    def test_a_full_channel_refuses_new_agents_not_admitted_ones(self):
        cap = 4
        channel = make_channel(max_run_accounts=cap)
        for index in range(cap):
            channel.send(MSG, run_id=f"run-{index}", verified_agent_id=f"agent-{index}")
        with pytest.raises(OutputDenied, match="maximum"):
            channel.send(MSG, run_id="run-999", verified_agent_id="agent-999")
        # The refusal must not cost an admitted agent anything: evicting an
        # account would hand its spent budget back to it.
        assert set(channel._runs) == {f"{AGENT_KEY_PREFIX}agent-{i}" for i in range(cap)}
        assert all(a.bytes_used == SIZE for a in channel._runs.values())
        channel.send(MSG, run_id="run-0", verified_agent_id="agent-0")
        assert channel.accounting(f"{AGENT_KEY_PREFIX}agent-0").bytes_used == SIZE * 2

    def test_the_cap_applies_to_label_keyed_accounts_too(self):
        cap = 3
        channel = make_channel(max_run_accounts=cap)
        for index in range(cap):
            channel.send(MSG, run_id=f"run-{index}")
        with pytest.raises(OutputDenied, match="maximum"):
            channel.send(MSG, run_id="run-999")

    def test_reset_run_frees_a_slot(self):
        cap = 2
        channel = make_channel(max_run_accounts=cap)
        channel.send(MSG, run_id="run-0", verified_agent_id="agent-0")
        channel.send(MSG, run_id="run-1", verified_agent_id="agent-1")
        with pytest.raises(OutputDenied, match="maximum"):
            channel.send(MSG, run_id="run-2", verified_agent_id="agent-2")
        channel.reset_run("run-1", verified_agent_id="agent-1")
        channel.send(MSG, run_id="run-2", verified_agent_id="agent-2")
        assert len(channel._runs) == cap

    def test_the_default_cap_is_finite_and_configurable(self):
        channel = make_channel()
        assert channel.max_run_accounts == DEFAULT_MAX_RUN_ACCOUNTS
        assert DEFAULT_MAX_RUN_ACCOUNTS >= 1
        with pytest.raises(ValueError):
            make_channel(max_run_accounts=0)

    def test_bits_remaining_follows_the_verified_account(self):
        budget = (SIZE * 2 + 1) * 8
        channel = make_channel(max_run_bits=budget)
        channel.send(MSG, run_id="run-1", verified_agent_id="agent-1")
        assert channel.bits_remaining("run-1", verified_agent_id="agent-1") == budget - SIZE * 8
        assert channel.bits_remaining("run-2", verified_agent_id="agent-1") == budget - SIZE * 8


class TestGatewayPassesVerifiedIdentity:
    """The gateway is the only production caller, and it holds a verified id."""

    @staticmethod
    def _gateway_with(channel):
        # The real Gateway, allocated without running __init__: sanitize_outbound
        # touches nothing but the channel, so that is the whole of the wiring
        # under test.
        gateway = Gateway.__new__(Gateway)
        gateway.output_channel = channel
        return gateway

    def test_sanitize_outbound_keys_the_channel_on_the_verified_agent(self):
        channel = make_channel(max_run_bytes=SIZE * 2 + 1)
        gateway = self._gateway_with(channel)
        assert gateway.sanitize_outbound(
            MSG, run_id="run-1", verified_agent_id="agent-1"
        ) is not None
        assert gateway.sanitize_outbound(
            MSG, run_id="run-2", verified_agent_id="agent-1"
        ) is not None
        # The label changed; the identity did not. The third send is denied.
        assert (
            gateway.sanitize_outbound(MSG, run_id="run-3", verified_agent_id="agent-1") is None
        )
        assert len(channel._runs) == 1

    def test_sanitize_outbound_denies_a_malformed_verified_agent(self):
        channel = make_channel()
        gateway = self._gateway_with(channel)
        assert gateway.sanitize_outbound(MSG, run_id="run-1", verified_agent_id="") is None
        assert len(channel._runs) == 0
        assert channel.unattributable_sends == 0

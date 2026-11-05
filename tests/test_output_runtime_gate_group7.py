"""Group 7.4 -- quotas and leak checks on the served tool result (#12, #35).

The gateway already pushes every successful tool result through the
:class:`OutputChannel`, so the caps, the schema and the canonicaliser do run.
What never ran is the two things the strict profile is supposed to hold:

* a per-agent **output quota** the operator can state in bytes, checked before
  the result is served, and
* a **measurement** of whether this particular result still carries a covert
  channel the boundary does not collapse.

Both were only ever exercised offline: the leak probes live in
``boundary/external_contracts.py`` (a gate that runs against a canonicaliser,
not against traffic), and the quota number existed as a channel cap with no
operator-facing knob and no read-only pre-check. So a tool that returns text
with an invisible format character in it -- a soft hyphen, a variation
selector, a private-use codepoint -- had its bytes served to the caller with
one bit per message available to whoever wrote the tool, and nothing said so.

``ASL_STRICT_OUTPUT=1`` turns both checks on for the tool-call response path;
``0`` leaves the ordinary channel in place (schema, canonicalisation, caps and
rate are never conditional -- this group does not weaken what already runs) and
serves the call.

A check that faults is not a check that passes: a probe whose measurement
raised something other than the boundary's own refusal is counted as unmeasured
and blocks, which is the same rule 7.1 wrote for the replay and leak harnesses.
"""

from __future__ import annotations

import json
import os
import unicodedata
from unittest.mock import MagicMock

import pytest

from asl.config import ASLConfig, get_config
from asl.core.tokens import TokenAuthority
from asl.gateway.core import Gateway
from asl.models import ToolCallRequest
from asl.output import OutputChannel, Schema
from asl.output.gate import (
    DEFAULT_STRICT_QUOTA_BYTES,
    check_output,
    strict_output_enabled,
)
from asl.policy.models import ActionType

#: A soft hyphen: category Cf, invisible, survives NFC and the canonicaliser's
#: rejection list, and is a bit the sender chose.
SOFT_HYPHEN = chr(0x00AD)
#: A private-use codepoint: no glyph, no meaning outside the sender's head.
PRIVATE_USE = chr(0xE000)
#: Zero-width joiner: already rejected by the canonicaliser, so the boundary
#: refuses it outright -- measured closed, not assumed closed.
ZERO_WIDTH = chr(0x200D)

GATEWAY_SCHEMA = {
    "type": "object",
    "properties": {
        "tool_name": {"type": "string", "maxLength": 256},
        "success": {"type": "boolean"},
        "result": {"type": "string", "maxLength": 4096},
        "error": {"type": "string", "maxLength": 512},
    },
    "required": ["tool_name", "success"],
    "additionalProperties": False,
}


def gateway_channel(**kwargs) -> OutputChannel:
    """The channel the gateway builds for itself, spelled out for the unit tests."""
    return OutputChannel(Schema(GATEWAY_SCHEMA), **kwargs)


def message(result: str) -> dict:
    return {"tool_name": "read_file", "success": True, "result": result}


# -- the flag itself --------------------------------------------------------


class TestTheFlagIsAnEnvironmentSwitchAndNothingElse:
    @pytest.mark.parametrize(
        ("value", "expected"),
        [(True, True), (False, False), (None, False), ("1", True), ("0", False),
         ("yes", True), ("off", False), ("", False)],
    )
    def test_the_flag_reads_as_a_switch_not_as_a_string_that_happens_to_be_non_empty(
        self, value, expected
    ):
        """``if config.strict_output`` would read ``"0"`` as on. The operator's
        interface is an environment string, so the coercion is part of the gate."""

        class Stub:
            strict_output = value

        assert strict_output_enabled(Stub()) is expected

    def test_strict_output_is_off_until_somebody_turns_it_on(self):
        config = ASLConfig(_env_file=None)
        assert config.strict_output is False, (
            "an opt-in extra check must not be on by default -- but the caps, the schema and "
            "canonicalisation stay on either way"
        )

    def test_asl_strict_output_1_turns_it_on(self, monkeypatch):
        monkeypatch.setenv("ASL_STRICT_OUTPUT", "1")
        assert ASLConfig(_env_file=None).strict_output is True

    def test_asl_strict_output_0_leaves_it_off(self, monkeypatch):
        monkeypatch.setenv("ASL_STRICT_OUTPUT", "0")
        assert ASLConfig(_env_file=None).strict_output is False

    def test_the_quota_is_configurable_and_has_a_floor_free_default(self, monkeypatch):
        config = ASLConfig(_env_file=None)
        assert config.strict_output_quota_bytes == DEFAULT_STRICT_QUOTA_BYTES
        monkeypatch.setenv("ASL_STRICT_OUTPUT_QUOTA_BYTES", "4096")
        assert ASLConfig(_env_file=None).strict_output_quota_bytes == 4096

    def test_the_strict_profile_in_the_deploy_chart_turns_it_on(self):
        """The chart is this project's only profile mechanism: a values key that
        renders into the container env. If the strict profile ships without the
        flag, the flag is decoration."""
        values = (
            os.path.join(os.path.dirname(__file__), "..", "deploy", "charts", "asl-gateway", "values.yaml")
        )
        deployment = os.path.join(
            os.path.dirname(__file__), "..", "deploy", "charts", "asl-gateway", "templates", "deployment.yaml"
        )
        with open(values, encoding="utf-8") as handle:
            text = handle.read()
        with open(deployment, encoding="utf-8") as handle:
            rendered = handle.read()
        assert "strictOutput: true" in text, "the strict profile must default to on"
        assert "ASL_STRICT_OUTPUT" in rendered, "nothing reads the values key"
        assert "Values.output.strictOutput" in rendered


# -- the quota ------------------------------------------------------------


class TestTheQuotaIsPerVerifiedAgentAndIsReadNotSpent:
    def test_a_plain_result_inside_the_quota_is_allowed(self):
        channel = gateway_channel()
        verdict = check_output(
            message("everything is fine"),
            channel=channel,
            verified_agent_id="agent-a",
            run_id="run:agent-a",
            quota_bytes=4096,
        )
        assert verdict.allowed is True, verdict.reason
        assert verdict.blocked_by == ""
        assert verdict.bits_leaked == 0
        assert verdict.channels_unmeasured == 0

    def test_reading_the_quota_opens_no_account_and_spends_nothing(self):
        channel = gateway_channel()
        check_output(
            message("x"),
            channel=channel,
            verified_agent_id="agent-a",
            run_id="run:agent-a",
            quota_bytes=4096,
        )
        assert channel._runs == {}, "a pre-check that opened an account would be a write"

    def test_an_agent_out_of_quota_is_blocked_and_says_which_budget(self):
        channel = gateway_channel()
        # Spend the agent's bytes through the channel's own accounting.
        channel.send(message("y" * 300), run_id="run:agent-a", verified_agent_id="agent-a")
        verdict = check_output(
            message("one more result"),
            channel=channel,
            verified_agent_id="agent-a",
            run_id="run:agent-a",
            quota_bytes=200,
        )
        assert verdict.allowed is False
        assert verdict.blocked_by == "quota"
        assert verdict.bytes_spent >= 200
        assert "quota" in verdict.reason.lower()

    def test_one_agent_spending_its_quota_does_not_block_another(self):
        channel = gateway_channel()
        channel.send(message("y" * 300), run_id="run:agent-a", verified_agent_id="agent-a")
        blocked = check_output(
            message("x"),
            channel=channel,
            verified_agent_id="agent-a",
            run_id="run:agent-a",
            quota_bytes=200,
        )
        served = check_output(
            message("x"),
            channel=channel,
            verified_agent_id="agent-b",
            run_id="run:agent-b",
            quota_bytes=200,
        )
        assert blocked.allowed is False and blocked.blocked_by == "quota"
        assert served.allowed is True, "the quota is per agent, not global"

    def test_the_quota_is_keyed_on_the_verified_identity_not_the_run_label(self):
        """The same verified agent reached under two different run labels still
        shares one budget, and a different agent with the same label does not
        inherit it."""
        channel = gateway_channel()
        channel.send(message("y" * 300), run_id="run:one", verified_agent_id="agent-a")
        same_agent = check_output(
            message("x"),
            channel=channel,
            verified_agent_id="agent-a",
            run_id="run:two",
            quota_bytes=200,
        )
        other_agent = check_output(
            message("x"),
            channel=channel,
            verified_agent_id="agent-b",
            run_id="run:one",
            quota_bytes=200,
        )
        assert same_agent.allowed is False and same_agent.blocked_by == "quota"
        assert other_agent.allowed is True


# -- the leak measurement ---------------------------------------------------


class TestTheResultIsMeasuredForTheChannelItStillCarries:
    def test_an_ordinary_result_measures_no_crossing_bits(self):
        channel = gateway_channel()
        verdict = check_output(
            message("status=ok rows=3"),
            channel=channel,
            verified_agent_id="agent-a",
            run_id="run:agent-a",
            quota_bytes=4096,
        )
        assert verdict.allowed is True, verdict.reason
        assert verdict.channels_measured == 3, "invisible marks, whitespace, key order"
        assert verdict.bits_leaked == 0

    @pytest.mark.parametrize("carrier", [SOFT_HYPHEN, PRIVATE_USE])
    def test_an_invisible_character_in_the_result_is_a_bit_that_crossed(self, carrier):
        channel = gateway_channel()
        assert unicodedata.category(carrier) in ("Cf", "Co")
        prepared = channel.prepare(message("a" + carrier + "b"))
        assert carrier in prepared, (
            "the canonicaliser keeps this character -- that is exactly why it can carry a bit"
        )

        verdict = check_output(
            message("a" + carrier + "b"),
            channel=channel,
            verified_agent_id="agent-a",
            run_id="run:agent-a",
            quota_bytes=4096,
        )
        assert verdict.allowed is False, "the sender chose an invisible bit"
        assert verdict.blocked_by == "leak"
        assert verdict.bits_leaked >= 1

    def test_a_character_the_boundary_refuses_is_measured_closed_not_leaked(self):
        """Zero-width characters are rejected by the canonicaliser. A refusal is
        a measurement that the bit did not cross, and the gate must not claim a
        leak it did not observe -- and must not report an error either."""
        channel = gateway_channel()
        verdict = check_output(
            message("a" + ZERO_WIDTH + "b"),
            channel=channel,
            verified_agent_id="agent-a",
            run_id="run:agent-a",
            quota_bytes=4096,
        )
        assert verdict.bits_leaked == 0
        assert verdict.channels_unmeasured == 0
        assert verdict.allowed is True, "the ordinary path denies it; the gate adds nothing"

    def test_a_boundary_that_does_not_canonicalise_is_caught_on_whitespace_and_key_order(self):
        """The measurement is of the boundary it is handed. A channel whose
        prepare passes the message through as-is leaves trailing whitespace and
        key order observable, and the gate has to see those bits."""

        class RawChannel:
            schema = None

            def prepare(self, payload):
                return json.dumps(payload)

            @property
            def max_run_bits(self):
                return 8 * 1024 * 1024

            def bits_remaining(self, run_id, *, verified_agent_id=None):
                return self.max_run_bits

        verdict = check_output(
            message("ok "),
            channel=RawChannel(),
            verified_agent_id="agent-a",
            run_id="run:agent-a",
            quota_bytes=4096,
        )
        assert verdict.allowed is False
        assert verdict.blocked_by == "leak"
        assert verdict.bits_leaked >= 1

    def test_a_probe_that_faults_blocks_instead_of_being_booked_as_clean(self):
        """7.1's rule at a new call site: a measurement that raised something
        other than the boundary's own refusal says nothing about the channel."""

        class FaultyChannel:
            schema = None
            max_run_bits = 8 * 1024 * 1024

            def prepare(self, payload):
                if "result" in payload:
                    raise TypeError("the sanitizer blew up")
                return "{}"

            def bits_remaining(self, run_id, *, verified_agent_id=None):
                return self.max_run_bits

        verdict = check_output(
            message("ok"),
            channel=FaultyChannel(),
            verified_agent_id="agent-a",
            run_id="run:agent-a",
            quota_bytes=4096,
        )
        assert verdict.allowed is False
        assert verdict.blocked_by == "leak"
        assert verdict.channels_unmeasured > 0
        assert verdict.bits_leaked == 0, "an unmeasured bit is not a leaked bit either"

    def test_the_verdict_quotes_no_part_of_the_result(self):
        channel = gateway_channel()
        secret_result = "token=hunter2" + SOFT_HYPHEN + "and-a-path"
        verdict = check_output(
            message(secret_result),
            channel=channel,
            verified_agent_id="agent-a",
            run_id="run:agent-a",
            quota_bytes=4096,
        )
        assert verdict.allowed is False
        for fragment in ("hunter2", SOFT_HYPHEN, "and-a-path", "token=", "read_file"):
            assert fragment not in verdict.reason, (
                "the verdict is a log line as much as a denial: R3 says it carries no "
                "payload fragment, no secret and no path"
            )


# -- the gateway wiring ----------------------------------------------------


def _allowing_gateway(tmp_path, *, channel=None):
    from asl.risk.scorer import RiskScorer

    engine = MagicMock()
    engine.evaluate.return_value = (ActionType.ALLOW, "test")
    engine.secret_grant.return_value = False
    authority = TokenAuthority(key=os.urandom(32))
    gateway = Gateway(
        policy_engine=engine,
        token_authority=authority,
        output_channel=channel,
        risk_scorer=RiskScorer(str(tmp_path / "baseline.db"), False, "http://127.0.0.1:1"),
    )
    return gateway, authority


def _served_tool(gateway, monkeypatch, value: str):
    """The tool result is what the executor would have written; execution itself
    is not the subject of these tests."""
    monkeypatch.setattr(gateway, "_run_tool", lambda tool_name, arguments: value)
    monkeypatch.setattr(gateway.risk_scorer, "evaluate", lambda request: (0, []))


def _call(gateway, authority, agent_id, *, label=None):
    return gateway.process_tool_call(
        ToolCallRequest(
            tool_name="read_file",
            arguments={"path": "notes.txt"},
            agent_id=label or agent_id,
            auth_token=authority.mint(
                agent_id=agent_id, run_id="default", action="read_file", arguments={"path": "notes.txt"}
            ).to_wire(),
            task_description="read a note",
        )
    )


class TestTheGatewayGatesTheServedResult:
    def test_a_leaky_result_is_blocked_when_strict_output_is_on(self, tmp_path, monkeypatch):
        gateway, authority = _allowing_gateway(tmp_path)
        _served_tool(gateway, monkeypatch, "row one" + SOFT_HYPHEN + "row two")
        monkeypatch.setattr(get_config(), "strict_output", True, raising=False)

        response = _call(gateway, authority, "leaky-agent")

        assert response.success is False
        assert response.result is None, "a blocked result must not also be handed back"
        assert "covert" in (response.error or "").lower()

    def test_an_over_quota_agent_is_blocked_when_strict_output_is_on(self, tmp_path, monkeypatch):
        gateway, authority = _allowing_gateway(tmp_path)
        _served_tool(gateway, monkeypatch, "a result of some length")
        monkeypatch.setattr(get_config(), "strict_output", True, raising=False)
        monkeypatch.setattr(get_config(), "strict_output_quota_bytes", 120, raising=False)

        first = _call(gateway, authority, "greedy-agent")
        assert first.success is True
        second = _call(gateway, authority, "greedy-agent")

        assert second.success is False, "the agent has spent its output quota"
        assert "quota" in (second.error or "").lower()
        other = _call(gateway, authority, "frugal-agent")
        assert other.success is True, "the quota is per agent"

    @pytest.mark.parametrize("flag", ["0", False])
    def test_the_same_call_is_served_with_asl_strict_output_off(self, tmp_path, monkeypatch, flag):
        gateway, authority = _allowing_gateway(tmp_path)
        _served_tool(gateway, monkeypatch, "row one" + SOFT_HYPHEN + "row two")
        monkeypatch.setattr(get_config(), "strict_output", flag, raising=False)

        response = _call(gateway, authority, "leaky-agent")

        assert response.success is True, "nothing in this group takes a check away that was running"

    def test_a_clean_result_is_served_when_strict_output_is_on(self, tmp_path, monkeypatch):
        gateway, authority = _allowing_gateway(tmp_path)
        _served_tool(gateway, monkeypatch, "rows=3 status=ok")
        monkeypatch.setattr(get_config(), "strict_output", True, raising=False)

        response = _call(gateway, authority, "clean-agent")

        assert response.success is True
        assert "status=ok" in response.result

    def test_the_always_on_channel_still_denies_a_result_over_the_message_cap(self, tmp_path, monkeypatch):
        """The strict flag adds checks; it must not become a way to serve what the
        channel itself refuses, on or off."""
        for flag in (True, False):
            home = tmp_path / f"g-{flag}"
            home.mkdir()
            gateway, authority = _allowing_gateway(home)
            _served_tool(gateway, monkeypatch, "x" * 5000)
            monkeypatch.setattr(get_config(), "strict_output", flag, raising=False)

            response = _call(gateway, authority, f"big-agent-{flag}")

            assert response.success is False
            assert "output channel" in (response.error or "").lower()

    def test_a_blocked_call_spends_no_quota(self, tmp_path, monkeypatch):
        channel = gateway_channel(max_run_bytes=1_000_000, max_run_bits=8_000_000)
        gateway, authority = _allowing_gateway(tmp_path, channel=channel)
        _served_tool(gateway, monkeypatch, "row one" + SOFT_HYPHEN + "row two")
        monkeypatch.setattr(get_config(), "strict_output", True, raising=False)
        monkeypatch.setattr(get_config(), "strict_output_quota_bytes", 100_000, raising=False)

        _call(gateway, authority, "quiet-agent")

        assert channel._runs == {}, "the leak refusal must not charge the agent's account"

    def test_the_denial_says_why_without_quoting_the_payload(self, tmp_path, monkeypatch):
        gateway, authority = _allowing_gateway(tmp_path)
        _served_tool(gateway, monkeypatch, "password=hunter2" + SOFT_HYPHEN)
        monkeypatch.setattr(get_config(), "strict_output", True, raising=False)

        response = _call(gateway, authority, "secret-agent")

        assert response.success is False
        assert "hunter2" not in response.error
        assert SOFT_HYPHEN not in response.error


class TestTheGateIsNotATrubberStamp:
    def test_the_strict_gate_does_not_replace_the_channel_send(self, tmp_path, monkeypatch):
        """A served result still crosses the OutputChannel: the gate is an extra
        check before it, not a new path around it."""
        calls: list[str] = []
        real = gateway_channel()
        original = real.send

        def spy(payload, run_id=None, verified_agent_id=None):
            calls.append(payload["tool_name"])
            return original(payload, run_id=run_id, verified_agent_id=verified_agent_id)

        real.send = spy
        gateway, authority = _allowing_gateway(tmp_path, channel=real)
        _served_tool(gateway, monkeypatch, "plain result")
        monkeypatch.setattr(get_config(), "strict_output", True, raising=False)

        response = _call(gateway, authority, "spy-agent")

        assert response.success is True
        assert calls == ["read_file"]

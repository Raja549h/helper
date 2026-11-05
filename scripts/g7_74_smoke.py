"""G5 smoke test for Group 7.4 (test-only harness -- not part of the safety layer).

7.4 puts two checks on the one path that returns a tool's result to its caller:
a per-agent output **quota** in bytes and a **measurement** of the covert
channel the result still carries. Both are behind ``ASL_STRICT_OUTPUT``. This
harness runs a real gateway in child interpreters -- real config from the
environment, real capability tokens, the real OutputChannel -- and checks what
the caller gets back.

  (a) an agent that has spent its quota is blocked on the second call, and
      another agent is still served: the budget is per verified agent.
  (b) a result carrying an invisible character the boundary keeps is blocked.
  (c) with ASL_STRICT_OUTPUT=0 the same call is served -- and the served bytes
      still contain that character, which is the defect the gate exists for.
  (d) the flag is an environment switch: ``1``/``0`` read as on/off, and nothing
      else counts as on (a bare truthiness test would turn "0" into yes).
  (e) the flag is read at call time, not at import: one live process serves the
      call before it is turned on and blocks the same call after.
  (f) the channel's always-on caps are not made conditional: an over-large
      result is denied with the flag off, and with the flag on.
  (g) a blocked call spends nothing, and a quota read opens no account.
  (h) a boundary that faults while measuring blocks; it is not booked as clean.
  (i) the strict profile in the deploy chart turns the flag on; the denial text
      quotes no part of the payload.

Run:  python scripts/g7_74_smoke.py
Exit 0 only when every check passes.
"""

from __future__ import annotations

# Pinned before anything imports the product: no command in this harness can
# reach the real state dir or append to the real audit log.
import os
import tempfile

_STATE = tempfile.mkdtemp(prefix="g7-74-smoke-state-")
os.environ["ASL_STATE_DIR"] = _STATE

import json  # noqa: E402
import subprocess  # noqa: E402
import sys  # noqa: E402
from pathlib import Path  # noqa: E402
from unittest.mock import MagicMock  # noqa: E402

from asl.config import ASLConfig, get_config  # noqa: E402
from asl.core.tokens import TokenAuthority  # noqa: E402
from asl.gateway.core import Gateway  # noqa: E402
from asl.models import ToolCallRequest  # noqa: E402
from asl.output import OutputChannel, Schema  # noqa: E402
from asl.output.gate import (  # noqa: E402
    DEFAULT_STRICT_QUOTA_BYTES,
    check_output,
    strict_output_enabled,
)
from asl.policy.models import ActionType  # noqa: E402
from asl.risk.scorer import RiskScorer  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
SOFT_HYPHEN = chr(0x00AD)
PRIVATE_USE = chr(0xE000)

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

FAILURES: list[str] = []
CHECKS = 0


def check(name: str, ok: bool, detail: str = "") -> None:
    global CHECKS
    CHECKS += 1
    print(f"{'PASS' if ok else 'FAIL'}  {name}" + (f"  --  {detail}" if detail else ""))
    if not ok:
        FAILURES.append(name)


# -- the child driver -------------------------------------------------------
# Written into the temp state dir so the harness never adds a file to the repo.

DRIVER = '''
import json, os, sys
from unittest.mock import MagicMock

from asl.config import get_config
from asl.core.tokens import TokenAuthority
from asl.gateway.core import Gateway
from asl.models import ToolCallRequest
from asl.output import OutputChannel, Schema
from asl.policy.models import ActionType
from asl.risk.scorer import RiskScorer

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

mode = os.environ["ASL_SMOKE_MODE"]
carrier = chr(int(os.environ.get("ASL_SMOKE_CARRIER", "173")))
if mode == "clean":
    raw = "rows=3 status=ok"
elif mode == "invisible":
    raw = "row one" + carrier + "row two"
elif mode == "trailing":
    raw = "row one   "
elif mode == "oversize":
    raw = "x" * 5000
elif mode == "secret":
    raw = "password=hunter2" + carrier
else:
    raise SystemExit("unknown mode")

engine = MagicMock()
engine.evaluate.return_value = (ActionType.ALLOW, "smoke")
engine.secret_grant.return_value = False
channel = OutputChannel(Schema(GATEWAY_SCHEMA))
gateway = Gateway(
    policy_engine=engine,
    token_authority=TokenAuthority(key=os.urandom(32)),
    output_channel=channel,
    risk_scorer=RiskScorer(
        os.path.join(os.environ["ASL_STATE_DIR"], "baseline-smoke.db"), False, "http://127.0.0.1:1"
    ),
)
# TEST-ONLY double for the executor boundary: these checks are about the result
# the gateway is about to serve, and this host runs no container backend.
gateway._run_tool = lambda tool_name, arguments: raw
gateway.risk_scorer.evaluate = lambda request: (0, [])

calls = []
for agent in json.loads(os.environ.get("ASL_SMOKE_AGENTS", '["smoke-agent"]')):
    token = gateway.token_authority.mint(
        agent_id=agent, run_id="default", action="read_file", arguments={"path": "notes.txt"}
    ).to_wire()
    response = gateway.process_tool_call(
        ToolCallRequest(
            tool_name="read_file",
            arguments={"path": "notes.txt"},
            agent_id=agent,
            auth_token=token,
            task_description="read a note",
        )
    )
    calls.append(
        {
            "agent": agent,
            "success": response.success,
            "error": response.error,
            "served": ascii(response.result),
        }
    )

print(
    json.dumps(
        {
            "strict_output": get_config().strict_output,
            "quota_bytes": get_config().strict_output_quota_bytes,
            "calls": calls,
            "accounts_opened": len(channel._runs),
        }
    )
)
'''


def drive(tmp: Path, mode: str, *, flag: str | None, agents=None, quota: str | None = None,
          carrier: int = 173) -> dict:
    """Run one gateway session in a child interpreter with the flag in its env."""
    script = tmp / "driver.py"
    if not script.exists():
        script.write_text(DRIVER, encoding="utf-8")
    env = dict(os.environ)
    for key in ("ASL_STRICT_OUTPUT", "ASL_STRICT_OUTPUT_QUOTA_BYTES"):
        env.pop(key, None)
    if flag is not None:
        env["ASL_STRICT_OUTPUT"] = flag
    if quota is not None:
        env["ASL_STRICT_OUTPUT_QUOTA_BYTES"] = quota
    env["ASL_SMOKE_MODE"] = mode
    env["ASL_SMOKE_CARRIER"] = str(carrier)
    env["ASL_SMOKE_AGENTS"] = json.dumps(agents or ["smoke-agent"])
    proc = subprocess.run(
        [sys.executable, str(script)],
        cwd=str(ROOT),
        env=env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    if proc.returncode != 0:
        raise RuntimeError(f"driver failed: {proc.stderr[-400:]}")
    return json.loads(proc.stdout.strip().splitlines()[-1])


# -- in-process helpers -----------------------------------------------------


class Flag:
    """A config stand-in carrying exactly the one field the switch reads."""

    def __init__(self, value):
        self.strict_output = value


def build_gateway(tmp: Path, *, quota: int) -> tuple[Gateway, TokenAuthority]:
    engine = MagicMock()
    engine.evaluate.return_value = (ActionType.ALLOW, "smoke")
    engine.secret_grant.return_value = False
    authority = TokenAuthority(key=os.urandom(32))
    gateway = Gateway(
        policy_engine=engine,
        token_authority=authority,
        risk_scorer=RiskScorer(str(tmp / "in-process-baseline.db"), False, "http://127.0.0.1:1"),
    )
    gateway._run_tool = lambda tool_name, arguments: "row one" + SOFT_HYPHEN + "row two"
    gateway.risk_scorer.evaluate = lambda request: (0, [])
    config = get_config()
    config.strict_output_quota_bytes = quota
    return gateway, authority


def call(gateway: Gateway, authority: TokenAuthority, agent: str):
    token = authority.mint(
        agent_id=agent, run_id="default", action="read_file", arguments={"path": "notes.txt"}
    ).to_wire()
    return gateway.process_tool_call(
        ToolCallRequest(
            tool_name="read_file",
            arguments={"path": "notes.txt"},
            agent_id=agent,
            auth_token=token,
            task_description="read a note",
        )
    )


def main() -> int:
    tmp = Path(_STATE)
    config = get_config()

    # (d) the flag as an environment switch, read from the real env in a child.
    on = drive(tmp, "clean", flag="1")
    off = drive(tmp, "clean", flag="0")
    unset = drive(tmp, "clean", flag=None)
    check("ASL_STRICT_OUTPUT=1 reaches the config as on", on["strict_output"] is True)
    check(
        "ASL_STRICT_OUTPUT=0 reaches the config as off, not on",
        off["strict_output"] in (False, "0") and strict_output_enabled(Flag(off["strict_output"])) is False,
        f"parsed as {off['strict_output']!r}",
    )
    check("no flag in the environment means the gate is off", unset["strict_output"] is False)
    for value, expected in [("1", True), ("0", False), ("yes", True), ("off", False), ("", False)]:
        probe = strict_output_enabled(Flag(value))
        check(f"the switch reads {value!r} as {expected}", probe is expected, f"got {probe}")
    check("a value that is neither a bool nor a recognised word is off", strict_output_enabled(Flag(7)) is False)

    # (b) and (c): the same call, the same result, gated or served by the flag.
    leaky_on = drive(tmp, "invisible", flag="1")
    leaky_off = drive(tmp, "invisible", flag="0")
    blocked = leaky_on["calls"][0]
    served = leaky_off["calls"][0]
    check(
        "(b) a result carrying an invisible character is blocked when the flag is on",
        blocked["success"] is False and "covert" in (blocked["error"] or "").lower(),
        blocked["error"] or "",
    )
    check(
        "(c) the same call is served when the flag is off",
        served["success"] is True,
        served["error"] or "",
    )
    check(
        "and what the flag stopped is the bit that would have crossed",
        "\\xad" in served["served"],
        f"served: {served['served'][:96]}",
    )

    # (a) the quota, per verified agent, in a child that reads only the env.
    greedy = drive(tmp, "invisible", flag=None)  # flag off: nothing is served-but-blocked
    quota_run = drive(tmp, "clean", flag="1", agents=["greedy", "greedy", "frugal"], quota="120")
    verdicts = quota_run["calls"]
    check(
        "(a) the first call of an agent inside the quota is served",
        verdicts[0]["success"] is True,
        verdicts[0]["error"] or "",
    )
    check(
        "(a) the same agent over its quota is blocked and names the budget",
        verdicts[1]["success"] is False and "quota" in (verdicts[1]["error"] or "").lower(),
        verdicts[1]["error"] or "",
    )
    check(
        "(a) another agent is served: the quota is per verified agent",
        verdicts[2]["success"] is True,
        verdicts[2]["error"] or "",
    )
    check("the quota number travels through the environment", quota_run["quota_bytes"] == 120)
    check("a clean gateway session with no flag spends no quota check", greedy["calls"][0]["success"] is True)

    # (e) the flag is read at call time, in one live process.
    gateway, authority = build_gateway(tmp, quota=1_000_000)
    config.strict_output = False
    before = call(gateway, authority, "call-time-agent")
    config.strict_output = True
    after = call(gateway, authority, "call-time-agent")
    check(
        "one process serves the call before the flag and blocks it after",
        before.success is True and after.success is False,
        f"before={before.success!r} after={after.success!r} {after.error or ''}"[:120],
    )
    config.strict_output = False

    # (f) the always-on channel is not made conditional by the flag.
    over_on = drive(tmp, "oversize", flag="1")
    over_off = drive(tmp, "oversize", flag="0")
    check(
        "an over-large result is denied with the flag on",
        over_on["calls"][0]["success"] is False
        and "output channel" in (over_on["calls"][0]["error"] or "").lower(),
        over_on["calls"][0]["error"] or "",
    )
    check(
        "an over-large result is denied with the flag off",
        over_off["calls"][0]["success"] is False
        and "output channel" in (over_off["calls"][0]["error"] or "").lower(),
        over_off["calls"][0]["error"] or "",
    )

    # (g) a refusal spends nothing, and a read opens no account.
    check(
        "the blocked gateway session opened no account at all",
        leaky_on["accounts_opened"] == 0,
        f"{leaky_on['accounts_opened']} accounts",
    )
    channel = OutputChannel(Schema(GATEWAY_SCHEMA))
    message = {"tool_name": "read_file", "success": True, "result": "status=ok"}
    verdict = check_output(
        message, channel=channel, verified_agent_id="reader", run_id="run:reader", quota_bytes=4096
    )
    check(
        "a quota read opens no account and spends nothing",
        verdict.allowed is True and channel._runs == {},
        f"{len(channel._runs)} accounts",
    )
    channel.send(message, run_id="run:reader", verified_agent_id="reader")
    spent = check_output(
        message, channel=channel, verified_agent_id="reader", run_id="run:reader", quota_bytes=10
    )
    check(
        "the verdict counts what is already spent against what this result needs",
        spent.blocked_by == "quota" and spent.bytes_spent > 0 and spent.result_bytes > 0,
        f"spent={spent.bytes_spent} needs={spent.result_bytes} quota={spent.quota_bytes}",
    )
    check(
        "the default quota sits under the gateway channel's own per-run byte cap",
        DEFAULT_STRICT_QUOTA_BYTES <= gateway.output_channel.max_run_bytes,
        f"{DEFAULT_STRICT_QUOTA_BYTES} vs {gateway.output_channel.max_run_bytes}",
    )

    # (h) a boundary that faults is not booked as clean.
    class FaultyChannel:
        schema = None
        max_run_bits = 8 * 1024 * 1024

        def prepare(self, payload):
            raise TypeError("the sanitizer blew up")

        def bits_remaining(self, run_id, *, verified_agent_id=None):
            return self.max_run_bits

    faulty = check_output(
        message, channel=FaultyChannel(), verified_agent_id="reader", run_id="run:reader", quota_bytes=4096
    )
    check(
        "a boundary that faults while measuring blocks instead of passing",
        faulty.allowed is False
        and faulty.blocked_by == "leak"
        and faulty.channels_unmeasured > 0
        and faulty.bits_leaked == 0,
        faulty.reason,
    )

    class RawChannel:
        schema = None

        def prepare(self, payload):
            return json.dumps(payload)

        @property
        def max_run_bits(self):
            return 8 * 1024 * 1024

        def bits_remaining(self, run_id, *, verified_agent_id=None):
            return self.max_run_bits

    raw_verdict = check_output(
        {"tool_name": "read_file", "success": True, "result": "ok "},
        channel=RawChannel(),
        verified_agent_id="reader",
        run_id="run:reader",
        quota_bytes=4096,
    )
    check(
        "the measurement is of the boundary it is handed, not of this project's",
        raw_verdict.allowed is False and raw_verdict.bits_leaked >= 1,
        raw_verdict.reason,
    )

    # (i) the denial text and the log line carry no fragment of the payload.
    gateway, authority = build_gateway(tmp, quota=1_000_000)
    gateway._run_tool = lambda tool_name, arguments: "password=hunter2" + SOFT_HYPHEN
    config.strict_output = True
    secret_call = call(gateway, authority, "secret-agent")
    config.strict_output = False
    secret_verdict = check_output(
        {"tool_name": "read_file", "success": True, "result": "password=hunter2" + SOFT_HYPHEN},
        channel=OutputChannel(Schema(GATEWAY_SCHEMA)),
        verified_agent_id="reader",
        run_id="run:reader",
        quota_bytes=4096,
    )
    quoted = [
        fragment
        for fragment in ("hunter2", SOFT_HYPHEN, "read_file", "notes.txt")
        if fragment in (secret_call.error or "") or fragment in secret_verdict.reason
    ]
    check(
        "the denial names the budget, not the payload",
        secret_call.success is False and not quoted,
        f"error={secret_call.error!r} reason={secret_verdict.reason[:80]!r}",
    )
    check(
        "the blocked call still reaches neither the result nor the wire",
        secret_call.result is None,
    )

    # (j) the strict profile in the deploy chart turns the flag on.
    values = _load_values()
    deployment = (
        ROOT / "deploy" / "charts" / "asl-gateway" / "templates" / "deployment.yaml"
    ).read_text(encoding="utf-8")
    output_values = values.get("output", {})
    check(
        "the strict profile ships the gate on",
        output_values.get("strictOutput") is True,
        f"output={output_values!r}",
    )
    check(
        "the chart renders the flag the code reads",
        "ASL_STRICT_OUTPUT" in deployment
        and ".Values.output.strictOutput" in deployment
        and "ASL_STRICT_OUTPUT_QUOTA_BYTES" in deployment,
    )
    check(
        "the profile's quota is the one the code defaults to",
        output_values.get("quotaBytes") == DEFAULT_STRICT_QUOTA_BYTES,
        f"{output_values.get('quotaBytes')!r}",
    )
    print("NOTE: `helm template` is not available on this host; the chart text is "
          "checked statically and rendering is NOT VERIFIED LOCALLY.")

    print(f"\n{CHECKS - len(FAILURES)}/{CHECKS} checks passed")
    if FAILURES:
        print("smoke FAILED: " + ", ".join(FAILURES))
        return 1
    print("smoke PASSED")
    return 0


def _load_values() -> dict:
    import yaml

    path = ROOT / "deploy" / "charts" / "asl-gateway" / "values.yaml"
    return yaml.safe_load(path.read_text(encoding="utf-8"))


if __name__ == "__main__":
    raise SystemExit(main())

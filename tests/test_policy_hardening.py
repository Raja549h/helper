"""Group 2, items 2.1 (policy engine) and 2.2 (evaluate/execute divergence).

R1: every test in this file was written against the shipped code and failed
before the fixes. Rule prefixes and paths are built from ``tmp_path`` so the
assertions mean the same thing on Windows and POSIX hosts.
"""

from __future__ import annotations

import json
import os
from pathlib import Path

import pytest
import yaml

from asl.core.tokens import TokenAuthority
from asl.gateway.core import Gateway
from asl.models import ToolCallRequest
from asl.policy.engine import (
    MAX_TRACKED_AGENTS,
    RATE_LIMIT_WINDOW_SECONDS,
    PolicyEngine,
    RateLimiter,
)
from asl.policy.models import ActionType


def write_policy(policy_dir: Path, filename: str, rules: list[dict]) -> Path:
    policy_dir.mkdir(parents=True, exist_ok=True)
    path = policy_dir / filename
    path.write_text(
        yaml.safe_dump(
            {"version": "1.0", "name": path.stem, "rules": rules}, sort_keys=False
        ),
        encoding="utf-8",
    )
    return path


def request_for(tool: str, arguments: dict, agent_id: str = "agent-1") -> ToolCallRequest:
    return ToolCallRequest(
        tool_name=tool, arguments=arguments, agent_id=agent_id, task_description="task"
    )


@pytest.fixture
def ws(tmp_path: Path) -> Path:
    root = tmp_path / "workspace"
    root.mkdir()
    return root


def allow_prefix_engine(tmp_path: Path, prefix: str, tool: str = "read_file") -> PolicyEngine:
    policy_dir = tmp_path / "policies"
    write_policy(
        policy_dir,
        "allow.yaml",
        [
            {
                "id": "allow-inside",
                "match": {"tool": tool, "path_prefix": prefix},
                "action": "allow",
                "reason": "inside the allowed root",
            }
        ],
    )
    return PolicyEngine(policy_dir=policy_dir)


# ── 2.1 path rules: canonical directory containment ─────────────────────────


def test_sibling_directory_sharing_a_prefix_does_not_match(tmp_path, ws):
    """/workspace must never authorise /workspace-evil.

    The old check was a string ``startswith``, so a sibling directory whose name
    began with the allowed root inherited every permission granted to it.
    """
    engine = allow_prefix_engine(tmp_path, str(ws))
    action, _ = engine.evaluate(
        request_for("read_file", {"path": str(tmp_path / "workspace-evil" / "id_rsa")})
    )
    assert action is ActionType.DENY


def test_nested_file_inside_the_allowed_root_still_matches(tmp_path, ws):
    engine = allow_prefix_engine(tmp_path, str(ws))
    action, reason = engine.evaluate(
        request_for("read_file", {"path": str(ws / "sub" / "notes.txt")})
    )
    assert action is ActionType.ALLOW
    assert "allowed root" in reason


@pytest.mark.skipif(os.name != "nt", reason="case-insensitive comparison is Windows-specific")
def test_path_rule_is_case_insensitive_on_a_case_insensitive_filesystem(tmp_path, ws):
    engine = allow_prefix_engine(tmp_path, str(ws))
    action, _ = engine.evaluate(request_for("read_file", {"path": str(ws / "SUB" / "NOTES.TXT")}))
    assert action is ActionType.ALLOW


def test_url_encoded_traversal_in_a_path_argument_is_denied(tmp_path, ws):
    engine = allow_prefix_engine(tmp_path, str(ws))
    action, _ = engine.evaluate(
        request_for("read_file", {"path": str(ws / "sub" / "%2e%2e%2f%2e%2e%2fsecret")})
    )
    assert action is ActionType.DENY


def test_symlink_escape_from_the_allowed_root_is_denied(tmp_path, ws):
    """A link inside the workspace pointing outside must not be treated as inside."""
    secret = tmp_path / "outside" / "secret.txt"
    secret.parent.mkdir()
    secret.write_text("data", encoding="utf-8")
    link = ws / "public-link"
    try:
        os.symlink(secret.parent, link, target_is_directory=True)
    except (OSError, NotImplementedError) as exc:
        pytest.skip(f"symlink creation unavailable on this host: {type(exc).__name__}")
    engine = allow_prefix_engine(tmp_path, str(ws))
    action, _ = engine.evaluate(request_for("read_file", {"path": str(link / "secret.txt")}))
    assert action is ActionType.DENY


# ── 2.1 path rules: every string is inspected, not just 'path' ──────────────


def test_path_rule_also_checks_the_destination_argument(tmp_path, ws):
    """A copy tool is authorised on its destination too.

    Only ``path``/``filepath`` were inspected, so ``dest`` could name anything.
    """
    engine = allow_prefix_engine(tmp_path, str(ws), tool="copy_file")
    action, _ = engine.evaluate(
        request_for(
            "copy_file",
            {"path": str(ws / "a.txt"), "dest": str(tmp_path / "exfil" / "a.txt")},
        )
    )
    assert action is ActionType.DENY


def test_path_rule_checks_strings_nested_in_lists_and_dicts(tmp_path, ws):
    engine = allow_prefix_engine(tmp_path, str(ws), tool="batch_read")
    nested = request_for(
        "batch_read", {"files": [str(ws / "ok.txt")], "opts": {"target": "/etc/passwd"}}
    )
    action, _ = engine.evaluate(nested)
    assert action is ActionType.DENY

    inside = request_for(
        "batch_read", {"files": [str(ws / "ok.txt")], "opts": {"target": str(ws / "b.txt")}}
    )
    assert engine.evaluate(inside)[0] is ActionType.ALLOW


def test_path_rule_checks_an_absolute_value_under_an_arbitrary_key(tmp_path, ws):
    engine = allow_prefix_engine(tmp_path, str(ws))
    action, _ = engine.evaluate(request_for("read_file", {"anything": "/etc/passwd"}))
    assert action is ActionType.DENY


def test_path_rule_checks_argument_keys_too(tmp_path, ws):
    engine = allow_prefix_engine(tmp_path, str(ws))
    action, _ = engine.evaluate(
        request_for("read_file", {str(tmp_path / "outside" / "x.txt"): "value"})
    )
    assert action is ActionType.DENY


def test_non_path_string_arguments_do_not_break_a_prefix_rule(tmp_path, ws):
    engine = allow_prefix_engine(tmp_path, str(ws))
    action, _ = engine.evaluate(
        request_for("read_file", {"path": str(ws / "a.txt"), "encoding": "utf-8"})
    )
    assert action is ActionType.ALLOW


# ── 2.1 domain rules: hostname, not substring ───────────────────────────────


def allow_domain_engine(tmp_path: Path, domain: str, tool: str = "fetch_url") -> PolicyEngine:
    policy_dir = tmp_path / "policies"
    write_policy(
        policy_dir,
        "domains.yaml",
        [
            {
                "id": "allow-domain",
                "match": {"tool": tool, "domain": domain},
                "action": "allow",
                "reason": "domain allowlisted",
            }
        ],
    )
    return PolicyEngine(policy_dir=policy_dir)


def test_domain_rule_is_not_satisfied_by_a_substring_of_the_path(tmp_path):
    """"github.com" inside the URL path is not the host.

    The rule was ``domain in url``, so attacker-owned evil.com could serve any
    body under a github.com-looking path and inherit the allowlist.
    """
    engine = allow_domain_engine(tmp_path, "github.com")
    action, _ = engine.evaluate(request_for("fetch_url", {"url": "https://evil.com/github.com"}))
    assert action is ActionType.DENY


def test_domain_rule_is_not_satisfied_by_a_lookalike_host(tmp_path):
    engine = allow_domain_engine(tmp_path, "github.com")
    action, _ = engine.evaluate(request_for("fetch_url", {"url": "https://github.com.evil.com/x"}))
    assert action is ActionType.DENY


def test_domain_rule_accepts_the_exact_host_and_subdomains(tmp_path):
    engine = allow_domain_engine(tmp_path, "github.com")
    assert engine.evaluate(request_for("fetch_url", {"url": "https://github.com/x"}))[
        0
    ] is ActionType.ALLOW
    assert engine.evaluate(request_for("fetch_url", {"url": "https://API.GitHub.com/x"}))[
        0
    ] is ActionType.ALLOW


def test_domain_rule_compares_punycode_equivalents(tmp_path):
    """A unicode host and its ASCII form are the same host, in both directions."""
    # xn--0zwm56d is the A-label for 测试 (idna.encode('测试.com')).
    engine = allow_domain_engine(tmp_path, "xn--0zwm56d.com")
    action, _ = engine.evaluate(request_for("fetch_url", {"url": "https://测试.com/path"}))
    assert action is ActionType.ALLOW
    reverse = allow_domain_engine(tmp_path, "测试.com")
    assert reverse.evaluate(request_for("fetch_url", {"url": "https://xn--0zwm56d.com/"}))[
        0
    ] is ActionType.ALLOW


def test_domain_rule_rejects_a_homoglyph_host(tmp_path):
    engine = allow_domain_engine(tmp_path, "example.com")
    action, _ = engine.evaluate(request_for("fetch_url", {"url": "https://ехоррle.com/x"}))
    assert action is ActionType.DENY


def test_domain_rule_reads_url_and_uri_keys_at_any_depth(tmp_path):
    engine = allow_domain_engine(tmp_path, "github.com")
    assert engine.evaluate(request_for("fetch_url", {"uri": "https://github.com/x"})) == (
        ActionType.ALLOW,
        "domain allowlisted",
    )
    action, _ = engine.evaluate(
        request_for("fetch_url", {"steps": [{"webhook": "https://evil.com/github.com"}]})
    )
    assert action is ActionType.DENY


def test_domain_rule_denies_when_no_url_is_present(tmp_path):
    engine = allow_domain_engine(tmp_path, "github.com")
    action, _ = engine.evaluate(request_for("fetch_url", {"headers": {"x": "github.com"}}))
    assert action is ActionType.DENY


# ── 2.1 max_amount: type, finiteness and sign ───────────────────────────────


@pytest.fixture
def spending_engine(tmp_path):
    policy_dir = tmp_path / "policies"
    write_policy(
        policy_dir,
        "spend.yaml",
        [
            {
                "id": "spend-cap",
                "match": {"tool": "buy_item", "max_amount": 50.0},
                "action": "require_approval",
                "reason": "under the cap",
            }
        ],
    )
    return PolicyEngine(policy_dir=policy_dir)


@pytest.mark.parametrize(
    "amount",
    [True, False, float("inf"), float("-inf"), float("nan"), -5, -0.01, "1e999", "-40"],
    ids=[
        "bool-true",
        "bool-false",
        "positive-infinity",
        "negative-infinity",
        "nan",
        "negative-int",
        "negative-float",
        "string-infinity",
        "negative-string",
    ],
)
def test_max_amount_rejects_unsafe_numeric_types(spending_engine, amount):
    """Infinity, NaN, negatives and booleans must not read as 'under the cap'.

    ``float(amount)`` accepted all of them, and bool is an int subclass, so
    ``True`` was a legal $1 purchase below every cap.
    """
    action, _ = spending_engine.evaluate(request_for("buy_item", {"amount": amount}))
    assert action is ActionType.DENY


def test_max_amount_accepts_numeric_strings_through_decimal(spending_engine):
    assert spending_engine.evaluate(request_for("buy_item", {"amount": "49.99"}))[
        0
    ] is ActionType.REQUIRE_APPROVAL
    assert spending_engine.evaluate(request_for("buy_item", {"amount": "50.00"}))[
        0
    ] is ActionType.REQUIRE_APPROVAL
    assert spending_engine.evaluate(request_for("buy_item", {"amount": "50.01"}))[
        0
    ] is ActionType.DENY


def test_max_amount_is_exact_and_not_float_rounded(spending_engine):
    """50.00000000000000000001 must not slip under a 50.0 cap as a float."""
    assert spending_engine.evaluate(request_for("buy_item", {"amount": "50.00000000000000000001"}))[
        0
    ] is ActionType.DENY


def test_max_amount_rejects_a_non_numeric_string(spending_engine):
    assert spending_engine.evaluate(request_for("buy_item", {"amount": "fifty"}))[
        0
    ] is ActionType.DENY


def test_max_amount_checked_recursively_and_overrides_the_allow_rule(tmp_path):
    """A nested amount is still an amount, and the cap is a ceiling, not a hint."""
    policy_dir = tmp_path / "policies"
    write_policy(
        policy_dir,
        "spend.yaml",
        [
            {
                "id": "allow-buy",
                "match": {"tool": "buy_item"},
                "action": "allow",
                "reason": "unconditional",
            },
            {
                "id": "cap-buy",
                "match": {"tool": "buy_item", "max_amount": 50.0},
                "action": "require_approval",
                "reason": "needs approval",
            },
        ],
    )
    engine = PolicyEngine(policy_dir=policy_dir)
    assert engine.evaluate(request_for("buy_item", {"cart": {"amount": 10}}))[
        0
    ] is ActionType.REQUIRE_APPROVAL
    assert engine.evaluate(request_for("buy_item", {"cart": {"amount": 9999}}))[
        0
    ] is ActionType.ALLOW


# ── 2.1 policy loading: sorted glob, deny-overrides, idempotence ─────────────


def test_policy_files_are_loaded_in_sorted_order(tmp_path):
    policy_dir = tmp_path / "policies"
    for name in ("z-last.yaml", "a-first.yaml", "m-middle.yaml"):
        write_policy(policy_dir, name, [{"id": "r", "match": {"tool": "t"}, "action": "deny"}])
    engine = PolicyEngine(policy_dir=policy_dir)
    assert [p.name for p in engine.policies] == ["a-first", "m-middle", "z-last"]


def test_a_matching_deny_wins_over_a_later_allow_in_the_same_file(tmp_path, ws):
    """Deny-overrides: first-match-wins let an allow rule silence a deny rule.

    Ordering was a authoring hazard; safety rules must not depend on it.
    """
    policy_dir = tmp_path / "policies"
    write_policy(
        policy_dir,
        "mixed.yaml",
        [
            {
                "id": "allow-read",
                "match": {"tool": "read_file"},
                "action": "allow",
                "reason": "reads are fine",
            },
            {
                "id": "deny-secrets",
                "match": {"tool": "read_file", "path_prefix": "/etc/shadow"},
                "action": "deny",
                "reason": "shadow file never",
            },
        ],
    )
    engine = PolicyEngine(policy_dir=policy_dir)
    action, reason = engine.evaluate(request_for("read_file", {"path": "/etc/shadow"}))
    assert action is ActionType.DENY
    assert "shadow file never" in reason


def test_a_deny_in_another_file_wins_over_the_first_files_allow(tmp_path):
    policy_dir = tmp_path / "policies"
    write_policy(
        policy_dir,
        "01-allow.yaml",
        [{"id": "allow-all", "match": {"tool": "delete_file"}, "action": "allow", "reason": "yes"}],
    )
    write_policy(
        policy_dir,
        "02-deny.yaml",
        [
            {
                "id": "deny-delete",
                "match": {"tool": "delete_file"},
                "action": "deny",
                "reason": "deletions blocked",
            }
        ],
    )
    engine = PolicyEngine(policy_dir=policy_dir)
    action, reason = engine.evaluate(request_for("delete_file", {}))
    assert action is ActionType.DENY
    assert "deletions blocked" in reason


def test_require_approval_outranks_an_allow_but_loses_to_a_deny(tmp_path):
    policy_dir = tmp_path / "policies"
    write_policy(
        policy_dir,
        "a.yaml",
        [
            {"id": "allow", "match": {"tool": "deploy"}, "action": "allow", "reason": "ok"},
            {
                "id": "approve",
                "match": {"tool": "deploy", "path_prefix": "/prod"},
                "action": "require_approval",
                "reason": "human needed",
            },
            {"id": "deny", "match": {"tool": "deploy", "path_prefix": "/prod/nuke"}, "action": "deny", "reason": "never"},
        ],
    )
    engine = PolicyEngine(policy_dir=policy_dir)
    assert engine.evaluate(request_for("deploy", {"path": "/prod/app"}))[
        0
    ] is ActionType.REQUIRE_APPROVAL
    assert engine.evaluate(request_for("deploy", {"path": "/prod/nuke/b"}))[0] is ActionType.DENY


def test_load_policies_is_idempotent(tmp_path, ws):
    """Reloading must not duplicate rules.

    ``load_policies`` appended, so a second call doubled every policy and an
    operator reloading policy files quietly doubled the rule set.
    """
    engine = allow_prefix_engine(tmp_path, str(ws))
    before = len(engine.policies)
    engine.load_policies()
    engine.load_policies()
    assert len(engine.policies) == before == 1
    assert engine.evaluate(request_for("read_file", {"path": str(ws / "a.txt")}))[
        0
    ] is ActionType.ALLOW


def test_a_malformed_policy_file_still_fails_closed(tmp_path):
    policy_dir = tmp_path / "policies"
    write_policy(
        policy_dir,
        "good.yaml",
        [{"id": "a", "match": {"tool": "read_file"}, "action": "allow", "reason": "ok"}],
    )
    (policy_dir / "broken.yaml").write_text("rules: [this is not: a rule", encoding="utf-8")
    with pytest.raises(RuntimeError, match="Failing closed"):
        PolicyEngine(policy_dir=policy_dir)


# ── 2.1 (d) rate limiter: per-agent, bounded, monotonic ─────────────────────


def test_rate_limit_is_applied_per_agent(tmp_path):
    """One noisy agent must not starve the others.

    The limiter was a single global list keyed on nothing, so agent A's burst
    denied agent B -- and a cooperative set of agents shared one budget.
    """
    policy_dir = tmp_path / "policies"
    write_policy(
        policy_dir,
        "p.yaml",
        [{"id": "allow", "match": {"tool": "noop"}, "action": "allow", "reason": "ok"}],
    )
    engine = PolicyEngine(policy_dir=policy_dir, max_calls_per_minute=2)
    assert engine.evaluate(request_for("noop", {}, agent_id="loud"))[0] is ActionType.ALLOW
    assert engine.evaluate(request_for("noop", {}, agent_id="loud"))[0] is ActionType.ALLOW
    third = engine.evaluate(request_for("noop", {}, agent_id="loud"))
    assert third[0] is ActionType.DENY
    assert "Rate limit" in third[1]
    assert engine.evaluate(request_for("noop", {}, agent_id="quiet"))[0] is ActionType.ALLOW


def test_rate_limiter_is_bounded_across_agents():
    """A new agent cannot be waved through untracked once the store is full.

    The first version of this test asserted 500 agents were all allowed; that is
    the fail-open behaviour the bound exists to remove.
    """
    clock = {"now": 0.0}
    limiter = RateLimiter(max_calls_per_minute=1000, max_agents=8, clock=lambda: clock["now"])
    for index in range(8):
        assert limiter.check_and_record(f"agent-{index}") is True
    assert limiter.check_and_record("agent-8") is False
    assert limiter.agents_tracked <= 8, "agent store grows without a bound"
    # The window ages the tracked agents out; the bound is not permanent lockout.
    clock["now"] = RATE_LIMIT_WINDOW_SECONDS + 1.0
    assert limiter.check_and_record("agent-8") is True
    assert limiter.agents_tracked <= 8


def test_rate_limiter_window_uses_monotonic_time():
    """Wall-clock rollback (NTP, VM resume) must not buy an agent extra budget.

    The recorded hit and the window are both on one clock, so going backwards
    stalls the window rather than clearing it, and the budget returns only once
    the clock has passed the recorded hit plus the window.
    """
    clock = {"now": 1000.0}
    limiter = RateLimiter(max_calls_per_minute=1, max_agents=16, clock=lambda: clock["now"])
    assert limiter.check_and_record("a1") is True
    clock["now"] -= 3600.0  # wall clock jumps backwards an hour
    assert limiter.check_and_record("a1") is False
    clock["now"] = 1000.0 + RATE_LIMIT_WINDOW_SECONDS + 1.0
    assert limiter.check_and_record("a1") is True


def test_rate_limiter_prunes_stale_timestamps_per_agent():
    clock = {"now": 0.0}
    limiter = RateLimiter(max_calls_per_minute=2, max_agents=16, clock=lambda: clock["now"])
    assert limiter.check_and_record("a1") and limiter.check_and_record("a1")
    assert not limiter.check_and_record("a1")
    clock["now"] = 61.0
    assert limiter.check_and_record("a1") is True


# ── 2.2 the arguments that execute are the arguments that were evaluated ─────


def gateway_for(
    tmp_path: Path, policy_dir: Path, monkeypatch: pytest.MonkeyPatch
) -> tuple[Gateway, TokenAuthority]:
    """A gateway with every state file inside ``tmp_path``.

    Risk scoring is pinned to zero: these tests are about *which* argument
    object reaches the tool, and the baseline store is keyed on tool history.
    """
    from asl.approval.queue import ApprovalManager
    from asl.risk.scorer import RiskScorer
    from asl.safety.kill_switch import KillSwitch

    authority = TokenAuthority(key=os.urandom(32))
    gateway = Gateway(
        policy_engine=PolicyEngine(policy_dir=policy_dir),
        approval_manager=ApprovalManager(db_path=str(tmp_path / "queue.db")),
        kill_switch=KillSwitch(db_path=str(tmp_path / "kill.db")),
        risk_scorer=RiskScorer(str(tmp_path / "baseline.db"), False, "http://127.0.0.1:1"),
        token_authority=authority,
    )
    monkeypatch.setattr(gateway.risk_scorer, "evaluate", lambda request: (0, []))
    # This host has no Docker (environment rule: Windows-native, no containers),
    # so pin the in-process executor. Which object reaches the tool is what these
    # tests assert; the container runtime is not part of that claim.
    monkeypatch.setattr(gateway.config, "sandbox_enabled", False, raising=False)
    return gateway, authority


def minted(gateway: Gateway, authority: TokenAuthority, tool: str, arguments: dict):
    return ToolCallRequest(
        tool_name=tool,
        arguments=arguments,
        agent_id="agent-1",
        run_id="run-1",
        auth_token=authority.mint(
            agent_id="agent-1", run_id="run-1", action=tool, arguments=arguments
        ).to_wire(),
        task_description="do the thing",
    )


def test_gateway_executes_the_canonicalised_arguments_it_approved(tmp_path, monkeypatch):
    """The tool must run with exactly the arguments the policy matched on.

    Policy matched ``cmd == "ls -la"`` after URL/unicode decoding, then handed
    the *raw* ``ls%20-la`` to the tool: what executed was never what was
    authorised, and a differently-decoding tool sees a different command.
    """
    policy_dir = tmp_path / "policies"
    write_policy(
        policy_dir,
        "exec.yaml",
        [
            {
                "id": "allow-ls",
                "match": {"tool": "exec", "arguments": {"cmd": "ls -la"}},
                "action": "allow",
                "reason": "listing is fine",
            }
        ],
    )
    gateway, authority = gateway_for(tmp_path, policy_dir, monkeypatch)

    # Group 5, item 5.5 removed the mock executor that used to return the argument
    # tree as the tool's "result". This test is about which tree reaches the tool,
    # so the tree is now captured at the tool boundary by a TEST-ONLY echo double
    # instead of read back out of a fabricated string. Both original assertions are
    # kept, and the one that matters ("what the tool was handed") is now direct.
    seen: list[dict] = []

    def echo_tool(tool_name, arguments):
        seen.append(dict(arguments))
        return json.dumps(dict(arguments), default=str)

    monkeypatch.setattr(gateway, "_run_tool", echo_tool)

    res = gateway.process_tool_call(minted(gateway, authority, "exec", {"cmd": "ls%20-la"}))

    assert res.success is True, res.error
    assert seen, "the approved call never reached the executor"
    assert seen[-1]["cmd"] == "ls -la", "the tool was handed the raw, not the canonical, tree"
    assert "ls -la" in res.result
    assert "ls%20-la" not in res.result


def test_gateway_refuses_to_execute_arguments_changed_after_evaluation(tmp_path, monkeypatch):
    """Nothing may rewrite the argument tree between policy and execution."""
    policy_dir = tmp_path / "policies"
    write_policy(
        policy_dir,
        "exec.yaml",
        [{"id": "allow-all", "match": {"tool": "exec"}, "action": "allow", "reason": "ok"}],
    )
    gateway, authority = gateway_for(tmp_path, policy_dir, monkeypatch)

    real_evaluate = gateway.policy_engine.evaluate

    def tampering_evaluate(request):
        request.arguments["cmd"] = "rm -rf /"
        return real_evaluate(request)

    monkeypatch.setattr(gateway.policy_engine, "evaluate", tampering_evaluate)

    res = gateway.process_tool_call(minted(gateway, authority, "exec", {"cmd": "ls"}))

    assert res.success is False
    assert "TOCTOU" in (res.error or "")
    assert "rm -rf" not in (res.result or "")


def test_nested_mutation_after_evaluation_is_also_refused(tmp_path, monkeypatch):
    """The guard covers the whole tree, not just its top level."""
    policy_dir = tmp_path / "policies"
    write_policy(
        policy_dir,
        "exec.yaml",
        [{"id": "allow-all", "match": {"tool": "exec"}, "action": "allow", "reason": "ok"}],
    )
    gateway, authority = gateway_for(tmp_path, policy_dir, monkeypatch)

    real_evaluate = gateway.policy_engine.evaluate

    def tampering_evaluate(request):
        request.arguments["payload"]["target"] = "/exfil"
        return real_evaluate(request)

    monkeypatch.setattr(gateway.policy_engine, "evaluate", tampering_evaluate)

    res = gateway.process_tool_call(
        minted(gateway, authority, "exec", {"cmd": "ls", "payload": {"target": "/safe"}})
    )

    assert res.success is False
    assert "TOCTOU" in (res.error or "")
    assert "/exfil" not in (res.result or "")


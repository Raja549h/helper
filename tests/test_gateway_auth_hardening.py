"""Regression tests for gateway/auth.py hardening (Group 1, item 1.9).

Defects fixed:
- math.isfinite(ts) checked before any use of timestamp
- UnicodeEncodeError / non-ASCII signatures return False (401) before compare_digest
- HMAC verified BEFORE storing the nonce
- Bounded OrderedDict LRU/TTL nonce cache (NONCE_MAX entries)
- Signed timestamp serialized unambiguously

Also covers Group 1 items 1.2 (verified-agent keying, pre-auth limiter),
1.3 (bounded approval executor + concurrency cap) and 1.4 (dashboard auth
chokepoint, CSRF delivery, strict Origin/Host parsing, operator identity).
"""

import hashlib
import hmac
import inspect
import math
import os
import time

import pytest
from fastapi import FastAPI, Request
from fastapi.testclient import TestClient
from unittest.mock import MagicMock

from asl.gateway.auth import authenticate_channel, _nonce_cache, NONCE_MAX


def test_auth_rejects_non_finite_timestamp():
    """Timestamp must be finite; NaN/Inf must not reach compare_digest."""
    secret = "s3cr3t"
    payload = b"hello"
    nonce = "nonce1"
    ts = float("nan")
    msg = f"{ts!r}:{nonce}:".encode() + payload
    sig = hmac.new(secret.encode("utf-8"), msg, hashlib.sha256).hexdigest()
    assert not authenticate_channel(payload, sig, ts, nonce, secret)


def test_auth_rejects_non_ascii_signature():
    """Non-ASCII signature characters must return False, not raise."""
    secret = "s3cr3t"
    payload = b"hello"
    ts = time.time()
    nonce = "nonce2"
    msg = f"{ts!r}:{nonce}:".encode() + payload
    sig = hmac.new(secret.encode("utf-8"), msg, hashlib.sha256).hexdigest()
    assert not authenticate_channel(payload, sig + "\u00e9", ts, nonce, secret)


def test_auth_verifies_hmac_before_storing_nonce():
    """A bad signature must not add the nonce to the cache."""
    secret = "s3cr3t"
    payload = b"hello"
    ts = time.time()
    nonce = "nonce3"
    before = set(_nonce_cache.keys())
    assert not authenticate_channel(payload, "badsignature", ts, nonce, secret)
    after = set(_nonce_cache.keys())
    assert nonce not in after, "Nonce must not be stored when HMAC fails"
    assert len(after) == len(before)


def test_auth_nonce_cache_is_bounded():
    """Nonce cache must not grow beyond NONCE_MAX entries."""
    from asl.gateway import auth as auth_module

    auth_module._nonce_cache.clear()

    secret = "s3cr3t"
    payload = b"hello"
    ts = time.time()
    for i in range(NONCE_MAX + 10):
        nonce = f"nonce-bound-{i}"
        msg = f"{ts!r}:{nonce}:".encode() + payload
        sig = hmac.new(secret.encode("utf-8"), msg, hashlib.sha256).hexdigest()
        authenticate_channel(payload, sig, ts, nonce, secret)

    assert len(auth_module._nonce_cache) <= NONCE_MAX


def test_auth_timestamp_serialized_unambiguously():
    """The signed timestamp must use an unambiguous serialization."""
    secret = "s3cr3t"
    payload = b"hello"
    ts = time.time()
    nonce = "nonce-fmt"
    import hmac

    msg = f"{ts!r}:{nonce}:".encode() + payload
    sig = hmac.new(secret.encode("utf-8"), msg, hashlib.sha256).hexdigest()
    # The exact same serialization must pass
    assert authenticate_channel(payload, sig, ts, nonce, secret)


# ─────────────────────────────────────────────────────────────────────────────
# Group 1, item 1.2 -- per-agent stores keyed on the VERIFIED agent id
# ─────────────────────────────────────────────────────────────────────────────


def _deny_engine():
    from asl.policy.engine import PolicyEngine
    from asl.policy.models import ActionType

    engine = MagicMock(spec=PolicyEngine)
    engine.evaluate.return_value = (ActionType.DENY, "denied by test policy")
    return engine


def _mint(authority, agent_id, action):
    return authority.mint(agent_id=agent_id, run_id="default", action=action, arguments={}).to_wire()


def test_risk_scoring_receives_verified_agent_id_not_header_label():
    """The risk scorer must see the token-derived id, never the client label."""
    from asl.core.tokens import TokenAuthority
    from asl.gateway.core import Gateway
    from asl.models import ToolCallRequest

    authority = TokenAuthority(key=os.urandom(32))
    scorer = MagicMock()
    scorer.evaluate.return_value = (0, [])
    gateway = Gateway(
        policy_engine=_deny_engine(), token_authority=authority, risk_scorer=scorer
    )

    request = ToolCallRequest(
        tool_name="read_file",
        arguments={},
        agent_id="label-agent",  # client-supplied label, not an identity
        auth_token=_mint(authority, "verified-agent", "read_file"),
        task_description="test",
    )
    gateway.process_tool_call(request)

    scored_request = scorer.evaluate.call_args[0][0]
    assert scored_request.agent_id == "verified-agent"


def test_taint_and_baseline_stores_keyed_on_verified_agent_id():
    """Taint checks and baseline lookups must use the verified identity."""
    from asl.core.tokens import TokenAuthority
    from asl.gateway.core import Gateway
    from asl.models import ToolCallRequest

    authority = TokenAuthority(key=os.urandom(32))
    gateway = Gateway(policy_engine=_deny_engine(), token_authority=authority)

    seen = []
    scorer = gateway.risk_scorer
    real_taint = scorer.output_scanner.is_tainted
    real_baseline = scorer.baseline.evaluate

    def spy_taint(agent_id):
        seen.append(("taint", agent_id))
        return real_taint(agent_id)

    def spy_baseline(agent_id, tool_name):
        seen.append(("baseline", agent_id))
        return real_baseline(agent_id, tool_name)

    scorer.output_scanner.is_tainted = spy_taint
    scorer.baseline.evaluate = spy_baseline

    request = ToolCallRequest(
        tool_name="read_file",
        arguments={},
        agent_id="label-agent",
        auth_token=_mint(authority, "verified-agent", "read_file"),
        task_description="test",
    )
    gateway.process_tool_call(request)

    assert ("taint", "verified-agent") in seen
    assert ("baseline", "verified-agent") in seen
    assert all(agent_id != "label-agent" for _, agent_id in seen)


def test_unauthenticated_mcp_call_is_http_401_and_spends_no_channel(monkeypatch):
    """A forged label with a bad token is rejected at the HTTP edge (G5a)."""
    from asl.gateway import mcp

    calls = []

    def spy_sanitize(payload, run_id, verified_agent_id=None):
        calls.append(run_id)
        return "blocked"

    monkeypatch.setattr(mcp.gateway, "sanitize_outbound", spy_sanitize)
    client = TestClient(mcp.app)

    response = client.post(
        "/mcp/call",
        json={"jsonrpc": "2.0", "id": 1, "method": "tools/call",
              "params": {"name": "read_file", "arguments": {}}},
        headers={"X-ASL-Agent": "victim-agent", "X-ASL-Auth": "not-a-valid-token"},
    )

    assert response.status_code == 401
    assert calls == [], "unauthenticated traffic must not touch an output channel"
    assert "victim-agent" not in response.text


def test_mcp_denial_output_channel_keyed_on_verified_identity(monkeypatch):
    """The denial's channel is named by the token identity, not X-ASL-Agent."""
    from asl.core.tokens import TokenAuthority
    from asl.gateway import mcp
    from asl.gateway.core import Gateway

    authority = TokenAuthority(key=os.urandom(32))
    monkeypatch.setattr(
        mcp,
        "gateway",
        Gateway(policy_engine=_deny_engine(), token_authority=authority),
    )

    captured = []

    def spy_sanitize(payload, run_id, verified_agent_id=None):
        captured.append(run_id)
        return "blocked"

    monkeypatch.setattr(mcp.gateway, "sanitize_outbound", spy_sanitize)
    client = TestClient(mcp.app)

    response = client.post(
        "/mcp/call",
        json={"jsonrpc": "2.0", "id": 1, "method": "tools/call",
              "params": {"name": "read_file", "arguments": {}}},
        headers={
            "X-ASL-Agent": "victim-agent",  # forged label
            "X-ASL-Auth": _mint(authority, "verified-agent", "read_file"),
        },
    )

    assert response.status_code == 200
    assert captured == ["run:verified-agent"]


# ─────────────────────────────────────────────────────────────────────────────
# Group 1, item 1.2 -- bounded per-source pre-authentication limiter
# ─────────────────────────────────────────────────────────────────────────────


def test_preauth_limiter_blocks_after_burst_per_source():
    from asl.gateway.http_security import PreAuthRateLimiter

    limiter = PreAuthRateLimiter(max_requests=3, window_seconds=60.0, max_sources=16)
    assert [limiter.allow("127.0.0.1") for _ in range(4)] == [True, True, True, False]
    # A different source has its own budget
    assert limiter.allow("127.0.0.2") is True


def test_preauth_limiter_is_bounded_in_memory():
    from asl.gateway.http_security import PreAuthRateLimiter

    limiter = PreAuthRateLimiter(max_requests=2, window_seconds=60.0, max_sources=8)
    for i in range(100):
        limiter.allow(f"127.0.0.{i % 250}")
    assert limiter.sources() <= 8


def test_middleware_rejects_preauth_flood_with_429(monkeypatch):
    from asl.gateway import mcp
    from asl.gateway.http_security import PreAuthRateLimiter

    monkeypatch.setattr(
        mcp, "_PREAUTH_LIMITER", PreAuthRateLimiter(max_requests=2, window_seconds=60.0, max_sources=8)
    )
    client = TestClient(mcp.app)
    body = {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": {"name": "read_file", "arguments": {}}}

    codes = [client.post("/mcp/call", json=body).status_code for _ in range(4)]
    # The budget admits two, then the edge sheds: the first pair reached the
    # gateway (and were rejected there for having no token), the rest never did.
    assert codes[:2] == [401, 401]
    assert codes[2:] == [429, 429]


def test_ipv6_loopback_client_is_allowed():
    """Regression: bracket-less "::1" was mangled to "" and hard-blocked."""
    from asl.gateway.http_security import is_loopback_client

    assert is_loopback_client("::1") is True
    assert is_loopback_client("[::1]") is True
    assert is_loopback_client("127.0.0.1") is True
    assert is_loopback_client("testclient") is True
    assert is_loopback_client("203.0.113.9") is False
    assert is_loopback_client("") is False


# ─────────────────────────────────────────────────────────────────────────────
# Group 1, item 1.3 -- bounded approval executor and concurrency cap
# ─────────────────────────────────────────────────────────────────────────────


def test_mcp_uses_a_bounded_dedicated_gateway_executor():
    from concurrent.futures import ThreadPoolExecutor

    from asl.gateway import mcp

    assert isinstance(mcp._GATEWAY_EXECUTOR, ThreadPoolExecutor)
    assert mcp._GATEWAY_EXECUTOR._max_workers == mcp.GATEWAY_MAX_CONCURRENCY
    assert mcp.GATEWAY_MAX_CONCURRENCY > 0


def test_mcp_returns_503_when_approval_pool_is_saturated(monkeypatch):
    from asl.gateway import mcp

    # Drain every slot so the next request cannot be scheduled.
    acquired = 0
    while mcp._GATEWAY_SLOTS.acquire(blocking=False):
        acquired += 1
    assert acquired == mcp.GATEWAY_MAX_CONCURRENCY
    try:
        client = TestClient(mcp.app)
        response = client.post(
            "/mcp/call",
            json={"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                  "params": {"name": "read_file", "arguments": {}}},
        )
        assert response.status_code == 503
    finally:
        for _ in range(acquired):
            mcp._GATEWAY_SLOTS.release()


def test_mcp_module_does_not_log_with_print():
    """Edge logging must go through the module logger, never stdout."""
    from asl.gateway import mcp

    source = inspect.getsource(mcp)
    assert "print(" not in source


# ─────────────────────────────────────────────────────────────────────────────
# Group 1, item 1.4 -- dashboard auth chokepoint, CSRF delivery, Origin parsing
# ─────────────────────────────────────────────────────────────────────────────

OPERATOR = "test-operator-token"  # noqa: S105 - test fixture


@pytest.fixture
def fake_managers(monkeypatch):
    """Keep dashboard POSTs off the real approval/kill-switch databases."""
    from asl.dashboard import app as dashboard

    approvals, kill_switch = MagicMock(), MagicMock()
    approvals.list_pending.return_value = []
    kill_switch.is_active.return_value = False
    monkeypatch.setattr(dashboard, "get_managers", lambda: (approvals, kill_switch))
    return approvals, kill_switch


def _dash_headers(client_csrf=None, origin=None, host=None, extra=None):
    h = {"X-Operator-Token": OPERATOR}
    if client_csrf is not None:
        h["X-CSRF-Token"] = client_csrf
    if origin is not None:
        h["Origin"] = origin
    if host is not None:
        h["Host"] = host
    if extra:
        h.update(extra)
    return h


def _dash_client():
    """A host app that mounts the real dashboard router (prefix /dashboard)."""
    from asl.dashboard import app as dashboard

    host_app = FastAPI()
    host_app.include_router(dashboard.router, prefix="/dashboard")
    return TestClient(host_app)


def test_malformed_origin_port_is_rejected_not_a_500(monkeypatch, fake_managers):
    """A junk port in Origin must yield 403, not ValueError -> 500."""
    from asl.dashboard import app as dashboard

    monkeypatch.setenv("ASL_OPERATOR_TOKEN", OPERATOR)
    client = _dash_client()
    response = client.post(
        "/dashboard/kill",
        headers=_dash_headers(client_csrf=dashboard._CSRF_TOKEN,
                              origin="http://127.0.0.1:notaport", host="127.0.0.1"),
    )
    assert response.status_code == 403


def test_origin_allowed_when_host_uses_non_default_port(monkeypatch, fake_managers):
    """Exact (scheme, host, port) match must pass on any loopback port."""
    from asl.dashboard import app as dashboard

    monkeypatch.setenv("ASL_OPERATOR_TOKEN", OPERATOR)
    client = _dash_client()
    response = client.post(
        "/dashboard/kill",
        headers=_dash_headers(client_csrf=dashboard._CSRF_TOKEN,
                              origin="http://127.0.0.1:8765", host="127.0.0.1:8765"),
    )
    assert response.status_code == 200


def test_origin_rejected_when_port_differs_from_host(monkeypatch, fake_managers):
    from asl.dashboard import app as dashboard

    monkeypatch.setenv("ASL_OPERATOR_TOKEN", OPERATOR)
    client = _dash_client()
    response = client.post(
        "/dashboard/kill",
        headers=_dash_headers(client_csrf=dashboard._CSRF_TOKEN,
                              origin="http://127.0.0.1:8765", host="127.0.0.1:9000"),
    )
    assert response.status_code == 403


def test_operator_identity_is_not_client_controlled(monkeypatch):
    """X-Operator-Identity must not decide the recorded operator."""
    from asl.dashboard import app as dashboard

    monkeypatch.setenv("ASL_OPERATOR_TOKEN", OPERATOR)
    identity = dashboard.verify_operator(
        {"X-Operator-Token": OPERATOR, "X-Operator-Identity": "attacker"}
    )
    assert "attacker" not in identity


def test_csrf_token_is_rendered_into_dashboard_pages(monkeypatch, fake_managers):
    """htmx needs the CSRF token in the page or state-changing clicks 403."""
    from asl.dashboard import app as dashboard

    monkeypatch.setenv("ASL_OPERATOR_TOKEN", OPERATOR)
    client = _dash_client()
    page = client.get("/dashboard/", headers=_dash_headers())
    assert page.status_code == 200
    assert dashboard._CSRF_TOKEN in page.text
    assert "X-CSRF-Token" in page.text


def test_every_dashboard_route_requires_auth(monkeypatch, fake_managers):
    """The chokepoint must cover routes added after import, not just existing 6."""
    from asl.dashboard import app as dashboard

    probe_app = FastAPI()
    probe_router = dashboard.make_router()

    @probe_router.get("/probe")
    async def _probe(request: Request):
        return {"reachable": True}

    probe_app.include_router(probe_router, prefix="/dashboard")
    client = TestClient(probe_app)

    monkeypatch.delenv("ASL_OPERATOR_TOKEN", raising=False)
    assert client.get("/dashboard/probe").status_code == 401

    monkeypatch.setenv("ASL_OPERATOR_TOKEN", OPERATOR)
    assert client.get("/dashboard/probe", headers=_dash_headers()).status_code == 200


def test_session_cookie_carries_htmx_auth_and_cannot_rescue_bad_token(monkeypatch, fake_managers):
    """The htmx UI authenticates by cookie; a bad header must not fall back to it."""
    monkeypatch.setenv("ASL_OPERATOR_TOKEN", OPERATOR)
    client = _dash_client()

    page = client.get("/dashboard/", headers=_dash_headers())
    assert page.status_code == 200
    assert "asl_dashboard_session" in page.headers.get("set-cookie", "")

    # Same client, no operator header -- the jar's cookie is the credential.
    assert client.get("/dashboard/queue").status_code == 200

    # Presenting a wrong token must fail even though the cookie is valid.
    bad = client.get("/dashboard/queue", headers={"X-Operator-Token": "wrong"})
    assert bad.status_code == 401


def test_dashboard_rejects_unauthenticated_state_change(monkeypatch, fake_managers):
    from asl.dashboard import app as dashboard

    monkeypatch.delenv("ASL_OPERATOR_TOKEN", raising=False)
    client = _dash_client()
    for path in ("/dashboard/kill", "/dashboard/resume", "/dashboard/approve/1", "/dashboard/deny/1"):
        assert client.post(path).status_code == 401, path
    for path in ("/dashboard/", "/dashboard/queue"):
        assert client.get(path).status_code == 401, path


# ─────────────────────────────────────────────────────────────────────────────
# Group 1, item 1.4 -- the dashboard must be able to see and act on a live request
# ─────────────────────────────────────────────────────────────────────────────


def test_reading_the_queue_does_not_expire_live_pending_requests(tmp_path):
    """Constructing a manager -- what every dashboard poll does -- must be inert.

    The restart sweep is a lifecycle action, not a side effect of opening the
    database. Before this, each /dashboard/queue render expired the whole queue,
    so an operator could never see or approve a request that was genuinely
    waiting, and the gateway's own poll loop lost its entry.
    """
    from asl.approval.models import ApprovalStatus
    from asl.approval.queue import ApprovalManager

    db = str(tmp_path / "queue.db")
    gateway_side = ApprovalManager(db_path=db)
    req_id = gateway_side.request_approval("tool", {}, "agent1", "task", "reason")

    dashboard_side = ApprovalManager(db_path=db)

    assert [r["id"] for r in dashboard_side.list_pending()] == [req_id]
    assert dashboard_side.get_status(req_id) == ApprovalStatus.PENDING


def test_startup_sweep_expires_pending_rows_from_a_previous_run(tmp_path):
    """The restart sweep still exists -- it is just an explicit call now."""
    from asl.approval.models import ApprovalStatus
    from asl.approval.queue import ApprovalManager

    db = str(tmp_path / "queue.db")
    previous_run = ApprovalManager(db_path=db)
    req_id = previous_run.request_approval("tool", {}, "agent1", "task", "reason")

    new_run = ApprovalManager(db_path=db)
    assert new_run.expire_stale_pending() == 1
    assert new_run.get_status(req_id) == ApprovalStatus.EXPIRED
    assert new_run.list_pending() == []


def _live_queue(tmp_path, monkeypatch):
    """Point the dashboard at a real queue database and seed one pending request."""
    from asl.approval.queue import ApprovalManager
    from asl.dashboard import app as dashboard

    db = str(tmp_path / "queue.db")
    gateway_side = ApprovalManager(db_path=db)
    req_id = gateway_side.request_approval(
        "deploy", {"env": "prod"}, "token-agent", "ship it", "policy requires approval"
    )
    monkeypatch.setattr(
        dashboard,
        "get_managers",
        lambda: (ApprovalManager(db_path=db), MagicMock()),
    )
    return dashboard, req_id, gateway_side


def test_dashboard_queue_lists_the_live_request_with_working_action_links(monkeypatch, tmp_path):
    """The Approve/Deny URLs must carry the real request id, not an empty one."""
    monkeypatch.setenv("ASL_OPERATOR_TOKEN", OPERATOR)
    dashboard, req_id, _ = _live_queue(tmp_path, monkeypatch)
    client = _dash_client()

    page = client.get("/dashboard/queue", headers=_dash_headers())

    assert page.status_code == 200
    assert "No pending requests." not in page.text
    assert "token-agent" in page.text
    assert f"/dashboard/approve/{req_id}" in page.text
    assert f"/dashboard/deny/{req_id}" in page.text


def test_dashboard_approve_transitions_the_request_the_gateway_is_awaiting(monkeypatch, tmp_path):
    """Approving through the UI has to reach the row the poll loop is watching."""
    from asl.approval.models import ApprovalStatus

    monkeypatch.setenv("ASL_OPERATOR_TOKEN", OPERATOR)
    dashboard, req_id, gateway_side = _live_queue(tmp_path, monkeypatch)
    client = _dash_client()

    response = client.post(
        f"/dashboard/approve/{req_id}",
        headers=_dash_headers(client_csrf=dashboard._CSRF_TOKEN),
    )

    assert response.status_code == 200
    assert gateway_side.get_status(req_id) == ApprovalStatus.APPROVED


def test_dashboard_deny_transitions_the_request_the_gateway_is_awaiting(monkeypatch, tmp_path):
    from asl.approval.models import ApprovalStatus

    monkeypatch.setenv("ASL_OPERATOR_TOKEN", OPERATOR)
    dashboard, req_id, gateway_side = _live_queue(tmp_path, monkeypatch)
    client = _dash_client()

    response = client.post(
        f"/dashboard/deny/{req_id}",
        headers=_dash_headers(client_csrf=dashboard._CSRF_TOKEN),
    )

    assert response.status_code == 200
    assert gateway_side.get_status(req_id) == ApprovalStatus.DENIED


def test_abandoned_approval_wait_leaves_no_approvable_request(tmp_path):
    """A wait nobody is running any more must not stay open in the queue.

    Only the timeout path withdrew its row, so a request abandoned by the Kill
    Switch stayed PENDING forever. An operator approving it would believe a
    blocked action had been released, and a later identical call would coalesce
    onto a row whose waiter is gone.
    """
    from asl.approval.queue import ApprovalManager
    from asl.exceptions import KillSwitchError
    from asl.gateway.core import Gateway
    from asl.models import ToolCallRequest
    from asl.policy.engine import PolicyEngine
    from asl.policy.models import ActionType

    approvals = ApprovalManager(db_path=str(tmp_path / "queue.db"))
    engine = MagicMock(spec=PolicyEngine)
    engine.evaluate.return_value = (ActionType.REQUIRE_APPROVAL, "needs a human")
    halted = MagicMock()
    halted.is_active.return_value = True

    gateway = Gateway(
        policy_engine=engine, approval_manager=approvals, kill_switch=halted
    )
    request = ToolCallRequest(
        tool_name="deploy", arguments={}, agent_id="agent-1", task_description="ship it"
    )

    with pytest.raises(KillSwitchError):
        # 2.2: the caller now hands _handle_approval the canonical argument tree
        # it queuees and executes, instead of it reading request.arguments itself.
        gateway._handle_approval(request, "needs a human", "agent-1", dict(request.arguments))

    assert approvals.list_pending() == []


def test_mcp_success_envelope_carries_the_real_gateway_result(monkeypatch):
    """A successful call must report the gateway's result, not a fixed string.

    The endpoint used to answer every passing call with
    "Tool executed successfully via ASL proxy" and drop the real result, which
    is a fabricated success in a production path.
    """
    from asl.gateway import mcp
    from asl.models import ToolCallResponse

    fake = MagicMock()
    fake.process_tool_call.return_value = ToolCallResponse(
        success=True,
        tool_name="read_file",
        result="real-output-from-the-tool",
        authenticated_agent_id="tok-agent",
    )
    monkeypatch.setattr(mcp, "gateway", fake)
    client = TestClient(mcp.app)

    response = client.post(
        "/mcp/call",
        json={"jsonrpc": "2.0", "id": 7, "method": "tools/call",
              "params": {"name": "read_file", "arguments": {}}},
        headers={"X-ASL-Auth": "opaque-token-checked-by-the-fake"},
    )

    assert response.status_code == 200
    text = response.json()["result"]["content"][0]["text"]
    assert text == "real-output-from-the-tool"


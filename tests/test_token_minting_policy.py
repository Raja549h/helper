"""Token-minting policy with approval limits.

Covers:
* Per-agent and per-run rate limits deny minting once the cap is reached.
* Actions in ``actions_requiring_approval`` need an approved request id.
* Approval statuses PENDING / DENIED / EXPIRED are all denied; only APPROVED mints.
* No approval manager configured → approval-required action is denied.
* Actions not requiring approval mint without an approval request id.
"""

from __future__ import annotations

from typing import Any

import pytest

from asl.core.tokens import CapabilityToken, TokenAuthority, TokenError


class _FakeApprovalManager:
    """Duck-typed stand-in for ApprovalManager: get_status(req_id) -> str."""

    def __init__(self, statuses: dict[str, str]):
        self._statuses = dict(statuses)

    def get_status(self, req_id: str) -> str:
        return self._statuses.get(req_id, "PENDING")


def _make_authority(
    *,
    actions_requiring_approval: frozenset[str] = frozenset(),
    approval_manager: Any = None,
    max_tokens_per_agent: int = 1000,
    max_tokens_per_run: int = 10000,
) -> TokenAuthority:
    return TokenAuthority(
        key=b"\x01" * 32,
        actions_requiring_approval=actions_requiring_approval,
        approval_manager=approval_manager,
        max_tokens_per_agent=max_tokens_per_agent,
        max_tokens_per_run=max_tokens_per_run,
    )


def _mint(
    authority: TokenAuthority,
    *,
    agent_id: str = "agent-1",
    run_id: str = "run-1",
    action: str = "read_file",
    approval_req_id: str | None = None,
):
    return authority.mint(
        agent_id=agent_id,
        run_id=run_id,
        action=action,
        arguments={"path": "/tmp/x"},
        approval_req_id=approval_req_id,
    )


class TestRateLimits:
    """Per-agent and per-run caps deny minting once reached."""

    def test_per_agent_limit_denies(self):
        # max_tokens_per_agent=2: third mint for the same agent is denied.
        auth = _make_authority(max_tokens_per_agent=2, max_tokens_per_run=1000)
        _mint(auth, action="a")
        _mint(auth, action="b")
        with pytest.raises(TokenError, match="rate limit"):
            _mint(auth, action="c")

    def test_per_run_limit_denies(self):
        # max_tokens_per_run=2: third mint for the same run is denied.
        auth = _make_authority(max_tokens_per_agent=1000, max_tokens_per_run=2)
        _mint(auth, action="a")
        _mint(auth, action="b")
        with pytest.raises(TokenError, match="rate limit"):
            _mint(auth, action="c")

    def test_different_agent_and_run_separate_limits(self):
        auth = _make_authority(max_tokens_per_agent=1, max_tokens_per_run=1)
        _mint(auth, agent_id="agent-a", run_id="run-a", action="a")
        _mint(auth, agent_id="agent-b", run_id="run-b", action="b")
        # Each (agent, run) pair has minted once; a second mint for either pair denies.
        with pytest.raises(TokenError):
            _mint(auth, agent_id="agent-a", run_id="run-a", action="c")
        with pytest.raises(TokenError):
            _mint(auth, agent_id="agent-b", run_id="run-b", action="d")

    def test_rate_limit_counts_only_successful_mints(self):
        # max_tokens_per_agent=2: one normal mint leaves room for one more.
        auth = _make_authority(
            actions_requiring_approval={"sensitive"},
            max_tokens_per_agent=2,
            max_tokens_per_run=1000,
        )
        _mint(auth, action="normal")
        # This one is denied for lack of approval, not rate limit.
        with pytest.raises(TokenError, match="requires an approved request id"):
            _mint(auth, action="sensitive")
        # One slot remains (the denied mint didn't consume budget).
        _mint(auth, action="normal2")
        # Now the budget is exhausted.
        with pytest.raises(TokenError, match="rate limit"):
            _mint(auth, action="normal3")


class TestApprovalGate:
    """Actions requiring approval deny unless the request is APPROVED."""

    def test_approval_required_without_request_id_denies(self):
        auth = _make_authority(actions_requiring_approval={"sensitive"})
        with pytest.raises(TokenError, match="requires an approved request id"):
            _mint(auth, action="sensitive")

    def test_approval_required_without_manager_denies(self):
        auth = _make_authority(
            actions_requiring_approval={"sensitive"}, approval_manager=None
        )
        with pytest.raises(TokenError, match="no approval manager is configured"):
            _mint(auth, action="sensitive", approval_req_id="req-1")

    def test_pending_denies(self):
        mgr = _FakeApprovalManager({"req-1": "PENDING"})
        auth = _make_authority(
            actions_requiring_approval={"sensitive"}, approval_manager=mgr
        )
        with pytest.raises(TokenError, match="is not approved"):
            _mint(auth, action="sensitive", approval_req_id="req-1")

    def test_denied_denies(self):
        mgr = _FakeApprovalManager({"req-1": "DENIED"})
        auth = _make_authority(
            actions_requiring_approval={"sensitive"}, approval_manager=mgr
        )
        with pytest.raises(TokenError, match="is not approved"):
            _mint(auth, action="sensitive", approval_req_id="req-1")

    def test_expired_denies(self):
        mgr = _FakeApprovalManager({"req-1": "EXPIRED"})
        auth = _make_authority(
            actions_requiring_approval={"sensitive"}, approval_manager=mgr
        )
        with pytest.raises(TokenError, match="is not approved"):
            _mint(auth, action="sensitive", approval_req_id="req-1")

    def test_approved_mints(self):
        mgr = _FakeApprovalManager({"req-1": "APPROVED"})
        auth = _make_authority(
            actions_requiring_approval={"sensitive"}, approval_manager=mgr
        )
        token = _mint(auth, action="sensitive", approval_req_id="req-1")
        assert isinstance(token, CapabilityToken)
        assert token.action == "sensitive"

    def test_unknown_request_id_denies(self):
        mgr = _FakeApprovalManager({})  # req-1 not in the map → defaults to PENDING
        auth = _make_authority(
            actions_requiring_approval={"sensitive"}, approval_manager=mgr
        )
        with pytest.raises(TokenError, match="is not approved"):
            _mint(auth, action="sensitive", approval_req_id="req-1")


class TestNoApprovalRequired:
    """Actions not in actions_requiring_approval mint without an approval id."""

    def test_normal_action_mints_without_approval(self):
        auth = _make_authority(actions_requiring_approval={"sensitive"})
        token = _mint(auth, action="read_file")
        assert isinstance(token, CapabilityToken)
        assert token.action == "read_file"

    def test_empty_actions_requiring_approval_mints_anything(self):
        auth = _make_authority(actions_requiring_approval=frozenset())
        token = _mint(auth, action="anything_at_all")
        assert isinstance(token, CapabilityToken)

import tempfile
import threading
from pathlib import Path

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st
from hypothesis.stateful import (
    RuleBasedStateMachine,
    invariant,
    rule,
)

from asl.approval.display import TerminalSanitizer
from asl.approval.models import ApprovalStatus
from asl.approval.queue import ApprovalManager, QueueFullError


@pytest.fixture
def queue(tmp_path: Path):
    db_path = str(tmp_path / "test_approval.db")
    return ApprovalManager(db_path=db_path, max_queue_size=5)


def test_request_and_approve(queue):
    req_id = queue.request_approval("test_tool", {"arg": 1}, "agent1", "task", "reason")
    assert queue.get_status(req_id) == ApprovalStatus.PENDING

    assert queue.approve(req_id, "admin") is True
    assert queue.get_status(req_id) == ApprovalStatus.APPROVED

    # Consume
    assert queue.verify_and_consume(req_id, "test_tool", {"arg": 1}, "agent1") is True

    # Single use -> can't consume again
    assert queue.verify_and_consume(req_id, "test_tool", {"arg": 1}, "agent1") is False


def test_coalesce_duplicates(queue):
    id1 = queue.request_approval("test_tool", {"arg": 1}, "agent1", "task1", "reason")
    id2 = queue.request_approval(
        "test_tool", {"arg": 1}, "agent1", "task2", "reason"
    )  # Same agent, tool, args
    assert id1 == id2

    # Different agent does NOT coalesce
    id3 = queue.request_approval("test_tool", {"arg": 1}, "agent2", "task2", "reason")
    assert id1 != id3


def test_argument_swap_fails(queue):
    req_id = queue.request_approval("test_tool", {"path": "/safe"}, "agent1", "task", "reason")
    queue.approve(req_id, "admin")

    # Simulate agent swapping arguments at execution time (TOCTOU)
    assert queue.verify_and_consume(req_id, "test_tool", {"path": "/unsafe"}, "agent1") is False


def test_expire_on_restart(tmp_path: Path):
    # R5: the old assertion let *any* construction of a manager expire the live
    # queue. The dashboard and CLI build one per request, so that expectation
    # encoded the defect (a 2-second poll wiped pending approvals). A restart is
    # now an explicit sweep, which is what this models.
    db_path = str(tmp_path / "restart.db")
    q1 = ApprovalManager(db_path=db_path)
    req_id = q1.request_approval("tool", {}, "a", "t", "r")

    # Restart
    q2 = ApprovalManager(db_path=db_path)
    assert q2.expire_stale_pending() == 1
    assert q2.get_status(req_id) == ApprovalStatus.EXPIRED


def test_queue_full(queue):
    for i in range(5):
        queue.request_approval(f"tool{i}", {}, "agent1", "t", "r")

    with pytest.raises(QueueFullError):
        queue.request_approval("tool_overflow", {}, "agent1", "t", "r")


def test_atomic_cas_race_condition(queue):
    req_id = queue.request_approval("race_tool", {}, "agent1", "t", "r")

    results = []

    def approver_thread():
        # Both try to approve simultaneously
        results.append(queue.approve(req_id, "admin"))

    def denier_thread():
        results.append(queue.deny(req_id, "admin2"))

    t1 = threading.Thread(target=approver_thread)
    t2 = threading.Thread(target=denier_thread)
    t1.start()
    t2.start()
    t1.join()
    t2.join()

    # Only one should succeed
    assert results.count(True) == 1
    assert results.count(False) == 1


def test_terminal_sanitizer():
    # ANSI escape code
    malicious = "Hello \x1b[31mWorld\x1b[0m"
    assert TerminalSanitizer.sanitize(malicious) == "Hello World"

    # RTL override
    rtl = "Check \u202eereh\u202c"
    assert TerminalSanitizer.sanitize(rtl) == "Check ereh"

    # Control chars (null, backspace)
    ctrl = "test\x00\x08"
    assert TerminalSanitizer.sanitize(ctrl) == "test"


# ── Hypothesis state machine for the approval queue ────────────────────────

_TOOLS = st.sampled_from(["tool_a", "tool_b", "tool_c"])
_AGENTS = st.sampled_from(["agent1", "agent2"])
_ARGS = st.dictionaries(st.sampled_from(["path", "mode", "count"]), st.integers(0, 9))


class ApprovalQueueMachine(RuleBasedStateMachine):
    """Explore request/approve/deny/consume/expire sequences and assert the
    single-use, atomic and argument-binding invariants hold on every path."""

    def __init__(self):
        super().__init__()
        import tempfile

        self._db = str(Path(tempfile.mkdtemp(prefix="asl_approval_stateful_")) / "approval.db")
        self.queue = ApprovalManager(self._db)
        # req_id -> (tool, args, agent, status)
        self.records: dict[str, tuple[str, dict, str, ApprovalStatus]] = {}

    def _pending_ids(self):
        return [
            rid
            for rid, (_, _, _, status) in self.records.items()
            if status == ApprovalStatus.PENDING
        ]

    def _approved_ids(self):
        return [
            rid
            for rid, (_, _, _, status) in self.records.items()
            if status == ApprovalStatus.APPROVED
        ]

    @rule(tool=_TOOLS, args=_ARGS, agent=_AGENTS)
    def request(self, tool, args, agent):
        req_id = self.queue.request_approval(tool, args, agent, "task", "reason")
        self.records[req_id] = (tool, args, agent, ApprovalStatus.PENDING)

    @rule()
    def approve(self):
        if not self._pending_ids():
            return
        rid = self._pending_ids()[0]
        tool, args, agent, _ = self.records[rid]
        ok = self.queue.approve(rid, "admin")
        self.records[rid] = (tool, args, agent, ApprovalStatus.APPROVED if ok else ApprovalStatus.PENDING)

    @rule()
    def deny(self):
        if not self._pending_ids():
            return
        rid = self._pending_ids()[0]
        tool, args, agent, _ = self.records[rid]
        ok = self.queue.deny(rid, "admin")
        self.records[rid] = (tool, args, agent, ApprovalStatus.DENIED if ok else ApprovalStatus.PENDING)

    @rule()
    def consume(self):
        if not self._approved_ids():
            return
        rid = self._approved_ids()[0]
        tool, args, agent, _ = self.records[rid]
        ok = self.queue.verify_and_consume(rid, tool, args, agent)
        self.records[rid] = (tool, args, agent, ApprovalStatus.CONSUMED if ok else ApprovalStatus.APPROVED)

    @rule()
    def expire(self):
        if not self._pending_ids():
            return
        rid = self._pending_ids()[0]
        tool, args, agent, _ = self.records[rid]
        ok = self.queue.expire(rid)
        self.records[rid] = (tool, args, agent, ApprovalStatus.EXPIRED if ok else ApprovalStatus.PENDING)

    @invariant()
    def status_matches_queue(self):
        for rid, (_tool, _args, _agent, status) in self.records.items():
            assert self.queue.get_status(rid) == status, rid

    @invariant()
    def single_use_consume(self):
        for rid, (tool, args, agent, status) in self.records.items():
            if status == ApprovalStatus.CONSUMED:
                assert self.queue.verify_and_consume(rid, tool, args, agent) is False


TestApprovalQueue = ApprovalQueueMachine.TestCase


# ── direct property: every request either coalesces or creates exactly one ────


@given(tool=_TOOLS, args=_ARGS, agent=_AGENTS)
@settings(max_examples=200, deadline=None)
def test_request_returns_a_pending_request(tool, args, agent):
    db = str(Path(tempfile.mkdtemp()) / "approval.db")
    q = ApprovalManager(db_path=db)
    id1 = q.request_approval(tool, args, agent, "t", "r")
    id2 = q.request_approval(tool, args, agent, "t2", "r")  # same binding -> coalesce
    assert id1 == id2
    assert q.get_status(id1) == ApprovalStatus.PENDING


@given(tool=_TOOLS, args=_ARGS, agent=_AGENTS)
@settings(max_examples=200, deadline=None)
def test_approve_then_consume_is_single_use(tool, args, agent):
    db = str(Path(tempfile.mkdtemp()) / "approval.db")
    q = ApprovalManager(db_path=db)
    req_id = q.request_approval(tool, args, agent, "t", "r")
    assert q.approve(req_id, "admin") is True
    assert q.verify_and_consume(req_id, tool, args, agent) is True
    assert q.verify_and_consume(req_id, tool, args, agent) is False  # single use


@given(tool=_TOOLS, args=_ARGS, agent=_AGENTS)
@settings(max_examples=200, deadline=None)
def test_argument_swap_is_refused_on_consume(tool, args, agent):
    db = str(Path(tempfile.mkdtemp()) / "approval.db")
    q = ApprovalManager(db_path=db)
    req_id = q.request_approval(tool, args, agent, "t", "r")
    assert q.approve(req_id, "admin") is True
    swapped = dict(args)
    swapped["path"] = "/swapped"
    assert q.verify_and_consume(req_id, tool, swapped, agent) is False


@given(tool=_TOOLS, args=_ARGS, agent=_AGENTS)
@settings(max_examples=200, deadline=None)
def test_deny_blocks_consume(tool, args, agent):
    db = str(Path(tempfile.mkdtemp()) / "approval.db")
    q = ApprovalManager(db_path=db)
    req_id = q.request_approval(tool, args, agent, "t", "r")
    assert q.deny(req_id, "admin") is True
    assert q.verify_and_consume(req_id, tool, args, agent) is False

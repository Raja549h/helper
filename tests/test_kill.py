"""The four kill paths, the kill cascade, and the fail-closed edges.

I11 (four independent kill paths, each mapped to a test that it halts a run),
I12 (the cascade is complete and loud: terminate, revoke, deny-list, audit,
evidence — failures recorded, never hidden) and I13 (a kill cannot be reached,
disabled or delayed by the agent) in ``docs/invariants.md``.
"""

import dataclasses
import os
import sqlite3
import subprocess
import sys
import threading
import time
import types

import pytest

from asl.core.audit import AuditChain, ChainIntegrityError, verify_chain
from asl.core.kill import (
    KILL_BUDGET,
    KILL_HUMAN,
    KILL_LEASE,
    KILL_POLICY,
    Budget,
    DeadManLease,
    HumanSwitch,
    KillController,
    KillError,
    KillSignal,
    KillWatcher,
    PolicyGate,
    ProcessRegistry,
)
from asl.core.tokens import (
    ClockRollbackError,
    SqliteConsumptionStore,
    StoreError,
    TokenAuthority,
)
from asl.egress.allowlist import Allowlist
from asl.egress.errors import EgressError, EgressTokenError
from asl.egress.helpers import PackageMirror
from asl.egress.mediator import EGRESS_ACTION, EgressRequest, MediatedEgress


class RecordingAudit:
    """A minimal audit sink that records order and exposes a fake head."""

    def __init__(self, order=None):
        self.entries: list = []
        self.count = 0
        self.head_hash = "0" * 64
        self._order = order

    def append(self, event, **data):
        if self._order is not None:
            self._order.append("audit")
        self.entries.append((event, data))
        self.count += 1
        return {}


class SpyAuthority:
    """Wraps a TokenAuthority so a test can see when the revoke step runs."""

    def __init__(self, inner, order):
        self._inner = inner
        self._order = order

    def revoke_run(self, run_id, reason=""):
        self._order.append("revoke")
        return self._inner.revoke_run(run_id, reason)


def make_authority(tmp_path, **kwargs):
    store = SqliteConsumptionStore(tmp_path / "tokens.db")
    kwargs.setdefault("ttl_seconds", 60.0)
    return TokenAuthority(os.urandom(32), store=store, **kwargs), store


# ── the cascade ─────────────────────────────────────────────────────────────


class TestTheKillCascade:
    def test_all_four_steps_run_and_are_recorded(self, tmp_path):
        authority, store = make_authority(tmp_path)
        order: list = []
        audit = RecordingAudit(order)

        def terminate(run_id):
            order.append("terminate")
            return True

        controller = KillController(
            authority=SpyAuthority(authority, order),
            audit=audit,
            evidence_dir=tmp_path / "evidence",
            terminate=terminate,
        )
        event = controller.kill(run_id="run-1", path=KILL_POLICY, reason="tripwire hit")

        assert order == ["terminate", "revoke", "audit"]
        assert event.terminated is True
        assert event.tokens_revoked is True
        assert event.denylisted is True  # P1a revoke = the run deny-list
        assert store.is_run_revoked("run-1") is True
        assert not store.is_run_revoked("run-2")
        assert any(entry[0] == "kill" for entry in audit.entries)
        assert event.evidence_path is not None
        assert os.path.exists(event.evidence_path)

    def test_the_cascade_is_idempotent(self, tmp_path):
        authority, _ = make_authority(tmp_path)
        calls: list = []
        controller = KillController(
            authority=authority, terminate=lambda run_id: calls.append(run_id) or True
        )
        first = controller.kill(run_id="run-1", path=KILL_BUDGET, reason="steps")
        second = controller.kill(run_id="run-1", path=KILL_HUMAN, reason="switch")
        assert first is second
        assert calls == ["run-1"]  # the process was terminated exactly once
        assert len(controller.events()) == 1
        assert controller.is_killed("run-1")

    def test_an_unknown_path_or_empty_run_is_refused(self, tmp_path):
        authority, _ = make_authority(tmp_path)
        controller = KillController(authority=authority)
        with pytest.raises(KillError):
            controller.kill(run_id="run-1", path="teleport", reason="x")
        with pytest.raises(KillError):
            controller.kill(run_id="", path=KILL_POLICY, reason="x")

    def test_a_failed_terminate_does_not_stop_the_rest_of_the_cascade(self, tmp_path):
        authority, store = make_authority(tmp_path)

        def boom(run_id):
            raise RuntimeError("no such pid")

        controller = KillController(authority=authority, terminate=boom, audit=RecordingAudit())
        event = controller.kill(run_id="run-1", path=KILL_POLICY, reason="fire")
        assert event.terminated is False
        assert any("terminate" in err for err in event.errors)
        assert event.tokens_revoked is True  # revocation still happened
        assert store.is_run_revoked("run-1") is True

    def test_a_failed_revoke_falls_back_to_a_global_halt(self, tmp_path):
        class BrokenAuthority:
            def revoke_run(self, run_id, reason=""):
                raise StoreError("revocation store is locked")

        class SpyKillState:
            def __init__(self):
                self.activated = []

            def activate(self, reason="manual"):
                self.activated.append(reason)

        kill_state = SpyKillState()
        controller = KillController(authority=BrokenAuthority(), kill_state=kill_state)
        event = controller.kill(run_id="run-1", path=KILL_HUMAN, reason="switch")
        assert event.tokens_revoked is False
        assert event.fallback_halt is True
        assert kill_state.activated, "an unrevokable run must still be halted"
        assert any("revoke" in err for err in event.errors)

    def test_a_failed_audit_write_is_recorded_but_the_kill_stands(self, tmp_path):
        authority, store = make_authority(tmp_path)

        class BrokenAudit:
            def append(self, *args, **kwargs):
                raise RuntimeError("audit disk full")

        controller = KillController(authority=authority, audit=BrokenAudit())
        event = controller.kill(run_id="run-1", path=KILL_LEASE, reason="expired")
        assert event.tokens_revoked is True
        assert store.is_run_revoked("run-1") is True
        assert any("audit" in err for err in event.errors)

    def test_a_failed_evidence_write_is_recorded_but_the_kill_stands(self, tmp_path):
        authority, store = make_authority(tmp_path)
        blocker = tmp_path / "not-a-dir"
        blocker.write_text("x", encoding="ascii")  # mkdir under a file must fail
        controller = KillController(authority=authority, evidence_dir=blocker / "evidence")
        event = controller.kill(run_id="run-1", path=KILL_BUDGET, reason="time")
        assert event.tokens_revoked is True
        assert store.is_run_revoked("run-1") is True
        assert event.evidence_path is None
        assert any("evidence" in err for err in event.errors)

    def test_the_audit_chain_records_a_verifying_kill_entry(self, tmp_path):
        authority, _ = make_authority(tmp_path)
        key = os.urandom(32)
        chain = AuditChain(tmp_path / "audit.jsonl", key)
        controller = KillController(
            authority=authority, audit=chain, evidence_dir=tmp_path / "evidence"
        )
        controller.kill(run_id="run-1", path=KILL_POLICY, reason="tripwire")
        status = verify_chain(chain.log_path, key, checkpoint_path=chain.checkpoint_path)
        assert status.ok and status.count == 1
        assert chain.count == 1

    def test_a_killed_run_is_denied_by_the_mediated_gateway(self, tmp_path):
        """The cascade is wired to P1a, so the kill closes the egress door too."""
        authority, _ = make_authority(tmp_path)
        fetcher_calls: list = []
        mediator = MediatedEgress(
            authority=authority,
            allowlist=Allowlist([("pypi.example", 80)]),
            resolver=lambda host, port: ["93.184.216.34"],
            fetcher=lambda pinned, request: fetcher_calls.append(request.url) or (200, {}, b"ok"),
        )
        request = EgressRequest("GET", "http://pypi.example/pkg")
        wire = authority.mint(
            agent_id="agent-1",
            run_id="run-1",
            action=EGRESS_ACTION,
            arguments=request.to_arguments(),
        ).to_wire()

        controller = KillController(authority=authority)
        controller.kill(run_id="run-1", path=KILL_HUMAN, reason="switch")

        # A fresh token for the same run is still dead: the run is deny-listed.
        wire2 = authority.mint(
            agent_id="agent-1",
            run_id="run-1",
            action=EGRESS_ACTION,
            arguments=request.to_arguments(),
        ).to_wire()
        with pytest.raises(EgressTokenError):
            mediator.request(agent_id="agent-1", run_id="run-1", token_wire=wire, request=request)
        with pytest.raises(EgressTokenError):
            mediator.request(agent_id="agent-1", run_id="run-1", token_wire=wire2, request=request)
        assert fetcher_calls == []


class TestProcessRegistry:
    def test_terminate_ends_a_real_process_and_is_measured(self, tmp_path):
        registry = ProcessRegistry()
        proc = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"])
        registry.register("run-1", proc)
        started = time.monotonic()
        assert registry.terminate("run-1") is True
        elapsed = time.monotonic() - started
        proc.wait(timeout=5)
        assert proc.poll() is not None
        assert elapsed < 3.0, f"termination took {elapsed:.3f}s"
        assert registry.terminate("run-2") is False  # nothing registered

    def test_forget_removes_the_run(self, tmp_path):
        registry = ProcessRegistry()
        proc = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"])
        try:
            registry.register("run-1", proc)
            registry.forget("run-1")
            assert registry.terminate("run-1") is False
        finally:
            proc.kill()
            proc.wait(timeout=5)


# ── path 1: policy ──────────────────────────────────────────────────────────


class TestPolicyKill:
    def test_a_matching_rule_fires_a_policy_signal(self):
        gate = PolicyGate(context_provider=lambda: {"tool": "shell.rm_rf"})
        gate.add(
            "no-destructive",
            lambda ctx: "destructive tool" if ctx["tool"] == "shell.rm_rf" else None,
        )
        signal = gate.check()
        assert isinstance(signal, KillSignal)
        assert signal.path == KILL_POLICY
        assert signal.detail == {"rule": "no-destructive"}

    def test_no_matching_rule_is_no_signal(self):
        gate = PolicyGate(context_provider=lambda: {"tool": "read"})
        gate.add("no-destructive", lambda ctx: False)
        assert gate.check() is None

    def test_the_watcher_runs_the_cascade_for_a_policy_hit(self, tmp_path):
        authority, store = make_authority(tmp_path)
        gate = PolicyGate(context_provider=lambda: {"secret": True})
        gate.add("no-secrets", lambda ctx: "a secret escaped" if ctx["secret"] else None)
        controller = KillController(authority=authority)
        watcher = KillWatcher(check=gate.check, controller=controller, run_id="run-1")
        watcher.start()
        deadline = time.monotonic() + 2.0
        while watcher.fired() is None and time.monotonic() < deadline:
            time.sleep(0.01)
        watcher.stop()
        assert watcher.fired() is not None
        assert watcher.fired().path == KILL_POLICY
        assert store.is_run_revoked("run-1") is True


# ── path 2: dead-man lease ──────────────────────────────────────────────────


class TestDeadManLeaseKill:
    def test_renewal_keeps_the_lease_alive(self):
        clock = [1000.0]
        lease = DeadManLease(10.0, clock=lambda: clock[0])
        clock[0] += 9.0
        lease.renew()
        clock[0] += 9.0
        assert lease.expired() is False
        assert lease.renewals == 1

    def test_a_lease_that_is_not_renewed_expires(self):
        clock = [1000.0]
        lease = DeadManLease(10.0, clock=lambda: clock[0])
        clock[0] += 10.0
        signal = lease.check()
        assert signal is not None and signal.path == KILL_LEASE

    def test_the_gateway_stopping_renewal_kills_the_run_and_is_measured(self, tmp_path):
        authority, store = make_authority(tmp_path)
        ttl = 0.3
        lease = DeadManLease(ttl)
        controller = KillController(authority=authority)
        watcher = KillWatcher(
            check=lease.check, controller=controller, run_id="run-1", interval=0.01
        )

        # The gateway renews for a while, then "crashes" (stops).
        def gateway():
            deadline = time.monotonic() + 0.15
            while time.monotonic() < deadline:
                lease.renew()
                time.sleep(0.02)

        gate = threading.Thread(target=gateway)
        watcher.start()
        gate.start()
        gate.join()
        last_renew = time.monotonic()
        deadline = time.monotonic() + 3.0
        while watcher.fired() is None and time.monotonic() < deadline:
            time.sleep(0.005)
        ttk = time.monotonic() - last_renew
        watcher.stop()

        assert watcher.fired() is not None
        assert watcher.fired().path == KILL_LEASE
        assert store.is_run_revoked("run-1") is True
        assert ttk < ttl + 1.0, f"time-to-kill {ttk:.3f}s exceeded ttl {ttl}s + slack"


# ── path 3: budget ──────────────────────────────────────────────────────────


class TestBudgetKill:
    def test_a_step_limit_fires_once(self):
        budget = Budget(max_steps=3)
        budget.charge_step(2)
        assert budget.check() is None
        budget.charge_step(1)
        signal = budget.check()
        assert signal is not None and signal.detail["limit"] == "steps"

    def test_a_time_limit_fires(self):
        clock = [0.0]
        budget = Budget(max_seconds=10.0, clock=lambda: clock[0])
        clock[0] = 10.5
        assert budget.check().detail["limit"] == "seconds"

    def test_a_spend_limit_fires(self):
        budget = Budget(max_spend=5.0)
        budget.charge_spend(5.0)
        assert budget.check().detail["limit"] == "spend"

    def test_an_unlimited_budget_never_fires(self):
        budget = Budget()
        budget.charge_step(10_000)
        budget.charge_spend(1_000_000)
        assert budget.check() is None

    @pytest.mark.parametrize(
        "kwargs",
        [
            {"max_steps": 0},
            {"max_seconds": -1},
            {"max_spend": 0},
            {"max_steps": True},
        ],
    )
    def test_a_nonsense_limit_is_refused(self, kwargs):
        with pytest.raises(KillError):
            Budget(**kwargs)

    def test_a_negative_charge_is_refused(self):
        with pytest.raises(KillError):
            Budget().charge_step(-1)
        with pytest.raises(KillError):
            Budget().charge_spend(-1)

    def test_the_watcher_kills_on_a_step_breach(self, tmp_path):
        authority, store = make_authority(tmp_path)
        budget = Budget(max_steps=1)
        controller = KillController(authority=authority)
        watcher = KillWatcher(check=budget.check, controller=controller, run_id="run-1")
        watcher.start()
        budget.charge_step(1)
        deadline = time.monotonic() + 2.0
        while watcher.fired() is None and time.monotonic() < deadline:
            time.sleep(0.005)
        watcher.stop()
        assert watcher.fired() is not None
        assert store.is_run_revoked("run-1") is True


# ── path 4: human switch ────────────────────────────────────────────────────


class TestHumanSwitchKill:
    def test_an_absent_switch_is_not_engaged(self, tmp_path):
        assert HumanSwitch(
            tmp_path / "switch", authorized_user="operator"
        ).engaged() is False

    def test_a_switch_with_content_is_engaged(self, tmp_path):
        path = tmp_path / "switch"
        path.write_text("stop\n", encoding="utf-8")
        switch = HumanSwitch(path, authorized_user="operator", verify_ownership=False)
        assert switch.engaged() is True
        assert switch.check().path == KILL_HUMAN

    def test_an_empty_switch_file_is_not_engaged(self, tmp_path):
        path = tmp_path / "switch"
        path.write_text("   \n", encoding="utf-8")
        assert (
            HumanSwitch(path, authorized_user="operator", verify_ownership=False).engaged()
            is False
        )

    def test_an_unreadable_switch_fails_closed(self, tmp_path):
        path = tmp_path / "switch"
        path.mkdir()  # a directory: read_text raises IsADirectoryError (an OSError)
        assert HumanSwitch(path, authorized_user="operator").engaged() is True

    def test_ownership_verification_rejects_wrong_owner(self, tmp_path):
        """Switch owned by wrong user is engaged (fail closed)."""
        path = tmp_path / "switch"
        path.write_text("stop", encoding="utf-8")
        # Use a user that definitely doesn't own the file
        switch = HumanSwitch(path, authorized_user="nonexistent_user_xyz", verify_ownership=True)
        assert switch.engaged() is True  # fail closed

    def test_ownership_verification_accepts_correct_owner(self, tmp_path):
        """Switch owned by correct user is checked normally."""
        try:
            import pwd
        except ImportError:
            pytest.skip("pwd module not available on this platform")
        path = tmp_path / "switch"
        path.write_text("stop", encoding="utf-8")
        import os
        current_user = pwd.getpwuid(os.getuid()).pw_name
        switch = HumanSwitch(path, authorized_user=current_user, verify_ownership=True)
        assert switch.engaged() is True
        assert switch.check().path == KILL_HUMAN

    def test_ownership_verification_can_be_disabled(self, tmp_path):
        """When verify_ownership=False, ownership is not checked."""
        path = tmp_path / "switch"
        path.write_text("stop", encoding="utf-8")
        switch = HumanSwitch(path, authorized_user="nonexistent_user_xyz", verify_ownership=False)
        assert switch.engaged() is True

    def test_the_watcher_kills_when_the_human_pulls_the_switch(self, tmp_path):
        authority, store = make_authority(tmp_path)
        path = tmp_path / "switch"
        switch = HumanSwitch(path, authorized_user="operator", verify_ownership=False)
        controller = KillController(authority=authority)
        watcher = KillWatcher(
            check=switch.check, controller=controller, run_id="run-1", interval=0.01
        )
        watcher.start()
        assert watcher.fired() is None
        path.write_text("stop", encoding="utf-8")
        deadline = time.monotonic() + 2.0
        while watcher.fired() is None and time.monotonic() < deadline:
            time.sleep(0.005)
        watcher.stop()
        assert watcher.fired() is not None
        assert watcher.fired().path == KILL_HUMAN
        assert store.is_run_revoked("run-1") is True


# ── the agent cannot reach, disable or delay a kill path ────────────────────


class TestAgentCannotReachAnyKillPath:
    def test_no_egress_module_imports_the_kill_module(self):
        import ast
        from pathlib import Path

        root = Path(__file__).resolve().parents[1] / "src" / "asl" / "egress"
        for path in root.rglob("*.py"):
            tree = ast.parse(path.read_text(encoding="utf-8"))
            for node in ast.walk(tree):
                names = []
                if isinstance(node, ast.Import):
                    names = [alias.name for alias in node.names]
                elif isinstance(node, ast.ImportFrom):
                    names = [node.module or ""]
                for name in names:
                    assert "asl.core.kill" not in name, f"{path.name} reaches the kill module"

    @pytest.mark.parametrize(
        "name",
        sorted(
            {
                "activate",
                "deactivate",
                "disarm",
                "release",
                "renew",
                "reset",
                "unkill",
                "revoke",
                "clear",
                "cancel",
            }
        ),
    )
    def test_the_agent_facing_surface_has_no_kill_control(self, name):
        from asl.core.kill import DeadManLease

        for obj in (MediatedEgress, PackageMirror):
            assert not hasattr(obj, name), f"{obj.__name__} exposes {name}"
        # Positive control: the name really is used somewhere a control would be,
        # so this check is not vacuous.
        assert hasattr(DeadManLease, "renew")

    def test_the_kill_controller_exposes_no_unkill_api(self):
        for name in ("unkill", "reset", "clear", "cancel", "release", "disarm"):
            assert not hasattr(KillController, name)

    def test_a_kill_event_is_frozen(self, tmp_path):
        authority, _ = make_authority(tmp_path)
        event = KillController(authority=authority).kill(
            run_id="run-1", path=KILL_POLICY, reason="x"
        )
        with pytest.raises(dataclasses.FrozenInstanceError):
            event.run_id = "run-2"

    def test_a_busy_agent_does_not_delay_the_lease_kill(self, tmp_path):
        """The watchdog has its own deadline; a pegged CPU must not push it out."""
        authority, store = make_authority(tmp_path)
        ttl = 0.3
        lease = DeadManLease(ttl)
        controller = KillController(authority=authority)
        watcher = KillWatcher(
            check=lease.check, controller=controller, run_id="run-1", interval=0.01
        )
        stop = threading.Event()

        def busy_agent():
            while not stop.is_set():
                sum(range(100_000))  # GIL-releasing busy work

        agent = threading.Thread(target=busy_agent, daemon=True)
        watcher.start()
        agent.start()
        started = time.monotonic()
        deadline = started + 3.0
        while watcher.fired() is None and time.monotonic() < deadline:
            time.sleep(0.005)
        ttk = time.monotonic() - started
        stop.set()
        watcher.stop()

        assert watcher.fired() is not None
        assert ttk < ttl + 1.5, f"a busy agent delayed the kill to {ttk:.3f}s"
        assert store.is_run_revoked("run-1") is True


# ── fail closed: crash, lock, skew, partial write, malformed input ──────────


class TestFailClosed:
    def test_a_gateway_crash_stops_renewal_and_the_lease_kills(self, tmp_path):
        authority, store = make_authority(tmp_path)
        lease = DeadManLease(0.2)
        controller = KillController(authority=authority)
        watcher = KillWatcher(
            check=lease.check, controller=controller, run_id="run-1", interval=0.01
        )
        watcher.start()  # the gateway never renews: it "crashed" at t=0
        deadline = time.monotonic() + 3.0
        while watcher.fired() is None and time.monotonic() < deadline:
            time.sleep(0.005)
        watcher.stop()
        assert watcher.fired() is not None and watcher.fired().path == KILL_LEASE
        assert store.is_run_revoked("run-1") is True

    def test_a_locked_database_denies_egress(self, tmp_path):
        class FastLockStore(SqliteConsumptionStore):
            def _connect(self):
                conn = super()._connect()
                conn.execute("PRAGMA busy_timeout=50")  # fail fast, not after 5s
                return conn

        store = FastLockStore(tmp_path / "tokens.db")
        authority = TokenAuthority(os.urandom(32), store=store, ttl_seconds=60.0)
        mediator = MediatedEgress(
            authority=authority,
            allowlist=Allowlist([("pypi.example", 80)]),
            resolver=lambda host, port: ["93.184.216.34"],
            fetcher=lambda pinned, request: (200, {}, b"ok"),
        )
        request = EgressRequest("GET", "http://pypi.example/pkg")
        wire = authority.mint(
            agent_id="agent-1",
            run_id="run-1",
            action=EGRESS_ACTION,
            arguments=request.to_arguments(),
        ).to_wire()
        holder = sqlite3.connect(store.db_path, isolation_level=None)
        try:
            holder.execute("BEGIN IMMEDIATE")  # hold the write lock
            with pytest.raises(EgressTokenError):
                mediator.request(
                    agent_id="agent-1", run_id="run-1", token_wire=wire, request=request
                )
        finally:
            holder.execute("ROLLBACK")
            holder.close()

    def test_a_revocation_read_that_fails_reports_revoked(self, tmp_path):
        _, store = make_authority(tmp_path)
        store._connect().execute("DROP TABLE revoked_runs")
        assert store.is_run_revoked("run-1") is True

    def test_clock_skew_denies_an_egress_token(self, tmp_path):
        clock = [1000.0]
        authority, _ = make_authority(tmp_path, clock=lambda: clock[0], ttl_seconds=30.0)
        mediator = MediatedEgress(
            authority=authority,
            allowlist=Allowlist([("pypi.example", 80)]),
            resolver=lambda host, port: ["93.184.216.34"],
            fetcher=lambda pinned, request: (200, {}, b"ok"),
        )
        request = EgressRequest("GET", "http://pypi.example/pkg")
        wire = authority.mint(
            agent_id="agent-1",
            run_id="run-1",
            action=EGRESS_ACTION,
            arguments=request.to_arguments(),
        ).to_wire()
        clock[0] = 1000.0 + 31.0  # the token is now in the past
        with pytest.raises(EgressTokenError):
            mediator.request(agent_id="agent-1", run_id="run-1", token_wire=wire, request=request)

    def test_a_backwards_clock_is_denied(self, tmp_path):
        clock = [1000.0]
        authority, _ = make_authority(tmp_path, clock=lambda: clock[0])
        request = EgressRequest("GET", "http://x/")
        wire = authority.mint(
            agent_id="agent-1",
            run_id="run-1",
            action=EGRESS_ACTION,
            arguments=request.to_arguments(),
        ).to_wire()
        authority.verify(
            wire,
            agent_id="agent-1",
            run_id="run-1",
            action=EGRESS_ACTION,
            arguments=request.to_arguments(),
        )
        clock[0] = 900.0  # the clock rolled back after the first check
        with pytest.raises(ClockRollbackError):
            authority.verify(
                wire,
                agent_id="agent-1",
                run_id="run-1",
                action=EGRESS_ACTION,
                arguments=request.to_arguments(),
            )

    def test_a_partially_written_audit_log_is_refused(self, tmp_path):
        key = os.urandom(32)
        chain = AuditChain(tmp_path / "audit.jsonl", key)
        chain.append("something")
        # A partial write: a line with no terminating newline. (Written without
        # append mode so the evidence-log rule holds even in the test suite.)
        with open(chain.log_path, "r+b") as handle:
            handle.seek(0, os.SEEK_END)
            handle.write(b'{"seq": 2, "timestamp": 0.0')
        assert verify_chain(chain.log_path, key).ok is False
        with pytest.raises(ChainIntegrityError):
            AuditChain(chain.log_path, key)  # refuses to append to a broken chain

    def test_a_refusing_audit_chain_does_not_stop_the_cascade(self, tmp_path):
        authority, store = make_authority(tmp_path)

        class RefusingAudit:
            def append(self, *args, **kwargs):
                raise ChainIntegrityError("refusing to append to a chain that does not verify")

        controller = KillController(authority=authority, audit=RefusingAudit())
        event = controller.kill(run_id="run-1", path=KILL_POLICY, reason="fire")
        assert event.tokens_revoked is True  # the kill stands ...
        assert store.is_run_revoked("run-1") is True
        assert any("audit" in err for err in event.errors)  # ... and the fault is loud

    def test_a_malformed_request_is_denied_by_the_gateway(self, tmp_path):
        authority, _ = make_authority(tmp_path)
        mediator = MediatedEgress(
            authority=authority,
            allowlist=Allowlist([("pypi.example", 80)]),
            resolver=lambda host, port: ["93.184.216.34"],
            fetcher=lambda pinned, request: (200, {}, b"ok"),
        )
        with pytest.raises(EgressError):
            mediator.request(
                agent_id="agent-1", run_id="run-1", token_wire="x", request={"method": "GET"}  # noqa: S106 - test fixture token argument, not a real secret
            )

    def test_a_gateway_killed_mid_request_denies_never_allows(self, tmp_path):
        """The gateway is killed while a fetch is in flight: the mediator must
        raise (deny), never return a successful response."""
        authority, _ = make_authority(tmp_path)

        def killed_fetcher(pinned, request):
            # Simulate the gateway process dying in the middle of the fetch.
            raise OSError("gateway process terminated mid-request")

        mediator = MediatedEgress(
            authority=authority,
            allowlist=Allowlist([("pypi.example", 80)]),
            resolver=lambda host, port: ["93.184.216.34"],
            fetcher=killed_fetcher,
        )
        request = EgressRequest("GET", "http://pypi.example/pkg")
        wire = authority.mint(
            agent_id="agent-1",
            run_id="run-1",
            action=EGRESS_ACTION,
            arguments=request.to_arguments(),
        ).to_wire()
        with pytest.raises(EgressError):
            mediator.request(
                agent_id="agent-1", run_id="run-1", token_wire=wire, request=request
            )

    def test_a_detector_that_raises_is_treated_as_a_signal(self, tmp_path):
        authority, store = make_authority(tmp_path)

        def broken_check():
            raise RuntimeError("detector is down")

        controller = KillController(authority=authority)
        watcher = KillWatcher(check=broken_check, controller=controller, run_id="run-1")
        watcher.start()
        deadline = time.monotonic() + 2.0
        while watcher.fired() is None and time.monotonic() < deadline:
            time.sleep(0.005)
        watcher.stop()
        assert watcher.fired() is not None
        assert store.is_run_revoked("run-1") is True

    def test_an_unknown_kill_path_is_refused_before_any_step(self, tmp_path):
        authority, store = make_authority(tmp_path)
        calls: list = []
        controller = KillController(
            authority=authority, terminate=lambda run_id: calls.append(run_id)
        )
        with pytest.raises(KillError):
            controller.kill(run_id="run-1", path="", reason="x")
        assert calls == []
        assert store.is_run_revoked("run-1") is False


# ── P6.5 killer tests: mutation survivors ───────────────────────────────────


class SpyKillState:
    """Records the reasons a global kill-state activation was requested."""

    def __init__(self):
        self.activated: list = []

    def activate(self, reason: str = "manual") -> None:
        self.activated.append(reason)


def test_cascade_without_kill_state_records_no_errors(tmp_path):
    """No kill_state configured: a successful revoke must leave errors empty.

    Kills survivor L205 drop check (``if not revoked and self._kill_state is not
    None:`` -> ``if True:``): the mutant enters the fallback-halt block with no
    kill state and dereferences None, which is recorded in ``errors``.
    """
    authority, _ = make_authority(tmp_path)
    controller = KillController(authority=authority, audit=RecordingAudit())
    event = controller.kill(run_id="run-1", path=KILL_POLICY, reason="fire")
    assert event.tokens_revoked is True
    assert event.errors == ()


def test_cascade_without_audit_records_no_errors(tmp_path):
    """No audit chain configured: a successful revoke must leave errors empty.

    Kills survivor L214 drop check (``if self._audit is not None:`` -> ``if
    True:``): the mutant runs the audit step with no audit sink and dereferences
    None, which appears in ``errors``.
    """
    authority, _ = make_authority(tmp_path)
    controller = KillController(authority=authority, kill_state=SpyKillState())
    event = controller.kill(run_id="run-1", path=KILL_POLICY, reason="fire")
    assert event.tokens_revoked is True
    assert event.errors == ()


def test_successful_revoke_does_not_use_the_global_fallback_halt(tmp_path):
    """A successful revoke with a kill_state configured must NOT fall back.

    Kills survivor L205 invert boolean (And -> Or): the mutant performs the
    global fallback halt even though the revoke succeeded.
    """
    authority, _ = make_authority(tmp_path)
    kill_state = SpyKillState()
    controller = KillController(authority=authority, kill_state=kill_state)
    event = controller.kill(run_id="run-1", path=KILL_HUMAN, reason="switch")
    assert event.tokens_revoked is True
    assert event.fallback_halt is False
    assert kill_state.activated == []


def test_evidence_filename_preserves_alphanumerics(tmp_path):
    """The evidence file name keeps run_id alphanumerics; only unsafe chars map
    to ``_``.

    Kills survivor L274 invert boolean (Or -> And): the mutant substitutes every
    alphanumeric character in the file name with ``_``.
    """
    authority, _ = make_authority(tmp_path)
    controller = KillController(authority=authority, evidence_dir=tmp_path / "evidence")
    event = controller.kill(run_id="run-1", path=KILL_POLICY, reason="fire")
    assert event.evidence_path is not None
    name = os.path.basename(event.evidence_path)
    assert name.startswith("kill-run-1-")
    assert name.endswith(".json")


@pytest.mark.parametrize("run_id", ["", 123])
def test_process_registry_refuses_a_bad_run_id(run_id):
    """register() refuses an empty or non-string run_id.

    Kills survivor L319 invert boolean (Or -> And).
    """
    with pytest.raises(KillError):
        ProcessRegistry().register(run_id, object())


@pytest.mark.parametrize("name", ["", 123])
def test_policy_gate_refuses_a_bad_rule_name(name):
    """add() refuses an empty or non-string rule name.

    Kills survivor L362 invert boolean (Or -> And).
    """
    with pytest.raises(KillError):
        PolicyGate().add(name, lambda ctx: None)


def test_an_unspent_budget_with_a_spend_cap_does_not_trip():
    """A budget with a spend cap and nothing spent must not trip.

    Kills survivor L438 flip comparison GtE -> LtE: the mutant trips the spend
    limit while the budget is still untouched.
    """
    budget = Budget(max_spend=5.0)
    assert budget.check() is None


def test_a_bool_ttl_is_refused():
    """DeadManLease refuses a bool ttl even though bool is an int subclass.

    Kills survivor L458 invert boolean (Or -> And).
    """
    with pytest.raises(KillError):
        DeadManLease(True)


def test_a_fresh_lease_is_not_expired():
    """A just-created, unexpired lease reports no kill signal.

    Kills survivor L483 drop check (``if self.expired():`` -> ``if True:``).
    """
    clock = [1000.0]
    lease = DeadManLease(10.0, clock=lambda: clock[0])
    assert lease.check() is None


def test_human_switch_requires_an_explicit_authorized_user(tmp_path, monkeypatch):
    """The authorized user is configured explicitly: no env fallback, no "root".

    Was the fallback test (env, then "root"); the fallback *is* the defect, so its
    expectation is replaced. A mutant that reintroduces ``environ.get(...) or
    "root"`` is still killed: the env var must have no effect, and an explicit
    value must win regardless of what the environment says.
    """
    monkeypatch.delenv("ASL_HUMAN_SWITCH_USER", raising=False)
    with pytest.raises(KillError, match="explicit authorized_user"):
        HumanSwitch(tmp_path / "switch", authorized_user=None)
    with pytest.raises(KillError, match="explicit authorized_user"):
        HumanSwitch(tmp_path / "switch")

    monkeypatch.setenv("ASL_HUMAN_SWITCH_USER", "alice")
    with pytest.raises(KillError, match="explicit authorized_user"):
        HumanSwitch(tmp_path / "switch", authorized_user=None)
    assert HumanSwitch(tmp_path / "switch", authorized_user="bob")._authorized_user == "bob"


def test_verify_owner_reports_wrong_owner_when_enabled(tmp_path):
    """Ownership verification returns False for a wrong owner when enabled.

    Kills survivor L517 drop check. ``_verify_owner`` is private, but
    ``engaged()`` fails closed for both a wrong owner and an unverifiable one, so
    the distinction is otherwise unobservable.
    """
    path = tmp_path / "switch"
    path.write_text("stop", encoding="utf-8")
    switch = HumanSwitch(path, authorized_user="nonexistent_user_xyz", verify_ownership=True)
    assert switch._verify_owner() is False


def test_verify_owner_is_bypassed_when_disabled(tmp_path):
    """Ownership verification returns True immediately when disabled.

    Kills survivor L517 invert boolean (remove not): with ``verify_ownership=False``
    the mutant falls through and performs a real ownership check anyway.
    """
    path = tmp_path / "switch"
    path.write_text("stop", encoding="utf-8")
    switch = HumanSwitch(path, authorized_user="nonexistent_user_xyz", verify_ownership=False)
    assert switch._verify_owner() is True


def test_verify_owner_compares_the_owner_name(tmp_path, monkeypatch):
    """``_verify_owner`` compares the resolved owner name for equality.

    Kills survivor L523 flip comparison Eq -> Ne. A fake ``pwd`` module makes the
    ``import pwd`` branch reachable on this (Windows) host; it also works on POSIX.
    """
    monkeypatch.setitem(
        sys.modules,
        "pwd",
        types.SimpleNamespace(getpwuid=lambda uid: types.SimpleNamespace(pw_name="alice")),
    )
    path = tmp_path / "switch"
    path.write_text("stop", encoding="utf-8")
    assert HumanSwitch(path, authorized_user="alice")._verify_owner() is True
    assert HumanSwitch(path, authorized_user="bob")._verify_owner() is False


def test_an_absent_switch_reports_no_signal(tmp_path):
    """A switch that does not exist yields no kill signal; one with content does.

    Kills survivor L544 drop check (``if self.engaged():`` -> ``if True:``).
    """
    assert (
        HumanSwitch(
            tmp_path / "absent", authorized_user="operator", verify_ownership=False
        ).check()
        is None
    )

    path = tmp_path / "present"
    path.write_text("stop", encoding="utf-8")
    engaged = HumanSwitch(path, authorized_user="operator", verify_ownership=False)
    assert engaged.check().path == KILL_HUMAN


def test_starting_a_watcher_twice_reuses_the_same_thread(tmp_path):
    """``start()`` is idempotent: a second call must not spawn a new thread.

    Kills survivor L580 drop check (``if self._thread is None:`` -> ``if True:``).
    The ``_thread`` attribute is inspected deliberately; the invariant is that
    only one watcher thread ever exists.
    """
    authority, _ = make_authority(tmp_path)
    controller = KillController(authority=authority)
    watcher = KillWatcher(check=lambda: None, controller=controller, run_id="run-1")
    watcher.start()
    first = watcher._thread
    try:
        assert first is not None
        watcher.start()
        assert watcher._thread is first
    finally:
        watcher.stop()


def test_stopping_a_never_started_watcher_is_safe(tmp_path):
    """``stop()`` on a watcher that was never started must not raise.

    Kills survivor L587 drop check (``if self._thread is not None:`` -> ``if True:``):
    the mutant joins a None thread and raises AttributeError.
    """
    authority, _ = make_authority(tmp_path)
    controller = KillController(authority=authority)
    watcher = KillWatcher(check=lambda: None, controller=controller, run_id="run-1")
    watcher.stop()  # must be a no-op, not an AttributeError
    assert watcher.fired() is None

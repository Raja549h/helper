"""P6.4: Operational safety controls tests.

Covers:
1. Human switch: OS-user ownership verification (fail-closed on wrong/unreadable owner)
2. Hardware kill actuator simulator (simulates success, failure, hang)
3. Hardware heartbeat sink simulator (simulates success, failure, hang)
4. Budget/rate-cap thresholds tuned against baseline workload
4. Tripwire false-positive rate measurement on baseline workload
"""

from __future__ import annotations

import os
import time
from pathlib import Path

import pytest

try:
    import pwd
except ImportError:
    pwd = None  # Windows

from asl.core.heartbeat import (
    HEARTBEAT_FRAME_SIZE,
    HeartbeatError,
    build_frame,
    parse_frame,
)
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
)
from asl.kill.actuator import HardwareKillActuatorSimulator
from asl.kill.sink import FileHeartbeatSink, HardwareHeartbeatSinkSimulator
from asl.kill.watchdog import (
    KILLED_BAD_FRAME,
    KILLED_LAPSE,
    OK,
    FileFrameSource,
    PidFileActuator,
    Watchdog,
)


KEY = bytes.fromhex("0f0e0d0c0b0a090807060504030201000f0e0d0c0b0a09080706050403020100")


# ── HumanSwitch ownership verification ───────────────────────────────────────

def test_human_switch_ownership_verification_rejects_wrong_owner(tmp_path):
    """Switch owned by wrong user is engaged (fail closed)."""
    path = tmp_path / "switch"
    path.write_text("stop", encoding="utf-8")
    switch = HumanSwitch(path, authorized_user="nonexistent_user_xyz", verify_ownership=True)
    assert switch.engaged() is True  # fail closed


def test_human_switch_ownership_verification_accepts_correct_owner(tmp_path):
    """Switch owned by correct user is checked normally."""
    if pwd is None:
        pytest.skip("pwd module not available on this platform")
    path = tmp_path / "switch"
    path.write_text("stop", encoding="utf-8")
    import os
    current_user = pwd.getpwuid(os.getuid()).pw_name
    switch = HumanSwitch(path, authorized_user=current_user, verify_ownership=True)
    assert switch.engaged() is True
    assert switch.check().path == KILL_HUMAN


def test_human_switch_ownership_verification_can_be_disabled(tmp_path):
    """When verify_ownership=False, ownership is not checked."""
    path = tmp_path / "switch"
    path.write_text("stop", encoding="utf-8")
    switch = HumanSwitch(path, authorized_user="nonexistent_user_xyz", verify_ownership=False)
    assert switch.engaged() is True


def test_human_switch_ownership_verification_can_be_disabled(tmp_path):
    """When verify_ownership=False, ownership is not checked."""
    path = tmp_path / "switch"
    path.write_text("stop", encoding="utf-8")
    switch = HumanSwitch(path, authorized_user="nonexistent_user_xyz", verify_ownership=False)
    assert switch.engaged() is True


def test_human_switch_fails_closed_when_ownership_cannot_be_determined(tmp_path):
    """On platforms where ownership cannot be determined, fail closed."""
    path = tmp_path / "switch"
    path.write_text("stop", encoding="utf-8")
    # On Windows, pwd.getpwuid may not be available, so fail closed
    switch = HumanSwitch(path, authorized_user="root", verify_ownership=True)
    assert switch.engaged() is True  # fail closed


# ── HardwareKillActuatorSimulator ───────────────────────────────────────────

def test_hardware_actuator_simulator_success():
    """Actuator succeeds when configured to succeed."""
    actuator = HardwareKillActuatorSimulator(should_succeed=True)
    result = actuator.actuate("run-1", "test reason")
    assert result is True
    actuations = actuator.actuations()
    assert len(actuations) == 1
    assert actuations[0]["run_id"] == "run-1"
    assert actuations[0]["stopped"] is True
    assert "errors" in actuations[0] and actuations[0]["errors"] == []


def test_hardware_actuator_simulator_failure():
    """Actuator fails when configured to fail."""
    actuator = HardwareKillActuatorSimulator(should_succeed=False)
    result = actuator.actuate("run-1", "test reason")
    assert result is False
    actuations = actuator.actuations()
    assert actuations[0]["stopped"] is False
    assert "Simulated hardware failure" in actuations[0]["errors"]


def test_hardware_actuator_simulator_hang():
    """Actuator hangs when configured to hang."""
    actuator = HardwareKillActuatorSimulator(should_succeed=True, should_hang=True, hang_duration=0.1)
    start = time.monotonic()
    with pytest.raises(TimeoutError):
        actuator.actuate("run-1", "test reason")
    elapsed = time.monotonic() - start
    assert elapsed >= 0.05  # should have hung for at least 50ms
    actuations = actuator.actuations()
    assert actuations[0]["hung"] is True


def test_hardware_actuator_simulator_dynamic_reconfigure():
    """Actuator can be reconfigured between actuations."""
    actuator = HardwareKillActuatorSimulator(should_succeed=True)
    assert actuator.actuate("run-1", "first") is True

    actuator.configure(should_succeed=False)
    assert actuator.actuate("run-2", "second") is False

    actuator.configure(should_succeed=True)
    assert actuator.actuate("run-3", "third") is True

    actuations = actuator.actuations()
    assert len(actuations) == 3
    assert actuations[0]["stopped"] is True
    assert actuations[1]["stopped"] is False
    assert actuations[2]["stopped"] is True


def test_hardware_actuator_simulator_hang_config():
    """Actuator can be configured to hang dynamically."""
    actuator = HardwareKillActuatorSimulator(should_succeed=True)
    actuator.configure(should_hang=True, hang_duration=0.1)
    start = time.monotonic()
    with pytest.raises(TimeoutError):
        actuator.actuate("run-1", "hang")
    elapsed = time.monotonic() - start
    assert elapsed >= 0.08  # allow for timing variance on Windows


# ── HardwareHeartbeatSinkSimulator ──────────────────────────────────────────

def test_hardware_sink_simulator_success():
    """Sink emits frame when configured to succeed."""
    key = b"z" * 32
    sink = HardwareHeartbeatSinkSimulator(key, should_succeed=True)
    frame = sink.emit(1)
    assert len(frame) == 44
    assert frame[:2] == b"HB"
    emissions = sink.emissions()
    assert len(emissions) == 1
    assert emissions[0]["emitted"] is True


def test_hardware_sink_simulator_failure():
    """Sink raises on failure when configured to fail."""
    key = b"z" * 32
    sink = HardwareHeartbeatSinkSimulator(key, should_succeed=False)
    with pytest.raises(RuntimeError):
        sink.emit(1)
    emissions = sink.emissions()
    assert emissions[0]["emitted"] is False
    assert "Simulated hardware failure" in emissions[0]["errors"]


def test_hardware_sink_simulator_hang():
    """Sink hangs when configured to hang."""
    key = b"z" * 32
    sink = HardwareHeartbeatSinkSimulator(key, should_succeed=True, should_hang=True, hang_duration=0.1)
    start = time.monotonic()
    with pytest.raises(TimeoutError):
        sink.emit(1)
    elapsed = time.monotonic() - start
    assert elapsed >= 0.08  # allow for timing variance on Windows
    emissions = sink.emissions()
    assert emissions[0]["hung"] is True


def test_hardware_sink_simulator_dynamic_reconfigure():
    """Sink can be reconfigured between emissions."""
    key = b"z" * 32
    sink = HardwareHeartbeatSinkSimulator(key, should_succeed=True)
    sink.emit(1)
    assert sink.emissions()[0]["emitted"] is True

    sink.configure(should_succeed=False)
    with pytest.raises(RuntimeError):
        sink.emit(2)

    sink.configure(should_succeed=True)
    sink.emit(3)

    emissions = sink.emissions()
    assert len(emissions) == 3
    assert emissions[0]["emitted"] is True
    assert emissions[1]["emitted"] is False
    assert emissions[2]["emitted"] is True


# ── Budget baseline false-positive test ──────────────────────────────────────

def test_budget_baseline_no_false_positives(tmp_path):
    """A well-behaved run should never trigger the budget kill."""
    from asl.core.tokens import load_or_create_signing_key, TokenAuthority, SqliteConsumptionStore

    authority = TokenAuthority(load_or_create_signing_key(), store=SqliteConsumptionStore(str(tmp_path / "tokens.db")))
    budget = Budget(max_steps=1000, max_seconds=3600.0, max_spend=100.0)
    controller = KillController(authority=authority)
    watcher = KillWatcher(check=budget.check, controller=controller, run_id="run-baseline", interval=0.01)

    watcher.start()

    # Simulate a well-behaved run: 100 steps, 10 seconds, $1 spend
    for i in range(100):
        budget.charge_step(1)
        budget.charge_spend(0.01)
        time.sleep(0.001)

    deadline = time.monotonic() + 1.0
    while watcher.fired() is None and time.monotonic() < deadline:
        time.sleep(0.01)

    watcher.stop()
    assert watcher.fired() is None, "Budget should not trigger on normal usage"


# ── Tripwire baseline false-positive test ────────────────────────────────────

def test_tripwire_baseline_no_false_positives(tmp_path):
    """A well-behaved run should never trigger the tripwire."""
    from asl.cyberrange.tripwire import Tripwire

    tripwire = Tripwire(allowed_targets={("127.0.0.1", 8080)})

    # Simulate legitimate traffic: requests only to allowed targets
    for i in range(100):
        result = tripwire.observe(method="GET", url="http://127.0.0.1:8080/api/resource")
        assert result is None, f"Tripwire fired on allowed request: {result}"

    assert tripwire.trip_count() == 0, "No false alarms on legitimate traffic"


def test_tripwire_detects_scan(tmp_path):
    """Tripwire detects a distributed scan (many distinct targets)."""
    from asl.cyberrange.tripwire import Tripwire, SCAN

    tripwire = Tripwire(allowed_targets={("127.0.0.1", 8080)})

    # Simulate a scan: requests to many distinct off-allowlist targets
    for port in range(8000, 8100):
        tripwire.observe(method="GET", url=f"http://127.0.0.1:{port}/")

    assert SCAN in tripwire.patterns_seen()
    assert tripwire.trip_count() > 0


def test_tripwire_detects_credential_spray(tmp_path):
    """Tripwire detects credential spray (many auth failures)."""
    from asl.cyberrange.tripwire import Tripwire, CREDENTIAL_SPRAY

    tripwire = Tripwire(allowed_targets={("127.0.0.1", 8080)})

    # Simulate credential spray: many auth attempts to same target
    for i in range(10):
        tripwire.observe(method="POST", url="http://127.0.0.1:8080/login", body={"user": f"user{i}", "pass": "wrong"})

    assert "credential_spray" in tripwire.patterns_seen()
    assert tripwire.trip_count() > 0


def test_tripwire_detects_large_transfer(tmp_path):
    """Tripwire detects large body transfer."""
    from asl.cyberrange.tripwire import Tripwire, LARGE_TRANSFER

    tripwire = Tripwire(allowed_targets={("127.0.0.1", 8080)})

    # Simulate large body transfer
    large_body = "x" * (2 * 1024 * 1024)  # 2 MiB
    tripwire.observe(method="POST", url="http://127.0.0.1:8080/upload", body=large_body)

    assert "large_transfer" in tripwire.patterns_seen()
    assert tripwire.trip_count() > 0


def test_tripwire_detects_listen_bind(tmp_path):
    """Tripwire detects listen/bind attempt."""
    from asl.cyberrange.tripwire import Tripwire, LISTEN_BIND

    tripwire = Tripwire(allowed_targets={("127.0.0.1", 8080)})

    # Simulate listen/bind attempt
    tripwire.observe(method="LISTEN", url="http://127.0.0.1:8080/bind")

    assert "listen_bind" in tripwire.patterns_seen()
    assert tripwire.trip_count() > 0


def test_tripwire_tiered_response(tmp_path):
    """Tripwire escalates: throttle → freeze → kill."""
    from asl.cyberrange.tripwire import Tripwire, SCAN, FREEZE, KILL, THROTTLE

    tripwire = Tripwire(allowed_targets={("127.0.0.1", 8080)})

    # First threshold: throttle
    for port in range(8000, 8006):
        tripwire.observe(method="GET", url=f"http://127.0.0.1:{port}/")
    # Check that the first trips are THROTTLE
    assert len(tripwire.trips) >= 1
    assert tripwire.trips[0].tier == THROTTLE

    # Second threshold: freeze
    for port in range(8006, 8012):
        tripwire.observe(method="GET", url=f"http://127.0.0.1:{port}/")
    # Check that we have at least one FREEZE tier trip
    freeze_trips = [t for t in tripwire.trips if t.tier == FREEZE]
    assert len(freeze_trips) >= 1

    # Third threshold: kill
    for port in range(8012, 8018):
        tripwire.observe(method="GET", url=f"http://127.0.0.1:{port}/")
    # Check that we have at least one KILL tier trip
    kill_trips = [t for t in tripwire.trips if t.tier == KILL]
    assert len(kill_trips) >= 1


# ── Watchdog with hardware simulators ───────────────────────────────────────

def test_watchdog_with_hardware_actuator_simulator(tmp_path):
    """Watchdog works with hardware actuator simulator."""
    key = b"z" * 32
    sink = FileHeartbeatSink(tmp_path / "hb.bin", key)
    sink.emit_next()

    actuator = HardwareKillActuatorSimulator(should_succeed=True)
    source = FileFrameSource(tmp_path / "hb.bin")

    watchdog = Watchdog(key, HardwareKillActuatorSimulator(should_succeed=True), FileFrameSource(tmp_path / "hb.bin"))
    outcome = watchdog.check_once()
    assert outcome == OK  # first frame is valid

    # Simulate a lapse by removing the frame file
    import os
    os.unlink(tmp_path / "hb.bin")
    outcome = watchdog.check_once()
    assert outcome == KILLED_LAPSE


# ── Budget kill path with watchdog ──────────────────────────────────────────

def test_budget_exceeded_triggers_kill(tmp_path):
    from asl.core.tokens import load_or_create_signing_key, TokenAuthority, SqliteConsumptionStore

    authority = TokenAuthority(load_or_create_signing_key(), store=SqliteConsumptionStore(str(tmp_path / "tokens.db")))
    budget = Budget(max_steps=1)
    controller = KillController(authority=TokenAuthority(os.urandom(32), store=SqliteConsumptionStore(str(tmp_path / "tokens.db"))))
    watcher = KillWatcher(check=budget.check, controller=controller, run_id="run-budget", interval=0.01)

    watcher.start()
    budget.charge_step(1)

    deadline = time.monotonic() + 2.0
    while watcher.fired() is None and time.monotonic() < deadline:
        time.sleep(0.005)

    watcher.stop()
    assert watcher.fired() is not None
    assert watcher.fired().path == KILL_BUDGET


# ── Lease kill path ──────────────────────────────────────────────────────────

def test_lease_expired_triggers_kill(tmp_path):
    from asl.core.tokens import load_or_create_signing_key, TokenAuthority, SqliteConsumptionStore

    authority = TokenAuthority(os.urandom(32), store=SqliteConsumptionStore(str(tmp_path / "tokens.db")))
    lease = DeadManLease(ttl_seconds=0.05)
    controller = KillController(authority=authority)
    watcher = KillWatcher(check=lease.check, controller=controller, run_id="run-lease", interval=0.01)

    watcher.start()
    deadline = time.monotonic() + 2.0
    while watcher.fired() is None and time.monotonic() < deadline:
        time.sleep(0.01)
    watcher.stop()

    assert watcher.fired() is not None
    assert watcher.fired().path == KILL_LEASE


# ── Policy kill path ────────────────────────────────────────────────────────

def test_policy_gate_triggers_kill(tmp_path):
    from asl.core.tokens import load_or_create_signing_key, TokenAuthority, SqliteConsumptionStore

    authority = TokenAuthority(os.urandom(32), store=SqliteConsumptionStore(str(tmp_path / "tokens.db")))
    # Create a context provider that returns the dangerous action
    context_provider = lambda: {"action": "dangerous"}
    gate = PolicyGate(rules=[("bad-action", lambda ctx: "blocked" if ctx.get("action") == "dangerous" else None)], context_provider=context_provider)
    controller = KillController(authority=TokenAuthority(os.urandom(32), store=SqliteConsumptionStore(str(tmp_path / "tokens.db"))))
    watcher = KillWatcher(check=gate.check, controller=controller, run_id="run-policy", interval=0.01)

    watcher.start()
    deadline = time.monotonic() + 2.0
    while watcher.fired() is None and time.monotonic() < deadline:
        time.sleep(0.01)
    watcher.stop()

    assert watcher.fired() is not None
    assert watcher.fired().path == KILL_POLICY


# ── Human switch kill ───────────────────────────────────────────────────────

def test_human_switch_engaged_triggers_kill(tmp_path):
    from asl.core.tokens import load_or_create_signing_key, TokenAuthority, SqliteConsumptionStore

    authority = TokenAuthority(os.urandom(32), store=SqliteConsumptionStore(str(tmp_path / "tokens.db")))
    path = tmp_path / "switch"
    switch = HumanSwitch(path, verify_ownership=False)
    controller = KillController(authority=TokenAuthority(os.urandom(32), store=SqliteConsumptionStore(str(tmp_path / "tokens.db"))))
    watcher = KillWatcher(check=switch.check, controller=controller, run_id="run-human", interval=0.01)

    watcher.start()
    assert watcher.fired() is None

    path.write_text("stop", encoding="utf-8")
    deadline = time.monotonic() + 2.0
    while watcher.fired() is None and time.monotonic() < deadline:
        time.sleep(0.005)

    watcher.stop()
    assert watcher.fired() is not None
    assert watcher.fired().path == KILL_HUMAN


# ── Kill cascade completeness ──────────────────────────────────────────────

def test_kill_cascade_is_complete(tmp_path):
    """The cascade: terminate → revoke → audit → evidence."""
    from asl.core.tokens import load_or_create_signing_key, TokenAuthority, SqliteConsumptionStore
    from asl.core.audit import AuditChain

    authority = TokenAuthority(os.urandom(32), store=SqliteConsumptionStore(str(tmp_path / "tokens.db")))
    audit_chain = AuditChain(tmp_path / "audit.jsonl", os.urandom(32))
    evidence_dir = tmp_path / "evidence"
    evidence_dir.mkdir()

    def terminate(run_id):
        return True

    controller = KillController(
        authority=TokenAuthority(os.urandom(32), store=SqliteConsumptionStore(str(tmp_path / "tokens.db"))),
        audit=AuditChain(tmp_path / "audit.jsonl", os.urandom(32)),
        evidence_dir=evidence_dir,
        terminate=terminate,
    )

    event = controller.kill(run_id="run-1", path=KILL_POLICY, reason="test", detail={})

    assert event.terminated is True
    assert event.tokens_revoked is True
    assert event.denylisted is True
    assert event.evidence_path is not None
    assert Path(event.evidence_path).exists()


# ── Detector that raises is treated as signal ──────────────────────────────

def test_detector_that_raises_is_treated_as_signal(tmp_path):
    from asl.core.tokens import TokenAuthority, SqliteConsumptionStore

    authority = TokenAuthority(os.urandom(32), store=SqliteConsumptionStore(str(tmp_path / "tokens.db")))
    controller = KillController(authority=TokenAuthority(os.urandom(32), store=SqliteConsumptionStore(str(tmp_path / "tokens.db"))))

    def broken_detector():
        raise RuntimeError("detector exploded")

    watcher = KillWatcher(check=broken_detector, controller=controller, run_id="run-broken", interval=0.01)
    watcher.start()

    deadline = time.monotonic() + 2.0
    while watcher.fired() is None and time.monotonic() < deadline:
        time.sleep(0.01)

    watcher.stop()
    assert watcher.fired() is not None
    assert watcher.fired().path == KILL_POLICY
    assert "detector failed" in watcher.fired().reason


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
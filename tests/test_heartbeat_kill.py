"""The heartbeat frame, the kill actuator seam, and the standalone watchdog.

Guards the P2.5b kill/heartbeat invariant (see docs/invariants.md).
"""

import os
import subprocess
import sys
from pathlib import Path

import pytest

from asl.core.heartbeat import (
    HEARTBEAT_FRAME_SIZE,
    HEARTBEAT_MAGIC,
    HEARTBEAT_VERSION,
    HeartbeatError,
    HeartbeatSink,
    KillActuator,
    build_frame,
    check_counter,
    parse_frame,
)
from asl.kill.actuator import SoftwareKillActuator
from asl.kill.watchdog import (
    KILLED_BAD_FRAME,
    KILLED_LAPSE,
    OK,
    FileFrameSource,
    PidFileActuator,
    Watchdog,
)

#: Clearly-labeled FAKE test key.
KEY = bytes.fromhex("0f0e0d0c0b0a090807060504030201000f0e0d0c0b0a09080706050403020100")
OTHER_KEY = b"z" * 32


# ── the frame format ──────────────────────────────────────────────────────


def test_the_frame_is_a_fixed_size():
    frame = build_frame(1, KEY)
    assert len(frame) == HEARTBEAT_FRAME_SIZE == 44


def test_the_frame_starts_with_the_magic_and_version():
    frame = build_frame(1, KEY)
    assert frame[:2] == HEARTBEAT_MAGIC
    assert frame[2] == HEARTBEAT_VERSION
    assert frame[3] == 0  # reserved flags


def test_a_frame_round_trips():
    frame = build_frame(12345, KEY)
    parsed = parse_frame(frame, KEY)
    assert parsed.counter == 12345


# ── conformance vectors ───────────────────────────────────────────────────


VECTORS = [
    (0, "4842010000000000000000008c5d27b0cfc65dc336b65f0109bcd4089b2093ff49e9e1546eba20c82cb939ec"),
    (1, "484201000000000000000001f6ce0248eff4bd83b667e24652410dd640e559cfeb5c3aa7a09757e3dcc1752b"),
    (
        42,
        "48420100000000000000002a7a44e87d51028b6843db5be5c83ced29d32fda2c76ebfdcb1e03f5b1ae2b1bb7",
    ),
    (
        4294967296,
        "48420100000000010000000051f25a5541a450797468026bff7a7a2d9f672e4b93d3b82858d91ae029e77ec8",
    ),
    (
        18446744073709551615,
        "48420100ffffffffffffffff26d51e9fe65b436952c650984c03b561aabc63f40ff42e3df06e7d26fe9b1caf",
    ),
]


@pytest.mark.parametrize("counter,expected_hex", VECTORS, ids=[str(c) for c, _ in VECTORS])
def test_heartbeat_conformance_vectors(counter, expected_hex):
    """A future microcontroller must produce exactly these bytes."""
    assert build_frame(counter, KEY).hex() == expected_hex
    assert parse_frame(bytes.fromhex(expected_hex), KEY).counter == counter


# ── frame verification is fail-closed ─────────────────────────────────────


def test_a_frame_under_the_wrong_key_is_refused():
    frame = build_frame(1, KEY)
    with pytest.raises(HeartbeatError):
        parse_frame(frame, OTHER_KEY)


def test_a_tampered_frame_is_refused():
    frame = bytearray(build_frame(1, KEY))
    frame[20] ^= 0xFF
    with pytest.raises(HeartbeatError):
        parse_frame(bytes(frame), KEY)


def test_a_short_frame_is_refused():
    with pytest.raises(HeartbeatError):
        parse_frame(build_frame(1, KEY)[:-1], KEY)


def test_a_long_frame_is_refused():
    with pytest.raises(HeartbeatError):
        parse_frame(build_frame(1, KEY) + b"\x00", KEY)


def test_bad_magic_is_refused():
    frame = bytearray(build_frame(1, KEY))
    frame[0:2] = b"XX"
    with pytest.raises(HeartbeatError):
        parse_frame(bytes(frame), KEY)


def test_an_unsupported_version_is_refused():
    frame = bytearray(build_frame(1, KEY))
    frame[2] = 99
    with pytest.raises(HeartbeatError):
        parse_frame(bytes(frame), KEY)


def test_a_short_key_is_refused():
    with pytest.raises(HeartbeatError):
        build_frame(1, b"short")
    with pytest.raises(HeartbeatError):
        parse_frame(build_frame(1, KEY), b"short")


def test_an_out_of_range_counter_is_refused():
    with pytest.raises(HeartbeatError):
        build_frame(-1, KEY)
    with pytest.raises(HeartbeatError):
        build_frame(2**64, KEY)


# ── the counter must advance ──────────────────────────────────────────────


def test_a_replayed_counter_is_refused():
    check_counter(None, 5)
    check_counter(5, 6)
    with pytest.raises(HeartbeatError):
        check_counter(5, 5)
    with pytest.raises(HeartbeatError):
        check_counter(5, 4)


# ── the kill actuator seam ────────────────────────────────────────────────


class _Registry:
    def __init__(self, fail=False):
        self.terminated = []
        self._fail = fail

    def terminate(self, run_id):
        if self._fail:
            raise RuntimeError("boom")
        self.terminated.append(run_id)
        return True


class _KillState:
    def __init__(self, fail=False):
        self.reasons = []
        self._fail = fail

    def activate(self, reason):
        if self._fail:
            raise RuntimeError("boom")
        self.reasons.append(reason)
        return True


def test_the_software_actuator_stops_the_run():
    registry = _Registry()
    state = _KillState()
    actuator = SoftwareKillActuator(registry=registry, kill_state=state)
    assert actuator.actuate("run-1", "heartbeat lapsed") is True
    assert registry.terminated == ["run-1"]
    assert state.reasons == ["heartbeat lapsed"]


def test_the_software_actuator_reports_a_failure_it_could_not_hide():
    registry = _Registry(fail=True)
    state = _KillState(fail=True)
    actuator = SoftwareKillActuator(registry=registry, kill_state=state)
    assert actuator.actuate("run-1", "x") is False
    events = actuator.actuations()
    assert events[0]["stopped"] is False
    assert len(events[0]["errors"]) == 2


def test_the_software_actuator_needs_a_run_id():
    actuator = SoftwareKillActuator()
    with pytest.raises(ValueError):
        actuator.actuate("", "x")


def test_the_kill_actuator_interface_is_abstract():
    with pytest.raises(TypeError):
        KillActuator()  # type: ignore[abstract]


def test_the_heartbeat_sink_interface_is_abstract():
    with pytest.raises(TypeError):
        HeartbeatSink()  # type: ignore[abstract]


def test_the_hardware_actuator_is_interface_only_and_untested():
    """There is no hardware here, so the hardware seam stays an interface."""
    # The interface exists and is abstract; no implementation is shipped.
    assert KillActuator.__abstractmethods__ == frozenset({"actuate"})
    assert not hasattr(__import__("asl.kill.actuator", fromlist=["x"]), "HardwareKillActuator")


# ── the watchdog ──────────────────────────────────────────────────────────


class _FrameSource:
    def __init__(self, frames):
        self.frames = list(frames)
        self.reads = 0

    def read(self, timeout):
        self.reads += 1
        if not self.frames:
            return None
        return self.frames.pop(0)


class _RecordingActuator(KillActuator):
    def __init__(self):
        self.calls = []

    def actuate(self, run_id, reason):
        self.calls.append((run_id, reason))
        return True


def test_the_watchdog_accepts_a_good_frame():
    actuator = _RecordingActuator()
    source = _FrameSource([build_frame(1, KEY)])
    watchdog = Watchdog(KEY, actuator, source, timeout=0.1, run_id="run-1")
    assert watchdog.check_once() == OK
    assert watchdog.last_counter() == 1
    assert actuator.calls == []


def test_the_watchdog_stops_the_run_when_the_heartbeat_lapses():
    actuator = _RecordingActuator()
    source = _FrameSource([])
    watchdog = Watchdog(KEY, actuator, source, timeout=0.05, run_id="run-1")
    assert watchdog.check_once() == KILLED_LAPSE
    assert actuator.calls
    assert "lapsed" in actuator.calls[0][1]
    assert watchdog.stopped() is True


def test_the_watchdog_stops_the_run_on_a_bad_frame():
    actuator = _RecordingActuator()
    source = _FrameSource([build_frame(1, OTHER_KEY)])
    watchdog = Watchdog(KEY, actuator, source, timeout=0.1, run_id="run-1")
    assert watchdog.check_once() == KILLED_BAD_FRAME
    assert actuator.calls
    assert "bad heartbeat frame" in actuator.calls[0][1]


def test_the_watchdog_stops_the_run_on_a_replayed_counter():
    actuator = _RecordingActuator()
    source = _FrameSource([build_frame(7, KEY), build_frame(7, KEY)])
    watchdog = Watchdog(KEY, actuator, source, timeout=0.1, run_id="run-1")
    assert watchdog.check_once() == OK
    assert watchdog.check_once() == KILLED_BAD_FRAME
    assert actuator.calls


def test_the_watchdog_needs_a_real_key():
    with pytest.raises(ValueError):
        Watchdog(b"short", _RecordingActuator(), _FrameSource([]))


def test_the_file_source_reads_the_latest_frame(tmp_path):
    """The file holds one frame: the newest. An unchanged file is a lapse."""
    path = tmp_path / "hb.bin"
    path.write_bytes(build_frame(2, KEY))
    source = FileFrameSource(path)
    frame = source.read(timeout=0.5)
    assert frame == build_frame(2, KEY)
    # The file has not changed, so the run is not proving it is alive.
    assert source.read(timeout=0.05) is None
    # A new frame is picked up.
    path.write_bytes(build_frame(3, KEY))
    assert source.read(timeout=0.5) == build_frame(3, KEY)


def test_the_file_source_ignores_a_partial_frame(tmp_path):
    path = tmp_path / "hb.bin"
    path.write_bytes(build_frame(1, KEY)[:20])
    source = FileFrameSource(path)
    assert source.read(timeout=0.05) is None


def test_the_watchdog_runs_as_a_standalone_process(tmp_path):
    """The watchdog is a separate process: it needs nothing but the stdlib."""
    key_file = tmp_path / "hb.key"
    key_file.write_text(KEY.hex(), encoding="ascii")
    frame_file = tmp_path / "hb.bin"
    frame_file.write_bytes(build_frame(1, KEY))
    kill_request = tmp_path / "kill.request"

    repo = Path(__file__).resolve().parent.parent
    env = dict(os.environ)
    env["PYTHONPATH"] = str(repo / "src")
    result = subprocess.run(  # noqa: S603 - legitimate subprocess call for system administration
        [
            sys.executable,
            "-m",
            "asl.kill.watchdog",
            "--key-file",
            str(key_file),
            "--frame-file",
            str(frame_file),
            "--timeout",
            "0.2",
            "--once",
            "--kill-request",
            str(kill_request),
        ],
        capture_output=True,
        text=True,
        env=env,
        timeout=60,
    )
    assert result.returncode == 0, result.stderr
    assert OK in result.stdout


def test_the_standalone_watchdog_stops_the_run_on_a_lapse(tmp_path):
    key_file = tmp_path / "hb.key"
    key_file.write_text(KEY.hex(), encoding="ascii")
    frame_file = tmp_path / "hb.bin"
    frame_file.write_bytes(b"")
    kill_request = tmp_path / "kill.request"

    repo = Path(__file__).resolve().parent.parent
    env = dict(os.environ)
    env["PYTHONPATH"] = str(repo / "src")
    result = subprocess.run(  # noqa: S603 - legitimate subprocess call for system administration
        [
            sys.executable,
            "-m",
            "asl.kill.watchdog",
            "--key-file",
            str(key_file),
            "--frame-file",
            str(frame_file),
            "--timeout",
            "0.2",
            "--once",
            "--kill-request",
            str(kill_request),
        ],
        capture_output=True,
        text=True,
        env=env,
        timeout=60,
    )
    assert result.returncode == 1
    assert KILLED_LAPSE in result.stdout
    assert kill_request.exists()


def test_the_pid_file_actuator_writes_a_kill_request(tmp_path):
    request = tmp_path / "kill.request"
    actuator = PidFileActuator(kill_request_path=str(request))
    assert actuator.actuate("run-1", "lapsed") is True
    assert "run-1" in request.read_text(encoding="utf-8")


# ── the counter and key guards, precisely ──────────────────────────────────


def test_a_boolean_counter_is_refused():
    # ``True`` is an ``int`` in Python, so a guard that only checked
    # ``isinstance(counter, int)`` would accept it; the bool must be refused
    # explicitly.
    with pytest.raises(HeartbeatError):
        build_frame(True, KEY)


def test_a_key_longer_than_the_minimum_still_authenticates():
    key = b"k" * 40
    frame = build_frame(7, key)
    assert parse_frame(frame, key).counter == 7


def test_a_short_key_is_refused_even_when_the_frame_would_authenticate():
    # Craft a frame whose MAC really is computed with the short key: without the
    # length guard the MAC would match and the frame would be accepted.
    import hashlib
    import hmac
    import struct

    header = b"HB" + struct.pack("!BBQ", HEARTBEAT_VERSION, 0, 5)
    mac = hmac.new(b"short", header, hashlib.sha256).digest()
    with pytest.raises(HeartbeatError):
        parse_frame(header + mac, b"short")

"""The 450 MB peak-RAM gate.

Gate: no command, and no test process, may exceed 450 MB peak RSS. The number
comes from the OS, so a run that never grew cannot report that it did, and a run
the OS cannot measure is refused rather than assumed to fit.
"""

import json
import subprocess
import sys
import time
from pathlib import Path

import pytest

from asl.diagnostics import ram_gate
from asl.diagnostics.ram_gate import (
    DEFAULT_GATE_MB,
    MB,
    RamMonitor,
    current_rss,
    descendant_pids,
    gate_bytes,
    peak_rss,
    process_alive,
    run_with_gate,
    tree_rss,
)

GATE_MB = DEFAULT_GATE_MB


def _pid_of_an_exited_process() -> int:
    """A pid that names nothing any more.

    A process whose handle Python still holds is *not* gone — the pid stays
    reserved until the last handle closes — so the helper exits as well, letting
    the pid go with it.
    """
    body = (
        "import subprocess, sys\n"
        "p = subprocess.Popen([sys.executable, '-c', 'pass'])\n"
        "p.wait()\n"
        "print(p.pid)\n"
    )
    done = subprocess.run(
        [sys.executable, "-c", body], capture_output=True, text=True, timeout=60
    )
    return int(done.stdout.strip())


class TestGateDefinition:
    def test_gate_is_450_mb(self):
        assert GATE_MB == 450
        assert gate_bytes() == 450 * MB

    def test_gate_bytes_rejects_nonsense(self):
        for bad in (0, -1, -450):
            with pytest.raises(ValueError):
                gate_bytes(bad)

    def test_custom_gate_sizes(self):
        assert gate_bytes(1) == MB
        assert gate_bytes(128) == 128 * MB


class TestMeasurement:
    def test_peak_rss_is_measured_not_assumed(self):
        value = peak_rss()
        assert value is not None
        assert value > 5 * MB

    def test_current_rss_tracks_a_touched_allocation(self):
        """80 MB of *committed* pages must move the number by ~80 MB.

        Run in a fresh interpreter and written to: a long-lived process recycles
        freed arenas, so RSS can stay flat while memory is handed out, and an
        untouched buffer may only be reserved address space. Neither is the OS
        telling us the process really grew, which is what the gate needs.
        """
        script = (
            "import json\n"
            "from asl.diagnostics.ram_gate import current_rss\n"
            "before = current_rss()\n"
            "block = bytearray(80 * 1024 * 1024)\n"
            "block[::4096] = b'\\x01' * (len(block) // 4096)\n"
            "after = current_rss()\n"
            "print(json.dumps({'before': before, 'after': after}))\n"
        )
        proc = subprocess.run([sys.executable, "-c", script], capture_output=True, text=True)  # noqa: S603 - legitimate subprocess call for system administration
        assert proc.returncode == 0, f"measurement child failed: {proc.stderr}"
        sample = json.loads(proc.stdout.strip().splitlines()[-1])
        assert sample["before"] and sample["after"], "child could not read its own RSS"
        grew = sample["after"] - sample["before"]
        assert grew >= 60 * MB, f"measurement ignored a real allocation (grew {grew} bytes)"

    def test_peak_never_falls_below_current(self):
        block = bytearray(30 * MB)
        try:
            assert peak_rss() >= current_rss() - MB
        finally:
            del block

    def test_descendants_are_enumerated(self):
        child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(20)"])
        try:
            deadline = time.monotonic() + 10
            found = set()
            while time.monotonic() < deadline:
                kids = descendant_pids()
                assert kids is not None, "platform cannot enumerate children: gate is unmeasurable"
                found |= set(kids)
                if child.pid in found:
                    break
                time.sleep(0.2)
            assert child.pid in found, "helper process was invisible to the gate"
        finally:
            child.kill()
            child.wait(timeout=15)

    def test_tree_rss_is_at_least_the_single_process_rss(self):
        single = current_rss()
        tree = tree_rss()
        assert tree is not None and single is not None
        assert tree >= single


class TestGoneProcessesAreNotUnknown:
    """A child that exited mid-sample is *gone*, not unmeasurable.

    The sampler reads the process list and then each child's RSS. A short-lived
    helper can exit in between. Treating that as "this host cannot be measured"
    refused an entire run (exit 4) on a schedule that had nothing to do with
    memory. A process that still exists but cannot be read must *still* refuse:
    the gate never certifies a measurement that might have missed a live helper.
    """

    def test_a_live_process_reports_alive(self):
        child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(20)"])
        try:
            assert process_alive(child.pid) is True
        finally:
            child.kill()
            child.wait(timeout=15)

    def test_a_process_that_has_exited_reports_not_alive(self):
        assert process_alive(_pid_of_an_exited_process()) is False

    def test_a_child_that_exited_is_skipped_not_unknown(self, monkeypatch):
        gone = _pid_of_an_exited_process()
        monkeypatch.setattr(ram_gate, "descendant_pids", lambda pid=None: [gone])
        monkeypatch.setattr(ram_gate, "current_rss", lambda pid=None: None if pid == gone else 10)
        assert tree_rss() == 10, "a child that exited made the whole sample unknown"

    def test_a_live_child_we_cannot_read_is_still_unknown(self, monkeypatch):
        child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(20)"])
        try:
            monkeypatch.setattr(ram_gate, "descendant_pids", lambda pid=None: [child.pid])
            monkeypatch.setattr(
                ram_gate, "current_rss", lambda pid=None: None if pid == child.pid else 10
            )
            assert tree_rss() is None, "an unreadable live helper must keep the gate closed"
        finally:
            child.kill()
            child.wait(timeout=15)

    def test_the_gate_measures_a_burst_of_short_lived_children(self, tmp_path):
        body = (
            "import subprocess, sys\n"
            "for _ in range(12):\n"
            "    subprocess.run([sys.executable, '-c', 'pass'], capture_output=True)\n"
        )
        report = run_with_gate(
            [sys.executable, "-c", body], gate_mb=GATE_MB, output_path=tmp_path / "out.log"
        )
        assert report.measured is True, "short-lived children made the gate unmeasurable"
        assert report.breached is False
        assert report.exit_code == 0


class TestGateRunner:
    def test_command_within_gate_passes(self, tmp_path):
        report = run_with_gate(
            [sys.executable, "-c", "print('ok')"],
            gate_mb=GATE_MB,
            report_path=tmp_path / "report.json",
            output_path=tmp_path / "out.log",
        )
        assert report.breached is False
        assert report.measured is True
        assert report.exit_code == 0
        assert (tmp_path / "out.log").read_text(encoding="utf-8").strip() == "ok"
        payload = json.loads((tmp_path / "report.json").read_text(encoding="utf-8"))
        assert payload["gate_bytes"] == 450 * MB
        assert payload["breached"] is False

    def test_single_process_breach_is_caught(self, tmp_path):
        report = run_with_gate(
            [sys.executable, "-c", f"x = bytearray({60 * MB})"],
            gate_mb=40,
            output_path=tmp_path / "out.log",
        )
        assert report.breached is True
        assert report.peak_bytes > 40 * MB
        assert report.gate_bytes == 40 * MB

    def test_descendant_breach_is_caught(self, tmp_path):
        body = (
            "import subprocess, sys, time\n"
            f"p = subprocess.Popen([sys.executable, '-c', 'x = bytearray({70 * MB}); "
            "time.sleep(3)'])\n"
            "p.wait()\n"
        )
        report = run_with_gate(
            [sys.executable, "-c", body], gate_mb=40, output_path=tmp_path / "out.log"
        )
        assert report.breached is True, "child process escaped the gate"

    def test_child_exit_code_is_propagated(self, tmp_path):
        report = run_with_gate(
            [sys.executable, "-c", "raise SystemExit(7)"],
            gate_mb=GATE_MB,
            output_path=tmp_path / "out.log",
        )
        assert report.exit_code == 7
        assert report.breached is False

    def test_output_is_streamed_to_disk_not_accumulated(self, tmp_path):
        out = tmp_path / "out.log"
        run_with_gate(
            [sys.executable, "-c", "print('x' * 200000)"], gate_mb=GATE_MB, output_path=out
        )
        assert out.stat().st_size > 100_000

    def test_unmeasurable_run_is_refused(self, monkeypatch, tmp_path):
        monkeypatch.setattr(ram_gate, "tree_rss", lambda pid=None: None)
        monkeypatch.setattr(ram_gate, "peak_rss", lambda pid=None: None)
        code = ram_gate.main(
            [
                "--gate-mb",
                "450",
                "--output",
                str(tmp_path / "o.log"),
                "--",
                sys.executable,
                "-c",
                "print(1)",
            ]
        )
        assert code == 4, "gate certified a run it could not measure"

    def test_incomplete_measurement_reports_the_measured_peak(
        self, monkeypatch, tmp_path, capsys
    ):
        """An unreadable sample must not be reported as "not measured" when a
        peak was in fact measured; the message has to stay truthful."""
        monkeypatch.setattr(ram_gate, "tree_rss", lambda pid=None: None)
        monkeypatch.setattr(ram_gate, "peak_rss", lambda pid=None: 10 * MB)
        code = ram_gate.main(
            [
                "--gate-mb",
                "450",
                "--output",
                str(tmp_path / "o.log"),
                "--",
                sys.executable,
                "-c",
                "print(1)",
            ]
        )
        assert code == 4
        err = capsys.readouterr().err
        assert "measurement incomplete" in err
        assert "could not be measured" not in err
        assert "10 MB" in err

    def test_cli_returns_gate_failure_code(self, tmp_path):
        code = ram_gate.main(
            [
                "--gate-mb",
                "40",
                "--output",
                str(tmp_path / "o.log"),
                "--",
                sys.executable,
                "-c",
                f"x = bytearray({60 * MB})",
            ]
        )
        assert code == 3

    def test_cli_returns_command_failure_code(self, tmp_path):
        code = ram_gate.main(
            [
                "--gate-mb",
                "450",
                "--output",
                str(tmp_path / "o.log"),
                "--",
                sys.executable,
                "-c",
                "raise SystemExit(9)",
            ]
        )
        assert code == 9

    def test_cli_requires_a_command(self):
        with pytest.raises(SystemExit):
            ram_gate.main([])


class TestMonitor:
    def test_monitor_keeps_only_the_maximum(self):
        child = subprocess.Popen(  # noqa: S603 - legitimate subprocess call for system administration
            [sys.executable, "-c", f"x = bytearray({50 * MB}); import time; time.sleep(3)"]
        )
        monitor = RamMonitor(child.pid, interval=0.1)
        monitor.start()
        try:
            time.sleep(1.5)
        finally:
            monitor.stop()
            child.kill()
            child.wait(timeout=15)
        assert monitor.peak is not None
        assert monitor.peak >= 40 * MB
        assert monitor.samples > 1

    def test_monitor_flags_unmeasurable_targets(self):
        monitor = RamMonitor(999_999, interval=0.05)
        monitor.start()
        time.sleep(0.2)
        monitor.stop()
        assert monitor.unsupported is True

    def test_a_transient_unreadable_sample_is_retried(self, monkeypatch):
        """One flaky read from a helper exiting must not poison the whole run."""
        calls = {"count": 0}

        def flaky(pid=None):
            calls["count"] += 1
            return None if calls["count"] == 1 else 10 * MB

        monkeypatch.setattr(ram_gate, "tree_rss", flaky)
        monitor = RamMonitor(1234, interval=0.01)
        monitor.start()
        time.sleep(0.1)
        monitor.stop()
        assert monitor.unknown_samples == 0
        assert monitor.samples >= 1


def test_this_test_process_is_inside_the_gate():
    """The suite itself must fit: if this fails, something accumulates in memory."""
    value = peak_rss()
    assert value is not None
    assert value < 450 * MB, f"pytest peak RSS {value / MB:.0f} MB breaches the gate"


def test_session_evidence_hook_is_registered():
    conftest = Path(__file__).resolve().parent / "conftest.py"
    source = conftest.read_text(encoding="utf-8")
    assert "pytest_sessionfinish" in source

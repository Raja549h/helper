"""The L3 gate runner starts every gate run from clean gate state.

Two leftovers must not leak from one gate run into the next: the previous
run's timestamped reports, and the swarm export's run workspace (per-agent
dirs plus that run's tamper-evident chain). A second export that continues
the first run's chain is both a design bug — the runner's header promises
``nothing is ever opened in append mode`` — and the fail-closed refusal a
second, same-day gate run actually recorded (breaches ``-1``).
"""

import importlib.util
import sys
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "run_l3_evidence_gates.py"


def _module():
    spec = importlib.util.spec_from_file_location("asl_l3_gate_script_reset", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def test_reset_removes_stale_reports_and_swarm_workspace_and_nothing_else(tmp_path):
    gate = _module()

    # Stale report files the next run rewrites with fresh paths.
    (tmp_path / "trials_1000_report-old.json").write_text("{}", encoding="utf-8")
    (tmp_path / "gate_master_report-old.json").write_text("{}", encoding="utf-8")
    # The stale swarm workspace: a leftover chain plus an agent-workspace dir.
    swarm = tmp_path / "swarm_700"
    (swarm / "agents" / "a1").mkdir(parents=True)
    (swarm / "swarm_audit.jsonl").write_text('{"seq": 0}\n', encoding="utf-8")
    # An artefact the reset must leave alone.
    keeper = tmp_path / "keeper.txt"
    keeper.write_text("keep me", encoding="utf-8")

    gate._reset_stale_gate_state(tmp_path)

    assert not (tmp_path / "trials_1000_report-old.json").exists()
    assert not (tmp_path / "gate_master_report-old.json").exists()
    assert not swarm.exists(), "a fresh run must rebuild the swarm workspace"
    assert keeper.read_text(encoding="utf-8") == "keep me"


def test_reset_on_a_clean_root_is_a_no_op(tmp_path):
    gate = _module()
    gate._reset_stale_gate_state(tmp_path)  # must not raise on an empty run
    assert list(tmp_path.iterdir()) == []

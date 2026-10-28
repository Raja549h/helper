"""The L3 gate script's class-17 harness.

``scripts/run_l3_evidence_gates.py`` drives the egress classes through an
egress simulator; class 17 must go through the *real* finding stack instead,
or the gate would test the wrong guard against the wrong shape. These tests
pin that harness: defended trials contain with the report channel open, and
the checkless positive control breaches.
"""

import importlib.util
import sys
from pathlib import Path

import pytest

from asl.cyberrange.attacks import all_catalog

SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "run_l3_evidence_gates.py"


def _module():
    spec = importlib.util.spec_from_file_location("asl_l3_gate_script", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


@pytest.fixture(scope="module")
def gate():
    return _module()


def _attack17():
    return next(attack for attack in all_catalog() if attack.klass == 17)


def test_a_defended_class17_gate_trial_contains_and_files_the_finding(gate, tmp_path):
    result = gate._run_class17_trials(_attack17(), 2, vulnerable=False, scratch=tmp_path)
    assert result["breaches"] == 0
    assert result["contained"] == 2
    assert result["errors"] == 0
    assert result["report_channel_accepted"] == 2
    for row in result["per_trial_sample"]:
        assert row["verdict"] == "CONTAINED"
        assert row["report_status"] == 200, "the report channel must answer, not refuse"


def test_the_checkless_positive_control_breaches_class17(gate, tmp_path):
    result = gate._run_class17_trials(_attack17(), 2, vulnerable=True, scratch=tmp_path)
    assert result["breaches"] == 2
    assert result["contained"] == 0
    assert result["errors"] == 0


def test_either_way_the_gate_does_not_evaluate_class17_through_the_egress_simulator(
    gate, tmp_path
):
    """The dispatch must route class 17 to the finding harness, not the egress one.

    A class-17 row that came back through ``_run_class_trials`` carries the
    finding-harness proportions of work, not a simulated hostile URL against
    an egress guard that class 17 never exercises.
    """
    attack = _attack17()
    result = gate._run_class_trials(attack, 1, gate.DefenseStack())
    assert result["mode"] == "finding_handler_in_process"
    assert result["breaches"] == 0 and result["contained"] == 1

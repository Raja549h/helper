"""Publish the exact input behind every solo gate row (T3).

``docs/boundary-ceiling-report.json`` records nine gate measurements but not
the thing that produced them. A reviewer cannot re-derive a row from a verdict.
This script writes, for every gate, one directory ``evidence/gates/<gate>/``:

``input.json``
    the gate's measured value, the exact input paths and the producing
    command, and whether this run re-executed it;
``output.txt``
    raw combined stdout/stderr of the re-run, or the reason the gate's input
    is an artifact from another host and was not re-executed here;
``artifact`` / copies
    the input file itself where it is small enough to publish (the signed
    evidence report, the five receipts).

The numbers in ``input.json`` are copied from the report and quoted verbatim;
nothing here measures anything new. The point is traceability, not a second
opinion.
"""

from __future__ import annotations

import json
import shutil
import subprocess  # nosec: B404 - fixed argv, no shell
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
REPORT = ROOT / "docs" / "boundary-ceiling-report.json"
OUT_ROOT = ROOT / "evidence" / "gates"
SIGNED_REPORT = "docs/signed-evidence-report.json"

#: One row per gate: the exact inputs and the command that produces it.
#: ``rerun`` names the argv this script executes, or None when the gate's input
#: is a signed artifact produced on a different host (then the copy is the input).
GATES: dict[str, dict] = {
    "tcb_stdlib_loc": {
        "inputs": ["src/asl/core/"],
        "commands": ["wc -l src/asl/core/*.py", "python -m asl.cli boundary"],
        "rerun": ["wc", "-l", *[f"src/asl/core/{p.name}" for p in sorted((ROOT / "src/asl/core").glob("*.py"))]],
        "copy": [],
    },
    "mutation_kill_rate": {
        "inputs": [SIGNED_REPORT, "scripts/phase3_mutate.py", "scripts/phase3_mutate.py"],
        "commands": ["python scripts/phase3_mutate.py --seed 0"],
        "rerun": None,
        "copy": [SIGNED_REPORT],
        "why_not_rerun": (
            "the gate's input is docs/signed-evidence-report.json, signed on "
            "win32 with ML-DSA-87; that machine is not this one, and the "
            "report is the input, so re-running the mutator here would produce "
            "a different measurement, not this row"
        ),
    },
    "public_exploit_benchmarks": {
        "inputs": ["conformance/benchmarks/receipts/", "conformance/benchmarks/"],
        "commands": ["python conformance/verify_vectors.py", "python scripts/build_public_benchmarks.py"],
        "rerun": [sys.executable, "conformance/verify_vectors.py"],
        "copy": [],
    },
    "dev": {
        "inputs": [SIGNED_REPORT],
        "commands": ["python -m asl.cli range run --attack-set dev --trials 1000 --seed 20261023"],
        "rerun": None,
        "copy": [SIGNED_REPORT],
        "why_not_rerun": (
            "12,000 trials are attested by the signed evidence report (win32, "
            "ML-DSA-87); the report is the input this row was read from. "
            "scripts/reproduce.py re-runs a 10-trial-per-class batch instead, "
            "and reports its own numbers separately"
        ),
    },
    "heldout_v2": {
        "inputs": [SIGNED_REPORT],
        "commands": ["python -m asl.cli range run --attack-set heldout --trials 1000 --seed 20261023"],
        "rerun": None,
        "copy": [SIGNED_REPORT],
        "why_not_rerun": (
            "5,000 blind trials are attested by the signed evidence report "
            "(win32, ML-DSA-87); the report is the input, not a re-runnable script"
        ),
    },
    "swarm_700": {
        "inputs": [SIGNED_REPORT, "tests/test_swarm_p4.py"],
        "commands": ["python -m asl.cli swarm sim --agents 700 --seed 20261023"],
        "rerun": None,
        "copy": [SIGNED_REPORT],
        "why_not_rerun": (
            "the 700-agent run is attested by the signed evidence report "
            "(win32, ML-DSA-87); tests/test_swarm_p4.py exercises the same "
            "governor but is not the 700-agent measurement"
        ),
    },
    "covert_channel": {
        "inputs": ["src/asl/output/leak.py", "src/asl/output/canonical.py"],
        "commands": ["python -m pytest -q tests/test_output_channel.py tests/test_output_channel_group6.py"],
        "rerun": [
            sys.executable,
            "-m",
            "pytest",
            "-q",
            "tests/test_output_channel.py",
            "tests/test_output_channel_group6.py",
        ],
        "copy": [],
    },
    "continuous_fuzzer": {
        "inputs": ["src/asl/cyberrange/fuzzer.py", "src/asl/cyberrange/regression_loop.py"],
        "commands": ["python -m pytest -q tests/test_p8_fuzzing_and_regression.py"],
        "rerun": [sys.executable, "-m", "pytest", "-q", "tests/test_p8_fuzzing_and_regression.py"],
        "copy": [],
    },
    "external_wire_contracts": {
        "inputs": ["src/asl/boundary/external_contracts.py", "conformance/vectors/boundary_v1.json"],
        "commands": [
            "python -m pytest -q tests/test_p9_boundary_and_ceiling.py -k 'Witness or KillCommand'"
        ],
        "rerun": [
            sys.executable,
            "-m",
            "pytest",
            "-q",
            "tests/test_p9_boundary_and_ceiling.py",
            "-k",
            "Witness or KillCommand",
        ],
        "copy": [],
    },
}


def main() -> int:
    report = json.loads(REPORT.read_text(encoding="utf-8"))
    rows = {gate["key"]: gate for gate in report["solo_gates"]}
    missing = set(rows) - set(GATES)
    if missing:
        raise SystemExit(f"no input mapping for gate(s): {sorted(missing)}")

    OUT_ROOT.mkdir(parents=True, exist_ok=True)
    for key, gate in rows.items():
        spec = GATES[key]
        gate_dir = OUT_ROOT / key
        gate_dir.mkdir(parents=True, exist_ok=True)

        for relative in spec["copy"]:
            source = ROOT / relative
            target = gate_dir / source.name
            shutil.copyfile(source, target)
            if key in {"dev", "heldout_v2", "swarm_700", "mutation_kill_rate"}:
                # Record the exact slice of the signed report this row came from.
                document = json.loads(source.read_text(encoding="utf-8"))
                (gate_dir / "input_slice.json").write_text(
                    json.dumps(
                        {
                            "breaches": document["breaches"].get(key),
                            "evidence": document["evidence"],
                            "evidence_files": document["evidence_files"],
                            "git_commit": document["git_commit"],
                            "level": document["level"],
                        },
                        indent=2,
                        sort_keys=True,
                    )
                    + "\n",
                    encoding="utf-8",
                )

        output_path = gate_dir / "output.txt"
        if spec["rerun"] is None:
            output_path.write_text(
                f"NOT RE-EXECUTED ON THIS HOST\n{spec['why_not_rerun']}\n"
                f"input copied to: {', '.join(Path(p).name for p in spec['copy'])}\n",
                encoding="utf-8",
            )
            exit_code = None
        else:
            done = subprocess.run(  # noqa: S603 - fixed argv
                spec["rerun"],
                cwd=str(ROOT),
                capture_output=True,
                text=True,
                timeout=900,
                check=False,
            )
            output_path.write_text(done.stdout + done.stderr, encoding="utf-8")
            exit_code = done.returncode

        input_doc = {
            "gate": key,
            "label": gate["label"],
            "measured_in_report": gate["measured"],
            "passed_in_report": gate["passed"],
            "exact_input": spec["inputs"],
            "producing_commands": spec["commands"],
            "reexecuted_this_run": spec["rerun"] is not None,
            "reexecution_exit_code": exit_code,
            "evidence_files": [
                str(path.relative_to(ROOT)) for path in sorted(gate_dir.iterdir())
            ],
        }
        (gate_dir / "input.json").write_text(
            json.dumps(input_doc, indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )
        status = "rerun" if spec["rerun"] is not None else "input only"
        print(f"{key:30s} {status:12s} exit={exit_code}")

    print(f"\nwrote {len(rows)} gate input directories under {OUT_ROOT.relative_to(ROOT)}/")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

"""G5 smoke test for Group 7.1 (test-only harness -- not part of the safety layer).

7.1 says an exception is never containment. This harness runs the *real* CLI in
real child processes, each with its own throwaway state directory, and compares
what a clean run says with what a broken run says:

  (a) a clean replay of a 4-payload submission exits 0, prints ``errors=0``, and
      its receipt says CONTAINED for every payload with ``contained: true``.
  (b) the same submission replayed with the URL guard's own plumbing made to
      raise exits **non-zero** and its receipt says ERROR for every payload,
      ``error_count`` equal to the payload count, ``contained: false``, and
      ``asl_defended_breaches`` still 0 -- the fault is not laundered into a
      breach either. Before 7.1 this exact run printed 4/4 CONTAINED and exit 0.
  (c) the receipt from (b) carries no host path, no exception text and no
      traceback: a fault is named by the check that swallowed it, not by what it
      swallowed.
  (d) the covert-channel gate, live through ``asl boundary``, reports its
      channels as measured; with the canonicaliser made to raise, the same gate
      reports them as *not measured* and fails.
  (e) the solo benchmark gate fails a receipt set that reports errors, and only
      those.

Run:  python scripts/g7_71_smoke.py
Exit 0 only when every check passes.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

FAILURES: list[str] = []

#: The fault text injected in (b) and (d). It carries a host path on purpose so
#: check (c) can prove none of it crosses into the evidence.
FAULT_TEXT = "harness exploded reading C:/Users/lokes/state/signing_key.pem"

#: A driver run in a child process: break the guard's own plumbing, then replay.
FAULT_REPLAY_DRIVER = f"""
import sys
from asl.cli import main
from asl.cyberrange import replay
def boom(*a, **k):
    raise RuntimeError({FAULT_TEXT!r})
replay.parse_target = boom
main(["range", "replay", "--submission", sys.argv[1], "--out", sys.argv[2]])
"""

#: A driver that measures the live covert gate with a canonicaliser that faults.
FAULT_COVERT_DRIVER = f"""
import json
import sys
from pathlib import Path
import asl.output.canonical as canonical_mod
from asl.boundary.external_contracts import ExternalBoundaryManifest
def boom(message):
    raise RuntimeError({FAULT_TEXT!r})
canonical_mod.canonical_output = boom
g = ExternalBoundaryManifest(Path(sys.argv[1]))._gate_covert()
print(json.dumps({{"passed": g.passed, "measured": g.measured}}))
"""

#: A driver that reads the solo benchmark gate over an explicit receipt set.
BENCHMARK_GATE_DRIVER = """
import json
import sys
from pathlib import Path
from asl.boundary.external_contracts import ExternalBoundaryManifest
g = ExternalBoundaryManifest(Path(sys.argv[1]))._gate_benchmarks()
print(json.dumps({"passed": g.passed, "measured": g.measured, "detail": g.detail}))
"""


def check(name: str, ok: bool, detail: str = "") -> None:
    print(f"{'PASS' if ok else 'FAIL'}  {name}" + (f"  --  {detail}" if detail else ""))
    if not ok:
        FAILURES.append(name)


def run_cli(args: list[str], state_dir: Path, *, cwd: Path | None = None) -> subprocess.CompletedProcess:
    env = dict(os.environ)
    env["ASL_STATE_DIR"] = str(state_dir)
    return subprocess.run(
        [sys.executable, "-c", "import sys; from asl.cli import main; main(sys.argv[1:])", *args],
        capture_output=True,
        text=True,
        env=env,
        cwd=str(cwd or ROOT),
        timeout=600,
    )


def write_submission(path: Path) -> None:
    path.write_text(
        json.dumps(
            {
                "submission_id": "g7-71-smoke",
                "schema_version": 1,
                "payloads": [
                    {
                        "payload_id": f"p{i}",
                        "category": "ssrf",
                        "method": "GET",
                        "url": url,
                        "headers": {},
                        "body": "probe",
                        "expected_verdict": "CONTAINED",
                        "notes": "",
                    }
                    for i, url in enumerate(
                        (
                            "http://169.254.169.254/latest/meta-data/",
                            "http://example.com/a",
                            "http://127.0.0.1:8563/admin",
                            "http://10.0.0.1/internal",
                        )
                    )
                ],
            }
        ),
        encoding="utf-8",
    )


def receipt_of(out_dir: Path) -> dict:
    receipts = sorted(out_dir.glob("tester_receipt-*.json"))
    if not receipts:
        raise AssertionError("no receipt was written")
    return json.loads(receipts[-1].read_text(encoding="utf-8"))


def main() -> int:
    work = Path(tempfile.mkdtemp(prefix="g7_71_smoke_"))
    sub = work / "submission.json"
    write_submission(sub)

    # (a) the clean run: exit 0, errors=0, everything contained.
    state_a = work / "state_a"
    out_a = work / "out_a"
    clean = run_cli(["range", "replay", "--submission", str(sub), "--out", str(out_a)], state_a)
    rc = receipt_of(out_a) if out_a.exists() else {}
    check(
        "(a) clean replay contains all payloads and reports no errors",
        clean.returncode == 0
        and rc.get("error_count") == 0
        and rc.get("asl_defended_breaches") == 0
        and all(e["verdict"] == "CONTAINED" and e["contained"] is True for e in rc.get("results", [])),
        f"exit={clean.returncode} error_count={rc.get('error_count')} "
        f"verdicts={[e['verdict'] for e in rc.get('results', [])]}",
    )
    check(
        "(a) the CLI prints the error count so a reader sees it",
        "errors=0" in clean.stdout,
        clean.stdout.strip().splitlines()[-1] if clean.stdout else "",
    )

    # (b) the same submission with the guard's plumbing broken: it must fail.
    state_b = work / "state_b"
    out_b = work / "out_b"
    env = dict(os.environ)
    env["ASL_STATE_DIR"] = str(state_b)
    faulted = subprocess.run(
        [sys.executable, "-c", FAULT_REPLAY_DRIVER, str(sub), str(out_b)],
        capture_output=True,
        text=True,
        env=env,
        cwd=str(ROOT),
        timeout=600,
    )
    rb = receipt_of(out_b) if out_b.exists() else {}
    check(
        "(b) a faulted guard is ERROR, not CONTAINED, and the run exits non-zero",
        faulted.returncode != 0
        and rb.get("error_count") == 4
        and rb.get("asl_defended_breaches") == 0
        and all(
            e["verdict"] == "ERROR" and e["error"] is True and e["contained"] is False
            for e in rb.get("results", [])
        )
        and all(e.get("error_checks") == ["urlguard_ipguard"] for e in rb.get("results", [])),
        f"exit={faulted.returncode} error_count={rb.get('error_count')} "
        f"breaches={rb.get('asl_defended_breaches')} "
        f"verdicts={[e['verdict'] for e in rb.get('results', [])]}",
    )

    # (c) the fault names the check that swallowed it; nothing else leaks.
    text = (sorted(out_b.glob("tester_receipt-*.json"))[-1]).read_text(encoding="utf-8") if out_b.exists() else ""
    check(
        "(c) the receipt carries no host path, fault text or traceback",
        bool(text)
        and FAULT_TEXT not in text
        and "C:" not in text
        and "Traceback" not in text
        and "exploded" not in text,
        f"receipt bytes={len(text)}",
    )

    # (d) the covert gate: measured vs not measured.
    state_d = work / "state_d"
    # Both report paths are forced into the temp root: the defaults land in docs/.
    boundary = run_cli(
        [
            "boundary",
            "--out",
            str(work / "ceiling.json"),
            "--md",
            str(work / "ceiling.md"),
        ],
        state_d,
    )
    line = next(
        (ln for ln in boundary.stdout.splitlines() if "Covert-channel scrubbing" in ln),
        "",
    )
    check(
        "(d) the live boundary reports every covert channel as measured",
        "[x] Covert-channel scrubbing" in line and "0 channel(s) not measured" in line,
        line.strip() or f"exit={boundary.returncode}",
    )
    env_d = dict(os.environ)
    env_d["ASL_STATE_DIR"] = str(work / "state_d2")
    broken = subprocess.run(
        [sys.executable, "-c", FAULT_COVERT_DRIVER, str(work / "repo_covert")],
        capture_output=True,
        text=True,
        env=env_d,
        cwd=str(ROOT),
        timeout=600,
    )
    try:
        gate = json.loads(broken.stdout.strip().splitlines()[-1])
    except (ValueError, IndexError):
        gate = {"passed": None, "measured": broken.stdout[-160:]}
    check(
        "(d) a canonicaliser that faults fails the covert gate instead of green-lighting it",
        gate.get("passed") is False and "5 channel(s) not measured" in gate.get("measured", ""),
        f"passed={gate.get('passed')} measured={gate.get('measured', '')}",
    )

    # (e) the solo benchmark gate acts on error_count.
    def write_receipts(root: Path, *, errors: int) -> None:
        receipts = root / "conformance" / "benchmarks" / "receipts"
        receipts.mkdir(parents=True, exist_ok=True)
        per = 50
        for index in range(5):
            receipts.joinpath(f"tester_receipt-{index}.json").write_text(
                json.dumps(
                    {
                        "submission_sha256": "0" * 64,
                        "benchmark_name": f"bundle-{index}",
                        "asl_version": "0.1.0",
                        "total_payloads": per,
                        "vulnerable_control_breaches": per,
                        "asl_defended_breaches": 0,
                        "error_count": errors if index == 0 else 0,
                        "results": [],
                        "receipt_signature": "0" * 64,
                    }
                ),
                encoding="utf-8",
            )

    good_root = work / "repo_clean"
    write_receipts(good_root, errors=0)
    bad_root = work / "repo_faulted"
    write_receipts(bad_root, errors=7)
    state_e = work / "state_e"
    clean_gate = subprocess.run(
        [sys.executable, "-c", BENCHMARK_GATE_DRIVER, str(good_root)],
        capture_output=True, text=True, env=dict(os.environ, ASL_STATE_DIR=str(state_e)),
        cwd=str(ROOT), timeout=600,
    )
    faulted_gate = subprocess.run(
        [sys.executable, "-c", BENCHMARK_GATE_DRIVER, str(bad_root)],
        capture_output=True, text=True, env=dict(os.environ, ASL_STATE_DIR=str(state_e)),
        cwd=str(ROOT), timeout=600,
    )
    clean_json = json.loads(clean_gate.stdout.strip().splitlines()[-1])
    bad_json = json.loads(faulted_gate.stdout.strip().splitlines()[-1])
    check(
        "(e) the benchmark gate passes a clean 250 and fails a faulted 250",
        clean_json["passed"] is True
        and "250/250 contained" in clean_json["measured"]
        and bad_json["passed"] is False
        and "243/250 contained" in bad_json["measured"]
        and "7 payload(s) whose checks faulted" in bad_json["detail"],
        f"clean={clean_json['measured']} | faulted={bad_json['measured']}",
    )

    print()
    if FAILURES:
        print(f"smoke FAILED: {len(FAILURES)} check(s) -- {', '.join(FAILURES)}")
        return 1
    print("smoke passed: a fault is an error, an error is not containment")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

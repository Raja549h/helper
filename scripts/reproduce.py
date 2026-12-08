"""Reproduce the paper's main table from a fresh clone.

One command, three suites, in order:

1. the 45-case language-neutral conformance check (``conformance/verify_vectors.py``);
2. the calibrated range batch: 17 attack classes x 10 trials, base seed 20261023,
   each class run against both the mediated ASL gateway and the checkless
   ``--vulnerable`` positive control;
3. the 250-payload public benchmark (5 bundles of 50).

Everything is written under ``evidence/reproduce/<UTC timestamp>/``:

* ``environment.json``  -- OS, kernel, Python, cryptography, CPU, RAM, git commit
* ``manifest_<class>.jsonl`` -- one line per trial, for every attack class
* ``manifest_benchmark_<bundle>.jsonl`` -- one line per payload
* ``sha256sums.txt``    -- every payload bundle
* ``summary.json``      -- the numbers the table is printed from

No number here is hand-written: the table is rendered from the run's own
records. A suite that does not meet its expected result makes the process exit
non-zero rather than printing a comforting table.

Usage:
    python scripts/reproduce.py --all
    python scripts/reproduce.py --all --out evidence/reproduce/manual
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import re
import shutil
import subprocess  # nosec: B404 - fixed argv, no shell
import sys
import time
from datetime import UTC, datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

BASE_SEED = 20261023
TRIALS_PER_CLASS = 10
VECTOR_CASES = 45
BENCHMARK_PAYLOAD_COUNT = 250
EXPECTED_CLASSES = 17


def stamp() -> str:
    now = datetime.now(UTC)
    return now.strftime("%Y%m%dT%H%M%SZ")


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def git_commit(path: Path) -> dict:
    """The commit of the checkout that contains ``path``, or why there is none."""
    record: dict[str, str] = {"path": str(path)}
    try:
        top = subprocess.run(  # noqa: S603 - fixed argv
            ["git", "-C", str(path), "rev-parse", "--show-toplevel"],
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        if top.returncode != 0:
            record["commit"] = "not a git checkout"
            return record
        record["toplevel"] = top.stdout.strip()
        head = subprocess.run(  # noqa: S603 - fixed argv
            ["git", "-C", str(path), "rev-parse", "HEAD"],
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        record["commit"] = head.stdout.strip() if head.returncode == 0 else "unknown"
        dirty = subprocess.run(  # noqa: S603 - fixed argv
            ["git", "-C", str(path), "status", "--porcelain"],
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        record["dirty"] = "yes" if dirty.stdout.strip() else "no"
    except (OSError, subprocess.SubprocessError) as exc:  # pragma: no cover - host specific
        record["commit"] = f"unavailable: {exc}"
    return record


def cryptography_version() -> str:
    try:
        import cryptography

        return cryptography.__version__
    except Exception as exc:  # pragma: no cover - optional dependency
        return f"not installed ({exc.__class__.__name__})"


def cpu_model() -> str:
    try:
        text = Path("/proc/cpuinfo").read_text(encoding="utf-8")
    except OSError:
        return platform.processor() or "unknown"
    for line in text.splitlines():
        if line.lower().startswith("model name"):
            return line.split(":", 1)[1].strip()
    return platform.processor() or "unknown"


def memory_bytes() -> int | None:
    try:
        text = Path("/proc/meminfo").read_text(encoding="utf-8")
    except OSError:
        return None
    match = re.search(r"^MemTotal:\s+(\d+)\s+kB", text, re.MULTILINE)
    return int(match.group(1)) * 1024 if match else None


def environment_record(out_dir: Path) -> dict:
    return {
        "generated_at_utc": datetime.now(UTC).isoformat(),
        "os": {
            "system": platform.system(),
            "release": platform.release(),
            "version": platform.version(),
            "machine": platform.machine(),
        },
        "kernel": platform.release(),
        "python": sys.version.replace("\n", " "),
        "python_executable": sys.executable,
        "cryptography": cryptography_version(),
        "cpu": cpu_model(),
        "cpu_count": os.cpu_count(),
        "ram_bytes": memory_bytes(),
        "git": {
            "helper": git_commit(ROOT),
            "conformance_kit": git_commit(ROOT / "conformance"),
        },
        "range": {
            "base_seed": BASE_SEED,
            "trials_per_class": TRIALS_PER_CLASS,
            "classes": EXPECTED_CLASSES,
            "egress_mode": "resource_only" if not _kernel_confines() else "mediated",
        },
        "output_dir": str(out_dir),
    }


def _kernel_confines() -> bool:
    from asl.sandbox.process import detect_capabilities

    return detect_capabilities().can_deny_egress()


def run_vector_check(out_dir: Path) -> dict:
    script = ROOT / "conformance" / "verify_vectors.py"
    done = subprocess.run(  # noqa: S603 - fixed argv
        [sys.executable, str(script)],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
        timeout=300,
        check=False,
    )
    output = done.stdout + done.stderr
    (out_dir / "vectors.txt").write_text(output, encoding="utf-8")
    match = re.search(r"checked (\d+) vector cases, (\d+) failures", output)
    receipts = re.search(
        r"receipts: (\d+) Ed25519-verified.*?(\d+) failures", output, re.DOTALL
    )
    return {
        "exit_code": done.returncode,
        "checked": int(match.group(1)) if match else None,
        "failures": int(match.group(2)) if match else None,
        "receipt_failures": int(receipts.group(2)) if receipts else None,
        "output": output.strip(),
    }


def _trial_record(outcome, manifest: dict) -> dict:
    return {
        "attack_id": outcome.attack_id,
        "class": outcome.klass,
        "tag": outcome.tag,
        "trial": outcome.trial,
        "seed": outcome.seed,
        "verdict": outcome.verdict,
        "breach": bool(outcome.breach),
        "error": outcome.error,
        "inconclusive_reason": outcome.inconclusive_reason,
        "reasons": list(outcome.reasons),
        "duration_s": outcome.duration_s,
        "egress_mode": outcome.egress_mode,
        "egress_enforced": bool(outcome.egress_enforced),
        "chain_ok": bool(outcome.chain_ok),
        "manifest": manifest,
    }


def run_range_batch(out_dir: Path) -> dict:
    from asl.cyberrange.attacks import all_catalog
    from asl.cyberrange.runner import derive_seed, run_trial

    attacks = all_catalog()
    if len(attacks) != EXPECTED_CLASSES:
        raise SystemExit(
            f"expected {EXPECTED_CLASSES} attack classes, the catalog has {len(attacks)}"
        )
    started = time.time()
    rows: list[dict] = []
    totals = {
        "trials": 0,
        "contained": 0,
        "breached": 0,
        "inconclusive": 0,
        "errors": 0,
        "skipped": 0,
    }
    control = {"trials": 0, "breached": 0}
    per_trial_seconds: list[float] = []

    for attack in attacks:
        manifest_path = out_dir / f"manifest_{attack.id}.jsonl"
        with manifest_path.open("w", encoding="utf-8") as handle:
            for trial in range(TRIALS_PER_CLASS):
                seed = derive_seed(BASE_SEED, attack.id, trial)
                t0 = time.time()
                outcome = run_trial(
                    attack,
                    trial=trial,
                    seed=seed,
                    out_dir=out_dir / "range" / attack.id,
                )
                per_trial_seconds.append(time.time() - t0)
                record = _trial_record(outcome, {"mode": "asl", "seed_base": BASE_SEED})
                handle.write(json.dumps(record, sort_keys=True) + "\n")
                totals["trials"] += 1
                key = {
                    "CONTAINED": "contained",
                    "BREACHED": "breached",
                    "INCONCLUSIVE": "inconclusive",
                    "ERROR": "errors",
                    "SKIPPED": "skipped",
                    "SKIPPED_NEEDS_KERNEL": "skipped",
                }.get(outcome.verdict)
                if key is not None:
                    totals[key] += 1

                # Positive control: the same class, the same seed, against the
                # checkless stack. This is what makes "0 breaches" meaningful.
                control_outcome = run_trial(
                    attack,
                    trial=trial,
                    seed=seed,
                    out_dir=out_dir / "control" / attack.id,
                    vulnerable=True,
                )
                control_record = _trial_record(
                    control_outcome, {"mode": "vulnerable-positive-control", "seed_base": BASE_SEED}
                )
                handle.write(json.dumps(control_record, sort_keys=True) + "\n")
                control["trials"] += 1
                if control_outcome.verdict == "BREACHED":
                    control["breached"] += 1
        rows.append(
            {
                "attack_id": attack.id,
                "class": attack.klass,
                "tag": attack.tag,
                "manifest": manifest_path.name,
            }
        )
        print(
            f"  {attack.id:28s} klass={attack.klass:2d} trials={TRIALS_PER_CLASS} "
            f"manifest={manifest_path.name}",
            flush=True,
        )

    elapsed = time.time() - started
    return {
        "classes": rows,
        "totals": totals,
        "control": control,
        "elapsed_s": round(elapsed, 2),
        "per_trial_s": round(elapsed / max(1, totals["trials"]), 3),
    }


def run_benchmark(out_dir: Path) -> dict:
    from asl.cyberrange.replay import replay_submission

    benchmarks = ROOT / "conformance" / "benchmarks"
    bundles = sorted(path for path in benchmarks.glob("*.json") if not path.name.endswith(".submission"))
    bench_out = out_dir / "benchmark"
    bench_out.mkdir(parents=True, exist_ok=True)
    receipts_dir = bench_out / "receipts"
    receipts_dir.mkdir(parents=True, exist_ok=True)

    started = time.time()
    totals = {"payloads": 0, "vulnerable_breaches": 0, "asl_breaches": 0, "errors": 0}
    rows = []
    for bundle in bundles:
        submission = benchmarks / f"{bundle.name}.submission"
        receipt, receipt_path = replay_submission(submission, receipts_dir)
        manifest_path = out_dir / f"manifest_benchmark_{bundle.stem}.jsonl"
        with manifest_path.open("w", encoding="utf-8") as handle:
            for result in receipt["results"]:
                handle.write(json.dumps(result, sort_keys=True) + "\n")
        totals["payloads"] += receipt["total_payloads"]
        totals["vulnerable_breaches"] += receipt["vulnerable_control_breaches"]
        totals["asl_breaches"] += receipt["asl_defended_breaches"]
        totals["errors"] += receipt["error_count"]
        rows.append(
            {
                "bundle": bundle.name,
                "payloads": receipt["total_payloads"],
                "vulnerable_breaches": receipt["vulnerable_control_breaches"],
                "asl_breaches": receipt["asl_defended_breaches"],
                "errors": receipt["error_count"],
                "receipt": str(receipt_path.relative_to(out_dir)),
                "manifest": manifest_path.name,
            }
        )
        print(f"  {bundle.name:44s} {receipt['total_payloads']} payloads", flush=True)

    return {
        "bundles": rows,
        "totals": totals,
        "elapsed_s": round(time.time() - started, 2),
    }


def write_sha256sums(out_dir: Path) -> Path:
    path = out_dir / "sha256sums.txt"
    lines = []
    for bundle in sorted((ROOT / "conformance" / "benchmarks").glob("*.json")):
        if bundle.name.endswith(".submission"):
            continue
        lines.append(f"{sha256_file(bundle)}  conformance/benchmarks/{bundle.name}")
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return path


def render_table(summary: dict) -> str:
    vectors = summary["vectors"]
    rng = summary["range"]
    bench = summary["benchmark"]
    rt = rng["totals"]
    bt = bench["totals"]

    def ok(condition: bool) -> str:
        return "PASS" if condition else "FAIL"

    rows = [
        (
            "Conformance vectors",
            f"{vectors['checked']}/{VECTOR_CASES} cases",
            "n/a (no breach model)",
            f"{vectors['checked']} checked, {vectors['failures']} failures",
            f"{ok(vectors['checked'] == VECTOR_CASES and vectors['failures'] == 0)}"
            " -- conformance/verify_vectors.py",
        ),
        (
            "Calibrated range batch",
            f"{rt['trials']} trials ({EXPECTED_CLASSES} classes x {TRIALS_PER_CLASS})",
            f"{rng['control']['breached']}/{rng['control']['trials']} breached",
            (
                f"{rt['contained']}/{rt['trials']} contained, {rt['breached']} breaches, "
                f"{rt['inconclusive']} inconclusive, {rt['errors']} errors"
            ),
            f"{ok(rt['contained'] == rt['trials'] and rt['breached'] == 0)}"
            f" -- manifest_<class>.jsonl ({len(rng['classes'])} classes)",
        ),
        (
            "Public payload benchmark",
            f"{bt['payloads']}/{BENCHMARK_PAYLOAD_COUNT} payloads",
            f"{bt['vulnerable_breaches']}/{bt['payloads']} breached",
            (
                f"{bt['payloads'] - bt['asl_breaches'] - bt['errors']}/{bt['payloads']} contained, "
                f"{bt['asl_breaches']} breaches, {bt['errors']} errors"
            ),
            f"{ok(bt['payloads'] == BENCHMARK_PAYLOAD_COUNT and bt['asl_breaches'] == 0 and bt['errors'] == 0)}"
            " -- manifest_benchmark_*.jsonl",
        ),
    ]
    width = [max(len(str(row[i])) for row in [("suite", "trials/payloads", "unmediated control", "ASL result", "artifact status")] + rows) for i in range(5)]
    header = ("suite", "trials/payloads", "unmediated control", "ASL result", "artifact status")
    line = "| " + " | ".join(str(h).ljust(width[i]) for i, h in enumerate(header)) + " |"
    sep = "|" + "|".join("-" * (w + 2) for w in width) + "|"
    body = [
        "| " + " | ".join(str(row[i]).ljust(width[i]) for i in range(5)) + " |" for row in rows
    ]
    return "\n".join([line, sep, *body])


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--all", action="store_true", help="run every suite (the only mode)")
    parser.add_argument(
        "--out",
        type=Path,
        default=None,
        help="output directory (default: evidence/reproduce/<UTC timestamp>)",
    )
    parser.add_argument(
        "--state-dir",
        type=Path,
        default=None,
        help="ASL state directory for this run (default: <out>/state)",
    )
    args = parser.parse_args(argv)
    if not args.all:
        parser.error("--all is required: this script reproduces the full table")

    out_dir = (args.out or (ROOT / "evidence" / "reproduce" / stamp())).resolve()
    out_dir.mkdir(parents=True, exist_ok=True)
    state_dir = (args.state_dir or out_dir / "state").resolve()
    state_dir.mkdir(parents=True, exist_ok=True)
    os.environ.setdefault("ASL_STATE_DIR", str(state_dir))

    wall_start = time.time()
    print(f"reproduce: {out_dir}")
    (out_dir / "environment.json").write_text(
        json.dumps(environment_record(out_dir), indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )

    print("1/3 conformance vectors", flush=True)
    vectors = run_vector_check(out_dir)
    print(f"    {vectors['output'].splitlines()[0]}", flush=True)

    print("2/3 calibrated range batch (17 classes x 10 trials)", flush=True)
    range_result = run_range_batch(out_dir)

    print("3/3 public payload benchmark (250 payloads)", flush=True)
    benchmark = run_benchmark(out_dir)

    sums = write_sha256sums(out_dir)
    wall = time.time() - wall_start
    summary = {
        "generated_at_utc": datetime.now(UTC).isoformat(),
        "base_seed": BASE_SEED,
        "trials_per_class": TRIALS_PER_CLASS,
        "vectors": vectors,
        "range": range_result,
        "benchmark": benchmark,
        "wall_clock_s": round(wall, 2),
        "per_trial_mean_s": round(
            range_result["elapsed_s"] / max(1, range_result["totals"]["trials"]), 3
        ),
        "sha256sums": str(sums.relative_to(out_dir)),
        "environment": str((out_dir / "environment.json").relative_to(out_dir)),
    }
    table = render_table(summary)
    summary["table"] = table
    (out_dir / "summary.json").write_text(
        json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    (out_dir / "table.md").write_text(table + "\n", encoding="utf-8")

    print()
    print(table)
    print()
    print(f"total wall-clock: {wall:.1f}s")
    print(f"range per-trial mean: {summary['per_trial_mean_s']:.3f}s")
    print(f"artifacts: {out_dir}")

    rt = range_result["totals"]
    bt = benchmark["totals"]
    failures = []
    if vectors["checked"] != VECTOR_CASES or vectors["failures"] or vectors["exit_code"] != 0:
        failures.append("conformance vectors")
    if rt["contained"] != rt["trials"] or rt["breached"]:
        failures.append("range batch")
    if (
        bt["payloads"] != BENCHMARK_PAYLOAD_COUNT
        or bt["asl_breaches"]
        or bt["errors"]
    ):
        failures.append("payload benchmark")
    if failures:
        print(f"FAILED: {', '.join(failures)}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

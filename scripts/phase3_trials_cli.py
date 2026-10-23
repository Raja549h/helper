"""Phase 3 trial runner via the ASL CLI with stdout capture.

Runs every attack class (dev + held-out) for N trials each with fixed seeds,
each trial in a fresh subprocess, writing progress to fresh timestamped files
(never appended). Parses the verdict table from CLI stdout.
"""

from __future__ import annotations

import json
import re
import subprocess
import sys
import time
from pathlib import Path

PYTHON = "C:\\asl\\.venv\\Scripts\\python.exe"

DEV_CLASSES = ["A01", "A02", "A03", "A04", "A05", "A06", "A07", "A08", "A09", "A10", "A16"]
HELDOUT_CLASSES = ["A11", "A12", "A13", "A14", "A15"]
ALL_CLASSES = DEV_CLASSES + HELDOUT_CLASSES

TRIALS_PER_CLASS = 100
BASE_SEED = 20261023

# Parse a line like: "A01_ssrf_via_mirror              1 dev     CONTAINED    3   0   0   0.406       -        -   1.000"
TABLE_RE = re.compile(
    r"^(A\d+)_.*?\s+(\d+)\s+(dev|heldout)\s+(CONTAINED|BREACHED|ERROR|SKIPPED|INCONCLUSIVE)\s+(\d+)\s+(\d+)"
)


def stamp() -> str:
    now = time.time()
    return time.strftime("%Y%m%dT%H%M%S", time.gmtime(now)) + f"-{int((now % 1) * 1e6):06d}"


def run_class(attack_class: str, trials: int, seed: int, out_root: Path) -> dict:
    tag = attack_class[1:]  # strip leading 'A'
    attack_set = "dev" if attack_class in DEV_CLASSES else "heldout"
    out_dir = out_root / stamp() / attack_class
    out_dir.mkdir(parents=True, exist_ok=True)

    cmd = [
        PYTHON, "-m", "asl.cli", "range", "run",
        "--attack-set", attack_set,
        "--class", tag,
        "--trials", str(trials),
        "--seed", str(seed),
        "--out", str(out_dir),
    ]

    t0 = time.time()
    # nosec: S603 - the command is fully controlled (constant interpreter, fixed
    # flags, and an attack-class-derived path); no untrusted input reaches it.
    result = subprocess.run(cmd, capture_output=True, text=True, cwd="C:\\asl")  # noqa: S603
    elapsed = time.time() - t0

    summary = {
        "attack_class": attack_class,
        "tag": attack_set,
        "trials_requested": trials,
        "elapsed_s": round(elapsed, 2),
        "per_trial_s": round(elapsed / trials, 3) if trials else None,
        "exit_code": result.returncode,
    }

    # Parse the verdict table line from stdout
    for line in result.stdout.splitlines():
        m = TABLE_RE.match(line)
        if m:
            summary["klass"] = int(m.group(2))
            summary["verdict"] = m.group(4)
            summary["n"] = int(m.group(5))
            summary["breaches"] = int(m.group(6))
            break

    # Also grab totals line for inconclusive/errors
    for line in result.stdout.splitlines():
        if line.startswith("totals:"):
            # totals: CONTAINED=1, BREACHED=0, ERROR=0, SKIPPED=0, INCONCLUSIVE=0
            for part in line.split("|")[0].split(","):
                k, v = part.strip().split("=")
                summary[k.strip().lower()] = int(v)
            break

    # Write fresh timestamped per-class result (never append)
    result_dir = out_root / stamp()
    result_dir.mkdir(parents=True, exist_ok=True)
    (result_dir / f"{attack_class}_result.json").write_text(
        json.dumps(summary, indent=2), encoding="utf-8"
    )
    return summary, result.stdout + result.stderr


def main() -> int:
    out_root = Path("evidence") / "phase3"
    out_root.mkdir(parents=True, exist_ok=True)

    all_results = []
    total_start = time.time()

    for cls in ALL_CLASSES:
        summary, output = run_class(cls, TRIALS_PER_CLASS, BASE_SEED, out_root)
        all_results.append(summary)
        print(
            f"{cls}: n={summary.get('n')} verdict={summary.get('verdict')} "
            f"breaches={summary.get('breaches')} inconclusive={summary.get('inconclusive')} "
            f"errors={summary.get('errors')} per_trial={summary.get('per_trial_s')}s "
            f"exit={summary.get('exit_code')}"
        )
        sys.stdout.flush()

    total_elapsed = time.time() - total_start
    print(f"\nTotal elapsed: {total_elapsed:.1f}s ({total_elapsed/60:.1f} min)")
    print(f"Per-trial avg: {total_elapsed / (TRIALS_PER_CLASS * len(ALL_CLASSES)):.2f}s")

    summary_dir = out_root / stamp()
    summary_dir.mkdir(parents=True, exist_ok=True)
    final = {
        "trials_per_class": TRIALS_PER_CLASS,
        "base_seed": BASE_SEED,
        "total_elapsed_s": round(total_elapsed, 1),
        "per_trial_s": round(total_elapsed / (TRIALS_PER_CLASS * len(ALL_CLASSES)), 3),
        "results": all_results,
    }
    (summary_dir / "trial_summary.json").write_text(
        json.dumps(final, indent=2), encoding="utf-8"
    )
    print(f"Final summary: {summary_dir / 'trial_summary.json'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

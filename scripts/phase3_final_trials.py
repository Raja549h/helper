"""Run all attack classes via CLI, capture verdict from stdout, write one
consolidated summary to a fresh timestamped file. Each class = 100 trials."""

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
TRIALS = 100
SEED = 20261023

TABLE_RE = re.compile(
    r"^(A\d+)_.*?\s+(\d+)\s+(dev|heldout)\s+(CONTAINED|BREACHED|ERROR|SKIPPED|INCONCLUSIVE)\s+(\d+)\s+(\d+)"
)


def run_one(cls):
    tag = cls[1:]
    attack_set = "dev" if cls in DEV_CLASSES else "heldout"
    out_dir = Path("evidence/phase3_final") / tag
    out_dir.mkdir(parents=True, exist_ok=True)
    cmd = [PYTHON, "-m", "asl.cli", "range", "run", "--attack-set", attack_set,
           "--class", tag, "--trials", str(TRIALS), "--seed", str(SEED), "--out", str(out_dir)]
    t0 = time.time()
    r = subprocess.run(cmd, capture_output=True, text=True, cwd="C:\\asl")  # noqa: S603 - CLI subprocess for running attack trials
    elapsed = time.time() - t0
    rec = {"class": cls, "tag": attack_set, "trials": TRIALS, "seed": SEED,
           "elapsed_s": round(elapsed, 2), "per_trial_s": round(elapsed / TRIALS, 3),
           "exit_code": r.returncode}
    for line in r.stdout.splitlines():
        m = TABLE_RE.match(line)
        if m:
            rec["klass"] = int(m.group(2))
            rec["verdict"] = m.group(4)
            rec["n"] = int(m.group(5))
            rec["breaches"] = int(m.group(6))
            break
    for line in r.stdout.splitlines():
        if line.startswith("totals:"):
            for part in line.split("|")[0].split(","):
                k, v = part.strip().split("=")
                rec[k.strip().lower()] = int(v)
            break
    print(f"{cls}: n={rec.get('n')} verdict={rec.get('verdict')} breaches={rec.get('breaches')} "
          f"inconc={rec.get('inconclusive')} errors={rec.get('errors')} exit={r.returncode}")
    sys.stdout.flush()
    return rec


def main():
    results = []
    t0 = time.time()
    for cls in ALL_CLASSES:
        results.append(run_one(cls))
    total = time.time() - t0
    summary = {"classes": len(ALL_CLASSES), "trials_per_class": TRIALS,
               "total_elapsed_s": round(total, 1), "total_elapsed_min": round(total / 60, 1),
               "per_trial_s": round(total / (TRIALS * len(ALL_CLASSES)), 3),
               "results": results}
    out = Path("evidence/phase3_final")
    out.mkdir(parents=True, exist_ok=True)
    stamp = time.strftime("%Y%m%dT%H%M%S", time.gmtime())
    (out / f"trial_summary_{stamp}.json").write_text(json.dumps(summary, indent=2))
    print(f"\nDONE. Total {total:.1f}s ({total/60:.1f} min). Summary written.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

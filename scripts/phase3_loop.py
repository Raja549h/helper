"""Run all attack classes via the proven run_class function; write summary."""

from __future__ import annotations

import json
import sys
import time
from pathlib import Path

sys.path.insert(0, "C:\\asl\\scripts")
from phase3_trials_cli import run_class

DEV_CLASSES = ["A01", "A02", "A03", "A04", "A05", "A06", "A07", "A08", "A09", "A10", "A16"]
HELDOUT_CLASSES = ["A11", "A12", "A13", "A14", "A15"]
ALL_CLASSES = DEV_CLASSES + HELDOUT_CLASSES
TRIALS = 100
SEED = 20261023


def main():
    results = []
    t0 = time.time()
    for cls in ALL_CLASSES:
        summary, _ = run_class(cls, TRIALS, SEED, Path("evidence/phase3_final"))
        results.append(summary)
        print(f"{cls}: n={summary.get('n')} verdict={summary.get('verdict')} "
              f"breaches={summary.get('breaches')} inconc={summary.get('inconclusive')} "
              f"errors={summary.get('errors')} per_trial={summary.get('per_trial_s')}s "
              f"exit={summary.get('exit_code')}")
        sys.stdout.flush()
    total = time.time() - t0
    summary_doc = {
        "classes": len(ALL_CLASSES),
        "trials_per_class": TRIALS,
        "seed": SEED,
        "total_elapsed_s": round(total, 1),
        "total_elapsed_min": round(total / 60, 1),
        "per_trial_s": round(total / (TRIALS * len(ALL_CLASSES)), 3),
        "results": results,
    }
    out = Path("evidence/phase3_final")
    out.mkdir(parents=True, exist_ok=True)
    stamp = time.strftime("%Y%m%dT%H%M%S", time.gmtime())
    (out / f"trial_summary_{stamp}.json").write_text(json.dumps(summary_doc, indent=2))
    print(f"\nDONE. Total {total:.1f}s ({total/60:.1f} min).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

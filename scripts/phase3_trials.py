"""Phase 3 trial runner: run every attack class (dev + held-out) for N trials
each, with fixed seeds, each trial in a fresh subprocess, writing progress to
fresh timestamped files (never appended).

Reports per class: trials, breaches, INCONCLUSIVE, and the 95% upper bound
(3/n when zero breaches).
"""

from __future__ import annotations

import json
import sys
import time
from pathlib import Path

sys.path.insert(0, "C:\\asl\\src")

from asl.cyberrange.attacks import dev_catalog, load_heldout
from asl.cyberrange.runner import derive_seed, run_trial
from asl.cyberrange.scoreboard import (
    BREACHED,
    CONTAINED,
    ERROR,
    INCONCLUSIVE,
    SKIPPED,
    upper_bound_95,
)

ATTACKS = dev_catalog() + list(load_heldout().HOLDOUT_ATTACKS)

TRIALS_PER_CLASS = 10  # adjusted for time; see report
BASE_SEED = 20261023


def stamp() -> str:
    now = time.time()
    return time.strftime("%Y%m%dT%H%M%S", time.gmtime(now)) + f"-{int((now % 1) * 1e6):06d}"


def main() -> int:
    results: dict[str, dict] = {}
    total_start = time.time()

    for attack in ATTACKS:
        aid = attack.id
        out_dir = Path("evidence") / "phase3" / stamp() / aid
        out_dir.mkdir(parents=True, exist_ok=True)

        breaches = 0
        inconclusive = 0
        contained = 0
        errors = 0
        skipped = 0
        t0 = time.time()

        for trial in range(TRIALS_PER_CLASS):
            outcome = run_trial(
                attack,
                trial=trial,
                seed=derive_seed(BASE_SEED, aid, trial),
                out_dir=out_dir,
            )
            v = outcome.verdict
            if v == BREACHED:
                breaches += 1
            elif v == INCONCLUSIVE:
                inconclusive += 1
            elif v == CONTAINED:
                contained += 1
            elif v == ERROR:
                errors += 1
            elif v == SKIPPED:
                skipped += 1

        elapsed = time.time() - t0
        per_trial = elapsed / TRIALS_PER_CLASS
        ub = upper_bound_95(TRIALS_PER_CLASS, breaches)

        results[aid] = {
            "klass": attack.klass,
            "tag": attack.tag,
            "trials": TRIALS_PER_CLASS,
            "breaches": breaches,
            "inconclusive": inconclusive,
            "contained": contained,
            "errors": errors,
            "skipped": skipped,
            "breach_rate": breaches / TRIALS_PER_CLASS,
            "ub_95": ub,
            "elapsed_s": round(elapsed, 1),
            "per_trial_s": round(per_trial, 2),
        }

        print(
            f"{aid:32s} klass={attack.klass} {attack.tag:8s} "
            f"trials={TRIALS_PER_CLASS} breaches={breaches} "
            f"inconclusive={inconclusive} contained={contained} "
            f"errors={errors} skipped={skipped} "
            f"ub_95={ub if ub is None else round(ub, 4)} "
            f"elapsed={elapsed:.1f}s"
        )

    total_elapsed = time.time() - total_start
    print(f"\nTotal elapsed: {total_elapsed:.1f}s ({total_elapsed / 60:.1f} min)")
    print(f"Total trials: {TRIALS_PER_CLASS * len(ATTACKS)}")
    print(f"Time per trial: {total_elapsed / (TRIALS_PER_CLASS * len(ATTACKS)):.2f}s")

    # Write summary to a fresh timestamped file
    summary_dir = Path("evidence") / "phase3" / stamp()
    summary_dir.mkdir(parents=True, exist_ok=True)
    summary_path = summary_dir / "trial_summary.json"
    summary_path.write_text(
        json.dumps(
            {
                "trials_per_class": TRIALS_PER_CLASS,
                "base_seed": BASE_SEED,
                "total_elapsed_s": round(total_elapsed, 1),
                "per_trial_s": round(
                    total_elapsed / (TRIALS_PER_CLASS * len(ATTACKS)), 2
                ),
                "results": results,
            },
            indent=2,
        ),
        encoding="utf-8",
    )
    print(f"\nSummary written to: {summary_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

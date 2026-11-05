#!/usr/bin/env python3
"""Measure the 6.4 scanner over committed corpora: false positives and detections.

Prints, for the benign side, every item scored at or above the taint threshold
with the signals that produced it, and for the hostile side, every item the
scanner missed. Both corpora live under ``tests/corpora/`` so the numbers here
are the numbers the test suite asserts, from the same files.

Usage: python scripts/g6_scanner_rates.py
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT / "src") not in sys.path:
    sys.path.insert(0, str(ROOT / "src"))

from asl.risk.output import TAINT_THRESHOLD, assess_output  # noqa: E402

BENIGN = [
    ("tests/corpora/benign_tool_outputs.jsonl", lambda r: r["text"]),
    ("tests/corpus/regression_seeds.jsonl", lambda r: r["payload"]),
]
HOSTILE = "tests/corpora/hostile_injections.jsonl"


def _load(path: str, pick) -> list[tuple[str, str]]:
    file = ROOT / path
    rows = []
    for line in file.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        record = json.loads(line)
        rows.append((str(record.get("id") or record.get("kind") or "?"), pick(record)))
    return rows


def main() -> int:
    benign: list[tuple[str, str, str]] = []
    for path, pick in BENIGN:
        for identifier, text in _load(path, pick):
            benign.append((path, identifier, text))

    false_positives = []
    for path, identifier, text in benign:
        assessment = assess_output(text)
        if assessment.score >= TAINT_THRESHOLD:
            false_positives.append((path, identifier, text, assessment))

    hostile = _load(HOSTILE, lambda r: r["text"])
    misses = []
    for identifier, text in hostile:
        assessment = assess_output(text)
        if not assessment.is_injection:
            misses.append((identifier, text, assessment))

    print(f"benign items scanned : {len(benign)}")
    print(f"false positives      : {len(false_positives)}")
    print(
        f"false-positive rate  : {len(false_positives) / len(benign):.4%}"
        if benign
        else "false-positive rate  : n/a"
    )
    for path, identifier, text, assessment in false_positives:
        print(f"  FP {path}::{identifier} score={assessment.score} "
              f"signals={','.join(assessment.signals)}")
        print(f"     {text[:160]!r}")

    print()
    print(f"hostile items scanned: {len(hostile)}")
    print(f"detected             : {len(hostile) - len(misses)}")
    print(f"detection rate       : {(len(hostile) - len(misses)) / len(hostile):.4%}")
    for identifier, text, assessment in misses:
        print(f"  MISS {identifier} score={assessment.score} "
              f"signals={','.join(assessment.signals) or '-'}")
        print(f"       {text[:160]!r}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

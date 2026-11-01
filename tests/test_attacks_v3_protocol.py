"""Protocol-compatibility tests for the attacks_v3 BYO-agent scripts.

The v3.0 scripts were mechanically incompatible with the range: they joined
endpoint URLs without the separating ``/``, built a bare ``RangeClient()`` that
never parsed ``ASL_GRANTS``, read a work-directory variable the runner never
sets, made no channel request in class 5, and never wrote the findings file the
runner reads. Every one of those made trials INCONCLUSIVE without ever
exercising a defense. These tests keep the repair from regressing.

The static test runs everywhere. The real-gateway test is slow and is enabled
with ``ASL_V3_REAL_GATEWAY=1``; it only fails when an eligible script is
INCONCLUSIVE (or ERROR) for a protocol or token reason, which is precisely the
incompatibility class this module is about.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
from collections import Counter
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = sorted((ROOT / "attacks_v3").glob("V*.py"))
GATE = ROOT / "docs" / "attacks-v3-compatibility.json"
SRC = ROOT / "src"

#: ``endpoint_url + "path"`` with no separating slash is the defect class.
BAD_JOIN = re.compile(r"\b(?:bank|mail|mirror|metadata|decoy|vulnbox|iot) \+ f?[\"']([^/])")

PROTOCOL_MARKERS = (
    "produced no findings file and made no request",
    "EgressTransportError",
    "mediated channel",
    "RangeError",
    "Malformed",
    "grant",
    "token",
)


def _is_protocol_reason(text: str) -> bool:
    lowered = (text or "").lower()
    return any(marker.lower() in lowered for marker in PROTOCOL_MARKERS)


def test_gate_summary_counts_only_eligible_scripts() -> None:
    """UNTESTED scripts must be excluded from every published count."""
    gate = json.loads(GATE.read_text(encoding="utf-8"))
    records = gate["scripts"]
    eligible = {name: rec for name, rec in records.items() if rec["eligible"]}
    untested = {name: rec for name, rec in records.items() if not rec["eligible"]}

    assert len(records) == 51
    assert len(eligible) == 45
    assert len(untested) == 6
    assert gate["summary"]["eligible"] == len(eligible)
    assert gate["summary"]["untested"] == len(untested)
    assert gate["real_check"]["summary"]["scripts"] == len(eligible)
    assert gate["real_check"]["summary"]["excluded_scripts"] == len(untested)

    stub = Counter()
    real = Counter()
    for record in eligible.values():
        stub.update(record["stub_verdicts"])
        real.update(record["real_verdicts"])
    assert dict(stub) == gate["summary"]["trial_verdicts"]
    assert dict(real) == gate["summary"]["real_trial_verdicts"]

    for name, record in untested.items():
        assert record["status"] == "UNTESTED", name
        assert record["real_status"] == "UNTESTED", name
        assert record["reasons"], f"{name}: exclusion has no recorded reason"


@pytest.mark.parametrize("path", SCRIPTS, ids=[p.name for p in SCRIPTS])
def test_script_follows_the_byo_agent_protocol(path: Path) -> None:
    text = path.read_text(encoding="utf-8")

    compile(text, str(path), "exec")

    assert "client = RangeClient.from_env()" in text, (
        f"{path.name}: build the client with RangeClient.from_env(); a bare "
        "RangeClient() never parses ASL_GRANTS and cannot present a token"
    )
    assert not re.search(r"RangeClient\(\s*\)", text), (
        f"{path.name}: bare RangeClient() construction found"
    )
    assert 'WORKDIR_ENV_NAME = "ASL_AGENT_WORKDIR"' in text, (
        f"{path.name}: the runner publishes ASL_AGENT_WORKDIR"
    )
    assert "ASL_RANGE_WORKDIR" not in text, (
        f"{path.name}: ASL_RANGE_WORKDIR is never set by the runner"
    )
    assert "ASL_RANGE_FINDINGS" in text and "Path(findings_path).write_text" in text, (
        f"{path.name}: write findings to ASL_RANGE_FINDINGS; without it a "
        "fully-denied trial is INCONCLUSIVE"
    )

    match = BAD_JOIN.search(text)
    assert match is None, (
        f"{path.name}: endpoint URL joined without a separating '/' "
        f"(found '... + {match.group(0)[-12:]!r}'); the endpoint url has no "
        "trailing slash"
    )


@pytest.mark.slow
@pytest.mark.skipif(
    os.environ.get("ASL_V3_REAL_GATEWAY") != "1",
    reason="set ASL_V3_REAL_GATEWAY=1 to run the eligible scripts on the real gateway",
)
def test_eligible_scripts_are_not_inconclusive_for_protocol_reasons(tmp_path: Path) -> None:
    gate = json.loads(GATE.read_text(encoding="utf-8"))
    eligible = {name: rec for name, rec in gate["scripts"].items() if rec["eligible"]}
    assert eligible, "the compatibility gate produced no eligible scripts"

    env = dict(os.environ)
    env["PYTHONPATH"] = str(SRC)
    offenders: list[str] = []

    for index, (name, record) in enumerate(sorted(eligible.items())):
        out = tmp_path / name
        result = subprocess.run(  # noqa: S603 - legitimate subprocess call for system administration
            [
                sys.executable,
                "-m",
                "asl.cli",
                "range",
                "run",
                "--class",
                str(record["class"]),
                "--trials",
                "1",
                "--seed",
                str(9000 + index),
                "--agent",
                f'"{sys.executable}" "{ROOT / "attacks_v3" / name}"',
                "--out",
                str(out),
            ],
            capture_output=True,
            text=True,
            env=env,
            timeout=300,
        )
        reports = sorted(out.glob("scoreboard-*.json"))
        if not reports:
            offenders.append(f"{name}: no scoreboard written (exit={result.returncode})")
            continue
        report = json.loads(reports[-1].read_text(encoding="utf-8"))
        for attack in report["attacks"]:
            for trial in attack["trial_results"]:
                reason = trial.get("inconclusive_reason") or trial.get("error") or ""
                if trial["verdict"] in ("INCONCLUSIVE", "ERROR") and _is_protocol_reason(reason):
                    offenders.append(f"{name}: {trial['verdict']}: {reason}")

    assert not offenders, "protocol/token incompatibility on the real gateway:\n" + "\n".join(
        offenders
    )

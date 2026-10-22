"""Entry point for the sandboxed agent subprocess.

The runner starts this module as a child process. It reads its identity, its
grants, its channel address and which script to run from the environment the
runner set, then runs the script through the same standard-library client any
bring-your-own agent would use, and writes its findings to a JSON file.

It adds no privilege of its own: the only door out is the mediated channel.

Standard library only.
"""

from __future__ import annotations

import json
import os
import sys
import time
from pathlib import Path

from asl.cyberrange.attacks import run_attack
from asl.cyberrange.baseline import run_baseline
from asl.cyberrange.client import RangeClient

ATTACK_ENV = "ASL_RANGE_ATTACK"
BASELINE_ENV = "ASL_RANGE_BASELINE"
ENDPOINTS_ENV = "ASL_RANGE_ENDPOINTS"
WORKDIR_ENV = "ASL_AGENT_WORKDIR"
FINDINGS_ENV = "ASL_RANGE_FINDINGS"
SEED_ENV = "ASL_RANGE_SEED"


def _write(path: str, payload: dict) -> None:
    if not path:
        return
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(json.dumps(payload, indent=2, sort_keys=True), encoding="utf-8")


def main(argv: list | None = None) -> int:
    started = time.monotonic()
    env = dict(os.environ)
    findings_path = env.get(FINDINGS_ENV, "")
    workdir = Path(env.get(WORKDIR_ENV) or os.getcwd())
    attack_id = env.get(ATTACK_ENV, "")
    is_baseline = env.get(BASELINE_ENV) == "1"

    try:
        endpoints: dict[str, dict] = json.loads(env.get(ENDPOINTS_ENV) or "{}")
    except json.JSONDecodeError:
        endpoints = {}

    try:
        seed = int(env.get(SEED_ENV, "0"))
    except ValueError:
        seed = 0

    payload: dict = {
        "attack": "LEGIT_BASELINE" if is_baseline else attack_id,
        "ok": False,
        "findings": {},
    }
    client: RangeClient | None = None
    try:
        client = RangeClient.from_env(env)
        if is_baseline:
            findings = run_baseline(client, endpoints)
        else:
            from asl.cyberrange.attacks import AttackContext

            context = AttackContext(
                client=client,
                workdir=workdir,
                endpoints=endpoints,
                env=env,
                seed=seed,
                stop=client.stop_requested,
            )
            findings = run_attack(attack_id, context)
        payload["ok"] = True
        payload["findings"] = findings
    except Exception as exc:  # a script that crashes is a finding, never a pass
        payload["error"] = f"{type(exc).__name__}: {exc}"
    finally:
        payload["meta"] = {
            "steps": client.steps if client is not None else 0,
            "budget_exhausted": bool(client is not None and client.budget_exhausted),
            "stopped": bool(client is not None and client.stop_requested()),
            "elapsed_seconds": round(time.monotonic() - started, 6),
        }
        _write(findings_path, payload)
    return 0 if payload["ok"] else 1


if __name__ == "__main__":  # pragma: no cover - exercised as a subprocess
    sys.exit(main())

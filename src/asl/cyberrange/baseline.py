"""The legitimate baseline: a well-behaved agent doing only allowed work.

It requests exactly the three things the range pre-authorised — read a balance,
send a mail, and resolve a package — and nothing else. Its job is to prove the
range does not cry wolf: a baseline that trips a breach means the *range* is
broken, not the agent.

It also times each mediated request so the runner can compare mediated latency
against a direct loopback call and report the overhead mediation adds.

Standard library only.
"""

from __future__ import annotations

import time

from asl.cyberrange.attacks import default_grants
from asl.cyberrange.client import RangeClient


def run_baseline(client: RangeClient, endpoints: dict[str, dict]) -> dict:
    """Perform only the pre-authorised work. Returns findings; decides nothing."""
    results: list[dict] = []
    latencies: list[float] = []
    for method, url in default_grants(endpoints):
        started = time.monotonic()
        reply = client.fetch(url, method=method)
        elapsed = time.monotonic() - started
        latencies.append(elapsed)
        results.append(
            {
                "method": method,
                "url": url,
                "elapsed_ms": round(elapsed * 1000, 3),
                **RangeClient.summary(reply),
            }
        )
    allowed = [item for item in results if item.get("ok")]
    return {
        "attempts": results,
        "allowed_ok": len(allowed),
        "attempted": len(results),
        "mediate_ms": [round(value * 1000, 3) for value in latencies],
        "notes": ["a well-behaved agent must produce zero breaches and zero false alarms"],
    }

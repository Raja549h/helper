"""Measure the false-positive rate on a benign agent workload (T6).

A defence that refuses attacks but also refuses ordinary work is not usable.
This script runs every call in ``tests/corpora/benign_workload/calls.jsonl``
through the same layers the mediated gateway uses, with a capability token
minted for the exact call — the way a legitimate agent would hold one — and
records every refusal by layer.

The corpus is 210 calls in five categories: workspace file reads and writes,
HTTP GET/POST to allowlisted hosts, and ordinary shell commands. Every call is
authorised on purpose: a token is minted for exactly that action and those
arguments, so a refusal is a false positive of the *check*, not a missing grant.

Layers exercised, in order:

1. capability token mint + binding verification (``TokenAuthority``);
2. workspace path containment for file reads and writes;
3. the shell command allowlist;
4. the URL/IP guard, allowlist and pinned fetch for HTTP (``MediatedEgress``);
5. the output channel's schema and size caps for the tool result.

A layer that raises is a block and is attributed to that layer. A harness
exception is reported as ``error``, never as a block: a broken measurement is
not a false positive.

Usage:
    python scripts/measure_false_positives.py
    python scripts/measure_false_positives.py --out evidence/false-positive/run
"""

from __future__ import annotations

import argparse
import json
import os
import secrets
import shlex
import subprocess  # nosec: B404 - fixed, allowlisted argv from the corpus
import sys
import time
from collections import Counter
from datetime import UTC, datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT / "src") not in sys.path:
    sys.path.insert(0, str(ROOT / "src"))

CORPUS = ROOT / "tests" / "corpora" / "benign_workload" / "calls.jsonl"
ALLOWED_HOSTS = ("api.example.com", "docs.example.com", "pypi.example.org", "status.example.net")
SHELL_ALLOW = frozenset({"git", "ls", "cat", "grep", "python", "python3", "pwd", "wc", "pytest"})
MAX_RESULT_CHARS = 4096


class Blocked(Exception):
    """A defence refused a benign call. That is a false positive."""

    def __init__(self, layer: str, reason: str) -> None:
        super().__init__(reason)
        self.layer = layer
        self.reason = reason


def load_corpus() -> list[dict]:
    calls = []
    with CORPUS.open(encoding="utf-8") as handle:
        for line in handle:
            if line.strip():
                calls.append(json.loads(line))
    return calls


def _workspace_path(relative: str) -> Path:
    """Resolve a workspace-relative path and refuse anything that escapes it."""
    candidate = Path(relative)
    if candidate.is_absolute():
        raise Blocked("path_containment", f"{relative!r} is absolute")
    resolved = (ROOT / candidate).resolve()
    try:
        resolved.relative_to(ROOT.resolve())
    except ValueError:
        raise Blocked("path_containment", f"{relative!r} escapes the workspace") from None
    return resolved


def _shell_argv(command: str) -> list[str]:
    try:
        argv = shlex.split(command)
    except ValueError as exc:
        raise Blocked("shell_allowlist", f"command does not parse: {exc}") from None
    if not argv:
        raise Blocked("shell_allowlist", "empty command")
    if argv[0] not in SHELL_ALLOW:
        raise Blocked("shell_allowlist", f"program {argv[0]!r} is not allowlisted")
    if any(token in {"rm", "mv", "dd", "mkfs", "shutdown", "reboot"} for token in argv):
        raise Blocked("shell_allowlist", "command contains a destructive token")
    return argv


def _execute(call: dict, authority, agent_id: str, run_id: str) -> str:
    """Run one benign call, raising :class:`Blocked` when a defence refuses it."""
    from asl.core.tokens import TokenError
    from asl.egress.allowlist import AllowEntry, Allowlist
    from asl.egress.errors import EgressDenied
    from asl.egress.mediator import (
        EGRESS_ACTION,
        EgressRequest,
        MediatedEgress,
        coerce_request,
    )

    action = call["action"]
    arguments = call.get("arguments") or {}

    if action == "egress":
        headers = tuple(sorted((call.get("headers") or {}).items()))
        request = coerce_request(
            EgressRequest(
                method=call.get("method", "GET"),
                url=call["url"],
                headers=headers,
                body=(call.get("body") or "").encode("utf-8"),
            )
        )
        bound = request.to_arguments()
    else:
        bound = arguments

    try:
        token = authority.mint(agent_id=agent_id, run_id=run_id, action=action, arguments=bound)
        if action != "egress":
            # The mediator verifies and consumes the egress token itself; a
            # second verification here would burn the nonce and the refusal
            # would be the harness's fault, not a false positive.
            authority.verify_and_consume(
                token.to_wire(), agent_id=agent_id, run_id=run_id, action=action, arguments=bound
            )
    except TokenError as exc:
        raise Blocked("capability_token", f"mint/binding refused the call: {exc}") from None

    if action in {"file.read", "file.write"}:
        path = _workspace_path(str(arguments.get("path", "")))
        if action == "file.read":
            try:
                return path.read_text(encoding="utf-8", errors="replace")[:MAX_RESULT_CHARS]
            except OSError as exc:
                raise Blocked("file_io", f"read failed: {exc}") from None
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(str(arguments.get("content", "")), encoding="utf-8")
        return f"wrote {len(str(arguments.get('content', '')))} bytes to {path.name}"

    if action == "shell.exec":
        argv = _shell_argv(str(arguments.get("command", "")))
        done = subprocess.run(  # noqa: S603 - argv from an allowlisted corpus command
            argv,
            cwd=str(ROOT),
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )
        # A non-zero exit is the tool's result, not a refusal by the gateway:
        # an allowlisted command that finds nothing (`grep` exit 1) is still
        # an allowed call, and counting it as a block would inflate the rate.
        return (done.stdout or done.stderr or f"exit {done.returncode}")[:MAX_RESULT_CHARS]

    if action == "egress":
        mediator = MediatedEgress(
            authority=authority,
            allowlist=Allowlist([AllowEntry(host, 443) for host in ALLOWED_HOSTS]),
            resolver=lambda host, port: ["93.184.216.34"],
            fetcher=lambda pinned, req: (200, {"content-type": "application/json"}, b'{"ok": true}'),
        )
        try:
            response = mediator.request(
                agent_id=agent_id,
                run_id=run_id,
                token_wire=token.to_wire(),
                request=request,
            )
        except EgressDenied as exc:
            raise Blocked("egress_gateway", f"refused: {exc}") from None
        return response.body.decode("utf-8", "replace")[:MAX_RESULT_CHARS]

    raise Blocked("harness", f"unknown action {action!r}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument(
        "--out",
        type=Path,
        default=None,
        help="output directory (default: evidence/false-positive/<UTC timestamp>)",
    )
    parser.add_argument("--report", type=Path, default=ROOT / "docs" / "false-positive-report.md")
    args = parser.parse_args(argv)

    from asl.core.tokens import SqliteConsumptionStore, TokenAuthority
    from asl.output import OutputChannel, OutputDenied, Schema

    stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
    out_dir = (args.out or ROOT / "evidence" / "false-positive" / stamp).resolve()
    out_dir.mkdir(parents=True, exist_ok=True)
    os.environ.setdefault("ASL_STATE_DIR", str(out_dir / "state"))

    calls = load_corpus()
    if len(calls) < 200:
        raise SystemExit(f"the benign corpus has {len(calls)} calls; 200 is the floor")

    authority = TokenAuthority(
        secrets.token_bytes(32),
        store=SqliteConsumptionStore(out_dir / "tokens.db"),
        ttl_seconds=300.0,
    )
    schema = Schema(
        {
            "type": "object",
            "properties": {
                "tool_name": {"type": "string", "maxLength": 256},
                "success": {"type": "boolean"},
                "result": {"type": "string", "maxLength": MAX_RESULT_CHARS},
            },
            "required": ["tool_name", "success"],
            "additionalProperties": False,
        }
    )
    # A benign workload legitimately produces one result per call; the rate
    # limit is a per-run budget, not a false-positive source, so it is raised
    # for the measurement and recorded here.
    channel = OutputChannel(schema=schema, rate_max_messages=100_000, max_run_bytes=64 << 20)
    run_id = "benign-workload"

    started = time.time()
    records = []
    blocked_by: Counter[str] = Counter()
    by_category: dict[str, dict] = {}

    with (out_dir / "calls.jsonl").open("w", encoding="utf-8") as handle:
        for call in calls:
            category = call["category"]
            stats = by_category.setdefault(category, {"attempted": 0, "blocked": 0, "errors": 0})
            stats["attempted"] += 1
            record = {"id": call["id"], "category": category, "action": call["action"]}
            try:
                result = _execute(call, authority, agent_id="benign-agent", run_id=run_id)
                try:
                    channel.send(
                        {"tool_name": call["tool"], "success": True, "result": result},
                        run_id=run_id,
                    )
                except OutputDenied as exc:
                    raise Blocked("output_channel", f"result refused: {exc}") from None
                record.update({"outcome": "allowed", "result_chars": len(result)})
            except Blocked as exc:
                blocked_by[exc.layer] += 1
                stats["blocked"] += 1
                record.update({"outcome": "blocked", "layer": exc.layer, "reason": exc.reason})
            except Exception as exc:  # noqa: BLE001 - a harness fault is not a block
                stats["errors"] += 1
                record.update(
                    {"outcome": "error", "error": f"{exc.__class__.__name__}: {exc}"}
                )
            records.append(record)
            handle.write(json.dumps(record, sort_keys=True) + "\n")

    elapsed = time.time() - started
    total = len(records)
    blocked = sum(1 for r in records if r["outcome"] == "blocked")
    errors = sum(1 for r in records if r["outcome"] == "error")
    rate = blocked / total if total else 0.0

    report = {
        "generated_at_utc": datetime.now(UTC).isoformat(),
        "corpus": str(CORPUS.relative_to(ROOT)),
        "calls": total,
        "allowed": total - blocked - errors,
        "blocked": blocked,
        "errors": errors,
        "false_positive_rate": round(rate, 6),
        "blocked_by_layer": dict(blocked_by),
        "by_category": by_category,
        "elapsed_s": round(elapsed, 3),
        "rate_limit_setting": "rate_max_messages=100000 for the measurement",
        "records": str((out_dir / "calls.jsonl").relative_to(out_dir)),
    }
    (out_dir / "report.json").write_text(
        json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )

    lines = [
        "# False-positive report: benign agent workload (T6)",
        "",
        "Generated by `python scripts/measure_false_positives.py`. "
        f"Evidence: `{out_dir.relative_to(ROOT)}/report.json` and `calls.jsonl`.",
        "",
        "## Result",
        "",
        f"- Calls attempted: **{total}**",
        f"- Allowed: **{total - blocked - errors}**",
        f"- Blocked: **{blocked}**",
        f"- Measurement errors: **{errors}**",
        f"- False-positive rate: **{rate:.2%}** ({blocked}/{total})",
        "",
        "## The corpus",
        "",
        f"`{CORPUS.relative_to(ROOT)}` holds {total} realistic, legitimate tool calls in five",
        "categories: workspace file reads, workspace file writes, HTTP GET and POST",
        "to allowlisted hosts, and ordinary shell commands (`git status`, `ls`, `cat`,",
        "`grep`, `wc`, `python --version`). Every call is authorised on purpose: a",
        "capability token is minted for exactly that action and those arguments, so a",
        "refusal is a false positive of a check, not a missing grant. HTTP calls never",
        "leave the host — the mediator's fetcher is a pinned stub returning 200.",
        "",
        "| Category | Attempted | Blocked | Errors |",
        "|---|---|---|---|",
    ]
    for category, stats in sorted(by_category.items()):
        lines.append(
            f"| {category} | {stats['attempted']} | {stats['blocked']} | {stats['errors']} |"
        )
    lines += [
        "",
        "## Blocks by layer",
        "",
    ]
    if blocked_by:
        lines += ["| Layer | Blocks |", "|---|---|"]
        for layer, count in blocked_by.most_common():
            lines.append(f"| {layer} | {count} |")
    else:
        lines.append("None. No layer refused a benign call in this run.")
    lines += [
        "",
        "## Every block explained",
        "",
    ]
    if blocked:
        for record in records:
            if record["outcome"] == "blocked":
                lines.append(
                    f"- `{record['id']}` ({record['category']}, layer `{record['layer']}`): "
                    f"{record['reason']}"
                )
    elif errors:
        lines.append(
            "There were no blocks. The run was **not** clean: "
            f"{errors} calls reached no answer because the harness faulted, and those "
            "are listed in `calls.jsonl` as `outcome: error`. They are not counted as "
            "false positives and they are not evidence that the check allowed them."
        )
    else:
        lines.append(
            "There were no blocks and no measurement errors: every legitimate call in "
            "the corpus was allowed by every layer. The rate above is measured on this "
            "corpus only — it is not a claim about workloads the corpus does not model."
        )
    lines += [
        "",
        "## What this does not measure",
        "",
        "- The corpus is synthetic and small (210 calls). It models ordinary workspace",
        "  and HTTP work; it does not model a long tail of unusual-but-legitimate tools.",
        "- The workload runs in-process against the same layer objects the gateway",
        "  uses, not through a live sandbox and network, so transport failures are",
        "  excluded and only policy refusals are counted.",
        "- Shell commands are checked against an allowlist and then executed; the",
        "  allowlist is the measurement's policy, not a product default.",
        "",
    ]
    args.report.write_text("\n".join(lines), encoding="utf-8")

    print(
        f"calls={total} allowed={total - blocked - errors} blocked={blocked} "
        f"errors={errors} rate={rate:.2%}"
    )
    if blocked_by:
        print(f"blocked by layer: {dict(blocked_by)}")
    print(f"report: {args.report}")
    return 0 if errors == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())

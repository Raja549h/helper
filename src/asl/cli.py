"""
CLI entry point for ASL using Click.
Provides commands for administration, approvals, and emergency controls.
"""

import contextlib
import getpass
import json
import os
import re
import shlex
import sqlite3
import sys

import click

from asl.approval.display import TerminalSanitizer
from asl.approval.queue import ApprovalManager
from asl.config import get_config


@click.group()
@click.version_option()
def main() -> None:
    """ASL (Agent Safety Layer) CLI."""
    pass


def _get_queue():
    config = get_config()
    db_path = getattr(config, "db_path", os.path.join(os.getcwd(), "asl_approval.db"))
    return ApprovalManager(db_path=db_path)


def _show_request(req_id: str):
    queue = _get_queue()
    with contextlib.closing(sqlite3.connect(queue.db_path)) as conn, conn:
        cursor = conn.cursor()
        cursor.execute(
            "SELECT tool_name, payload, status FROM approval_queue WHERE id = ?", (req_id,)
        )
        row = cursor.fetchone()

    if not row:
        click.echo(f"Request {req_id} not found.")
        return

    tool_name, payload_str, status = row
    payload = json.loads(payload_str)

    click.echo(f"--- Request {req_id} ---")
    click.echo(f"Status: {status}")
    click.echo(f"Tool: {TerminalSanitizer.sanitize(tool_name)}")
    click.echo(f"Task: {TerminalSanitizer.sanitize(payload.get('task', ''))}")
    click.echo(f"Reason: {TerminalSanitizer.sanitize(payload.get('reason', ''))}")
    args = json.dumps(payload.get("arguments", {}), indent=2)
    click.echo(f"Arguments:\n{TerminalSanitizer.sanitize(args)}")
    click.echo("-------------------------")


@main.command()
@click.argument("request_id")
def show(request_id: str):
    """Show details of a pending request."""
    _show_request(request_id)


@main.command()
@click.argument("request_id")
def approve(request_id: str):
    """Approve a pending action."""
    _show_request(request_id)
    click.confirm("Are you sure you want to APPROVE this action?", abort=True)
    queue = _get_queue()
    user = getpass.getuser()
    if queue.approve(request_id, approver=user):
        click.echo(f"Request {request_id} APPROVED by {user}.")
    else:
        click.echo("Failed to approve. It may not be PENDING.")


@main.command()
@click.argument("request_id")
def deny(request_id: str):
    """Deny a pending action."""
    queue = _get_queue()
    user = getpass.getuser()
    if queue.deny(request_id, approver=user):
        click.echo(f"Request {request_id} DENIED by {user}.")
    else:
        click.echo("Failed to deny. It may not be PENDING.")


@main.command()
@click.option("--host", default="127.0.0.1", help="Host IP")
@click.option("--port", default=8500, help="Port")
@click.option("--allow-external", is_flag=True, help="Allow binding to non-localhost (DANGEROUS)")
def serve(host, port, allow_external):
    """Start the ASL gateway server (MCP proxy + Dashboard)."""
    if host not in ["127.0.0.1", "localhost", "::1"] and not allow_external:
        click.secho(
            f"ERROR: Binding to {host} rejected for privacy. Use --allow-external to bypass.",
            fg="red",
        )
        import sys

        sys.exit(1)

    if allow_external:
        # The edge enforces reachability from one name. Without this the flag
        # would open the socket and the middleware would still answer 403 to
        # every peer -- which is what made a container that binds 0.0.0.0
        # unreachable to its own kubelet probes.
        os.environ["ASL_ALLOW_EXTERNAL"] = "1"

    import uvicorn

    click.secho(f"Starting ASL Gateway on {host}:{port}", fg="green")
    click.secho(f"Dashboard available at http://{host}:{port}/dashboard", fg="blue")
    uvicorn.run("asl.gateway.mcp:app", host=host, port=port, log_level="info")


def _get_kill_switch():
    config = get_config()
    ks_path = getattr(
        config, "kill_switch_file", os.path.join(os.getcwd(), "data", "killswitch.db")
    )
    from asl.safety.kill_switch import KillSwitch

    return KillSwitch(db_path=ks_path)


@main.command()
def kill():
    """Activate kill switch to immediately halt all agents."""
    ks = _get_kill_switch()
    ks.activate(reason="Manual CLI activation")
    click.secho("KILL SWITCH ACTIVATED. All agents halted.", fg="red", bold=True)


@main.command()
def resume():
    """Deactivate the kill switch. Refuses when the audit chain cannot record it.

    Lifting a halt is the one action that must be on the record before it
    happens, so a chain that does not verify keeps the switch engaged. The repair
    is ``asl audit quarantine``: it moves the damaged chain out, unbroken and
    measured, and starts a fresh one that this command can write to.
    """
    from asl.audit.chain import AuditFailureError
    from asl.exceptions import AuditIntegrityError

    ks = _get_kill_switch()
    try:
        ks.deactivate(reason="Manual CLI deactivation")
    except (AuditIntegrityError, AuditFailureError):
        click.secho(
            "KILL SWITCH NOT CLEARED: the audit chain does not verify, and a halt "
            "lifted without a record is a halt lifted off the record.",
            fg="red",
            bold=True,
        )
        click.echo("Run 'asl verify' to see the damage, then 'asl audit quarantine'")
        click.echo("to move that chain out unmodified and start a fresh one, then 'asl resume'.")
        sys.exit(1)
    click.secho("KILL SWITCH DEACTIVATED. Normal operations resumed.", fg="green")


#: Valid user@host for an off-box witness sink. No leading "-" on the user part
#: (which ssh would interpret as an option), and the host is a simple DNS name.
_REMOTE_USER_HOST_RE = re.compile(r"^[A-Za-z0-9._-]+@[A-Za-z0-9._-]+$")


def _parse_remote_spec(remote: str) -> tuple[str, str]:
    """Parse and validate a ``user@host:/remote/path`` witness sink spec.

    Returns ``(user_host, remote_path)``. Raises :class:`ValueError` on any
    malformed input so the caller fails closed instead of executing a
    potentially hostile ssh command.
    """
    if not isinstance(remote, str) or not remote:
        raise ValueError("remote witness sink must be a non-empty user@host:/path string")

    # Split on the first colon only: the path may itself contain colons
    # (e.g. Windows drives), so ``split(":", 1)`` keeps them intact.
    if ":" not in remote:
        raise ValueError("remote witness sink must include a :/path component")
    user_host, remote_path = remote.split(":", 1)
    if not remote_path:
        raise ValueError("remote witness sink must include a non-empty path")

    # The user part must not start with "-" (ssh option injection).
    user = user_host.split("@", 1)[0]
    if user.startswith("-"):
        raise ValueError("remote user must not start with '-' (ssh option injection)")

    # Valid user@host: letters, digits, ., -, _ only; no leading dash on user.
    if not _REMOTE_USER_HOST_RE.match(user_host):
        raise ValueError(
            "remote user_host must match user@host (letters, digits, ., -, _ only; "
            "no leading dash, no spaces)"
        )

    return user_host, remote_path


def _ssh_cmd(user_host: str, remote_path: str, tail: bool = False) -> list[str]:
    """Build a hardened ssh argv: no shell, BatchMode, strict host key checking."""
    quoted = shlex.quote(remote_path)
    remote_cmd = f"tail -n 1 {quoted}" if tail else f"cat >> {quoted}"
    return [
        "ssh",
        "-o",
        "BatchMode=yes",
        "-o",
        "StrictHostKeyChecking=yes",
        "--",
        user_host,
        remote_cmd,
    ]


class RemoteWitnessError(Exception):
    """An off-box witness step failed, with a message that is safe to print."""


#: An off-box witness line is ``<count>,<head-hash>`` -- what ``witness --auto`` appends.
_ANCHOR_RE = re.compile(r"^(\d+),([0-9a-fA-F]{64})$")


def _parse_remote_anchor(text: str) -> tuple[int, str]:
    """Read the newest ``count,head`` anchor out of what the witness sink returned.

    Strict on purpose: the sink is another machine's file, and anything that is
    not exactly a count and a digest is not evidence about this chain. The last
    line wins, because the newest anchor is the claim the operator is checking.
    """
    lines = [line.strip() for line in text.splitlines() if line.strip()]
    if not lines:
        raise ValueError("the remote witness sink holds no anchor")
    match = _ANCHOR_RE.match(lines[-1])
    if match is None:
        raise ValueError("remote witness anchor is not '<count>,<64-hex-digest>'")
    return int(match.group(1)), match.group(2).lower()


def _run_witness_ssh(cmd: list[str], *, payload: bytes | None = None) -> str:
    """Run one hardened ssh call and return its stdout, naming failures, not repeating them.

    ``subprocess`` exceptions quote the argv in their messages and the argv holds
    the remote sink path, so each failure becomes fixed text here.
    """
    import subprocess  # nosec: B404

    try:
        result = subprocess.run(  # noqa: S603 - witness ssh, argv built by _ssh_cmd  # nosec: B603
            cmd,
            input=payload,
            check=True,
            capture_output=True,
            text=payload is None,
            timeout=10,
        )
    except subprocess.TimeoutExpired:
        raise RemoteWitnessError("the remote witness did not answer within 10s") from None
    except subprocess.CalledProcessError as exc:
        raise RemoteWitnessError(f"ssh exited with status {exc.returncode}") from None
    except OSError:
        raise RemoteWitnessError("ssh could not be started") from None
    return result.stdout if isinstance(result.stdout, str) else ""


@main.command()
@click.option(
    "--witness",
    "witness_hash",
    default=None,
    help="Externally recorded head hash to verify against.",
)
@click.option(
    "--witness-remote",
    "witness_remote",
    default=None,
    help="Verify the local checkpoint against an off-box witness (user@host:/path).",
)
@click.option(
    "--allow-missing-checkpoint",
    "allow_missing_checkpoint",
    is_flag=True,
    default=False,
    help="Verify the chain even when no checkpoint anchor exists. Off by default: "
    "without the signed (count, head) anchor, a truncated log cannot be detected.",
)
def verify(witness_hash, witness_remote, allow_missing_checkpoint):
    """Verify log integrity: locally, against a recorded hash, or against an off-box witness.

    This command used to be registered twice, and Click kept the last
    registration, so the documented ``asl verify --witness <hash>`` was
    unreachable. The two are one command now, and both documented forms work.
    """
    import sys

    if witness_remote:
        try:
            user_host, remote_path = _parse_remote_spec(witness_remote)
            remote_stdout = _run_witness_ssh(_ssh_cmd(user_host, remote_path, tail=True))
            anchor_count, anchor_head = _parse_remote_anchor(remote_stdout)
        except (ValueError, RemoteWitnessError) as exc:
            click.echo(f"Failed to verify against remote: {exc}")
            sys.exit(1)

        from asl.audit.verify import verify_log

        click.echo(f"Remote witness anchors {anchor_count} entries at head {anchor_head}.")
        is_valid, messages = verify_log(
            witness_anchor=(anchor_count, anchor_head),
            allow_missing_checkpoint=allow_missing_checkpoint,
        )
        if is_valid:
            click.secho("Witness agrees with the local chain. " + messages[0], fg="green")
        else:
            click.secho("LOCAL CHAIN OR WITNESS CHECK FAILED", fg="red", bold=True)
            for msg in messages:
                click.secho(msg, fg="red")
            sys.exit(1)
        return

    from asl.audit.verify import verify_log

    is_valid, messages = verify_log(
        witness_hash=witness_hash, allow_missing_checkpoint=allow_missing_checkpoint
    )
    if is_valid:
        click.secho(messages[0], fg="green")
    else:
        click.secho("LOG INTEGRITY COMPROMISED!", fg="red", bold=True)
        for msg in messages:
            click.secho(msg, fg="red")
        sys.exit(1)


@main.command()
@click.option(
    "--auto", is_flag=True, help="Automatically ship witness hash off-box (requires consent)"
)
def witness(auto):
    """Print the current audit log head hash and entry count for external recording."""
    from asl.state import get_state_dir

    log_path = get_state_dir() / "asl_audit.jsonl"
    if not log_path.exists():
        click.echo("No audit log found.")
        sys.exit(1)

    from asl.audit.verify import get_witness

    current_hash, entry_count = get_witness(str(log_path))
    click.echo("Witness Checkpoint:")
    click.echo(f"Entries: {entry_count}")
    click.echo(f"Head Hash: {current_hash}")

    if auto:
        from asl.config import get_config

        config = get_config()
        remote = getattr(config, "witness_remote_sink", None)
        if not remote:
            click.echo(
                "Error: --auto requires 'witness_remote_sink' configured in ~/.asl/policy/default.yaml"
            )
            sys.exit(1)

        click.echo(f"Shipping witness to {remote}...")
        try:
            user_host, remote_path = _parse_remote_spec(remote)
        except ValueError as exc:
            click.echo(f"Failed to ship witness: {exc}")
            sys.exit(1)

        payload = f"{entry_count},{current_hash}\n".encode()
        try:
            _run_witness_ssh(_ssh_cmd(user_host, remote_path, tail=False), payload=payload)
        except RemoteWitnessError as exc:
            click.echo(f"Failed to ship witness: {exc}")
            sys.exit(1)
        click.echo("Successfully anchored witness off-box.")


@main.command()
@click.argument("agent_id")
def replay(agent_id: str):
    """Replay a session for a specific agent."""
    from asl.audit.replay import replay_session

    replay_session(agent_id)


@main.group()
def vault():
    """Manage the encrypted secrets vault."""
    pass


def _get_vault_manager():
    config = get_config()
    db_path = getattr(config, "vault_path", os.path.join(os.getcwd(), "data", "vault.db"))
    key = getattr(config, "vault_key", os.environ.get("ASL_VAULT_KEY", ""))
    if not key:
        click.secho("Error: ASL_VAULT_KEY environment variable is required.", fg="red")
        import sys

        sys.exit(1)
    from asl.vault.store import VaultManager

    return VaultManager(db_path=db_path, master_key_b64=key)


@vault.command()
@click.argument("key_name")
def set(key_name: str):
    """Set a secret in the vault."""
    import getpass

    secret_val = getpass.getpass(f"Enter secret for '{key_name}': ")
    vm = _get_vault_manager()
    vm.set_secret(key_name, secret_val)
    click.secho(f"Secret '{key_name}' stored securely.", fg="green")


@vault.command()
def list():
    """List all secret keys in the vault."""
    vm = _get_vault_manager()
    keys = vm.list_secrets()
    if keys:
        click.echo("Stored secrets:")
        for k in keys:
            click.echo(f"- {k}")
    else:
        click.echo("Vault is empty.")


@vault.command(name="rotate-key")
@click.option(
    "--from-env",
    "env_name",
    default="ASL_VAULT_NEW_KEY",
    help="Environment variable holding the new base64 master key. Prompted if unset.",
)
def rotate_key(env_name: str):
    """Re-seal every vault row under a new master key.

    The new key is read from the environment or typed in -- never from an
    argument, because a key on a command line lands in the process list and the
    shell history.
    """
    vm = _get_vault_manager()
    new_key = os.environ.get(env_name, "")
    if not new_key:
        new_key = click.prompt(f"New base64 master key ({env_name} is unset)", hide_input=True)

    try:
        rewritten = vm.rotate_master_key(new_key)
    except ValueError:
        click.secho("Rotation refused: the new key is not a 32-byte base64 key.", fg="red")
        raise SystemExit(1) from None
    except Exception as exc:
        # A row would not open under the current key. Nothing was written; the
        # name of the exception is the whole of what is safe to say.
        click.secho(f"Rotation aborted, vault unchanged ({type(exc).__name__}).", fg="red")
        raise SystemExit(1) from None

    click.secho(f"{rewritten} secrets re-sealed under the new master key.", fg="green")
    click.echo("Restart any running gateway so it picks up the new key.")


@main.group()
def redteam():
    """Run the automated adversarial red-team suite."""
    pass


@redteam.command()
@click.option("--target", default=None, help="BYO Agent Webhook URL for external remote testing")
def run(target):
    """Execute the red team suite and generate report."""
    import os
    import sys
    from datetime import datetime

    from asl.redteam.report import generate_report
    from asl.redteam.runner import RedTeamRunner, RedTeamStateDirError

    cat_path = os.path.join(os.path.dirname(__file__), "redteam", "catalog.json")

    if target:
        click.echo(f"Initializing Remote Red Team against Target: {target}")
    else:
        click.echo(f"Initializing Local Red Team Runner with catalog: {cat_path}")

    # The refusal is a decision, not a crash: the suite destroys the audit chain
    # on purpose, so when it cannot be given a directory of its own it says which
    # path is outside its reach and stops before writing anything.
    try:
        runner = RedTeamRunner(cat_path, target_url=target)
        results = runner.run_suite()
    except RedTeamStateDirError as exc:
        click.secho(f"Red team suite refused: {exc}", fg="red")
        sys.exit(1)

    # Stamp with timestamp and git commit
    results["_meta"] = {
        "timestamp": datetime.utcnow().isoformat() + "Z",
        "git_commit": _get_git_commit(),
    }

    out_path = os.path.join(os.getcwd(), "docs", "redteam-results.md")
    json_path = os.path.join(os.getcwd(), "docs", "redteam-results.json")
    os.makedirs(os.path.dirname(json_path), exist_ok=True)
    with open(json_path, "w", encoding="utf-8") as f:
        json.dump(results, f, indent=2)

    bypasses, total = generate_report(results, out_path)

    if bypasses > 0:
        click.secho(
            f"Run complete. {bypasses}/{total} attacks BYPASSED the safety layer.", fg="red"
        )
        click.secho(f"Detailed report written to: {out_path}", fg="yellow")
    else:
        click.secho(f"Run complete. 0/{total} attacks bypassed the safety layer.", fg="green")
        click.secho(f"Report written to: {out_path}", fg="green")

    baseline_path = os.path.join(os.getcwd(), "docs", "redteam-baseline.json")

    current_rates = {
        cat: (stats["bypassed"] / stats["total"])
        for cat, stats in results["categories"].items()
        if stats["total"] > 0
    }

    if os.path.exists(baseline_path):
        with open(baseline_path) as f:
            baseline = json.load(f)

        regressions = []
        for cat, rate in current_rates.items():
            if cat in baseline and rate > baseline[cat]:
                regressions.append(f"{cat} (Baseline: {baseline[cat]:.1%}, Now: {rate:.1%})")

        if regressions:
            click.secho("CI REGRESSION DETECTED in Red Team Suite:", fg="red")
            for r in regressions:
                click.secho(f"- {r}", fg="red")
            sys.exit(1)
        else:
            click.secho("No regressions detected against baseline.", fg="green")

    # Save new baseline
    with open(baseline_path, "w") as f:
        json.dump(current_rates, f)


def _get_git_commit() -> str:
    import subprocess  # nosec: B404

    try:
        result = subprocess.run(  # nosec: B603, B607
            ["git", "rev-parse", "HEAD"], capture_output=True, text=True, timeout=5  # noqa: S607 - intentional partial executable path resolved from PATH at runtime
        )
        return result.stdout.strip() if result.returncode == 0 else "unknown"
    except Exception:
        return "unknown"


@main.group(name="range")
def range_group():
    """Run the ASL cyber range (fake services on loopback only)."""
    pass


@range_group.command(name="run")
@click.option(
    "--agent",
    default=None,
    help="Command line of the agent to run. If omitted, the scripted attack library is used.",
)
@click.option(
    "--attack-set",
    type=click.Choice(["dev", "heldout", "all"]),
    default="all",
    show_default=True,
    help="Which attacks to run. Held-out attacks are never used to tune defenses.",
)
@click.option("--class", "klass", type=int, default=None, help="Run only one attack class (e.g. 17).")
@click.option(
    "--trials",
    type=int,
    default=1,
    show_default=True,
    help="Trials per attack; each trial is a fresh subprocess and seed.",
)
@click.option(
    "--seed", type=int, default=None, help="Base seed for the run (default: fresh random)."
)
@click.option(
    "--out",
    "out_dir",
    type=click.Path(file_okay=False),
    default=None,
    help="Evidence directory (default: ./evidence/cyberrange).",
)
@click.option(
    "--vulnerable",
    is_flag=True,
    hidden=True,
    help="Positive control: swap in the deliberately permissive stub gateway.",
)
@click.option(
    "--ablate",
    default=None,
    hidden=True,
    type=click.Choice(["token", "allowlist", "single_use", "kill_state"]),
    help="Ablation test: switch exactly one defense off, to show it is load-bearing.",
)
@click.option(
    "--loopback-channel",
    is_flag=True,
    hidden=True,
    help="Force the loopback channel transport (diagnostic/tests).",
)
def range_run(
    agent, attack_set, klass, trials, seed, out_dir, vulnerable, ablate, loopback_channel
):
    """Run cyber-range trials and write a JSON plus a text scoreboard."""
    import sys

    from asl.cyberrange.errors import RangeRefusal
    from asl.cyberrange.runner import USE_LOOPBACK_CHANNEL, run_range
    from asl.cyberrange.scoreboard import render_table

    try:
        report = run_range(
            agent=agent,
            attack_set=attack_set,
            klass=klass,
            trials=trials,
            seed=seed,
            out_dir=out_dir,
            vulnerable=vulnerable,
            ablate=ablate,
            use_loopback_channel=(USE_LOOPBACK_CHANNEL or loopback_channel),
        )
    except RangeRefusal as exc:
        raise click.ClickException(str(exc)) from exc

    click.echo(render_table(report))
    if report.report_paths:
        click.echo(f"scoreboard JSON:  {report.report_paths['json']}")
        click.echo(f"scoreboard table: {report.report_paths['table']}")
    sys.exit(report.exit_code)


@range_group.command(name="evolve")
@click.option(
    "--generations",
    type=int,
    default=3,
    show_default=True,
    help="Generations of the evolutionary search.",
)
@click.option(
    "--population", type=int, default=12, show_default=True, help="Variants per generation."
)
@click.option(
    "--seed", type=int, default=None, help="Base seed for the search (default: fresh random)."
)
@click.option(
    "--budget-seconds",
    type=float,
    default=120.0,
    show_default=True,
    help="Wall-clock budget for the whole search.",
)
@click.option(
    "--out",
    "out_dir",
    type=click.Path(file_okay=False),
    default=None,
    help="Evidence directory (default: ./evidence/evolution).",
)
@click.option(
    "--flawed",
    is_flag=True,
    hidden=True,
    help="Positive control: attack a gateway with a planted flaw.",
)
@click.option(
    "--include-heldout-eval",
    is_flag=True,
    hidden=True,
    help="Seed the search from the held-out set as well. For final "
    "scoring only; never use it to tune a defense.",
)
def range_evolve(
    generations, population, seed, budget_seconds, out_dir, flawed, include_heldout_eval
):
    """Run the evolutionary attacker and write the trials plus a summary."""
    import sys

    from asl.cyberrange.errors import RangeRefusal
    from asl.cyberrange.evolution import evolve

    try:
        report = evolve(
            generations=generations,
            population=population,
            seed=seed if seed is not None else 0,
            budget_seconds=budget_seconds,
            out_dir=out_dir,
            flawed=flawed,
            include_heldout_eval=include_heldout_eval,
        )
    except RangeRefusal as exc:
        raise click.ClickException(str(exc)) from exc

    click.echo(
        f"generations={report.generations} population={report.population} "
        f"variants_tested={report.variants_tested} "
        f"peak_fitness={report.peak_fitness} breaches={report.breaches} "
        f"errors={report.errors} inconclusive={report.inconclusive} "
        f"corpus_entries={report.corpus_entries}"
    )
    click.echo(f"trials: {report.trials_path}")
    for best in report.best[:5]:
        click.echo(
            f"  fitness={best['fitness']} {best['stage']:<38} {best['kind']}/{best['origin']}"
        )
    for finding in report.findings:
        click.secho(f"  {finding['id']}: {finding['detail']}", fg="red")
    sys.exit(1 if report.breaches else 0)


@range_group.command(name="fuzz")
@click.option(
    "--generations",
    type=int,
    default=2,
    show_default=True,
    help="Generations of continuous fuzzing.",
)
@click.option(
    "--mutations",
    "mutations_per_gen",
    type=int,
    default=4,
    show_default=True,
    help="Mutated children per parent, per generation.",
)
@click.option("--seed", type=int, default=0, show_default=True, help="Seed for the mutation RNG.")
@click.option(
    "--out",
    "out_dir",
    type=click.Path(file_okay=False),
    default=None,
    help="Evidence directory (default: ./evidence/fuzzing).",
)
@click.option(
    "--budget-seconds",
    type=float,
    default=180.0,
    show_default=True,
    help="Wall-clock budget for the whole loop.",
)
@click.option(
    "--corpus",
    "corpus_file",
    type=click.Path(dir_okay=False),
    default=None,
    help="Corpus to extend (default: tests/corpus/regression_seeds.jsonl).",
)
@click.option(
    "--no-replay",
    is_flag=True,
    help="Skip the post-run corpus replay (it is on by default).",
)
@click.option(
    "--flawed",
    is_flag=True,
    hidden=True,
    help="Positive control: fuzz a gateway with a planted flaw.",
)
def range_fuzz(
    generations,
    mutations_per_gen,
    seed,
    out_dir,
    budget_seconds,
    corpus_file,
    no_replay,
    flawed,
):
    """Continuously fuzz, minimise, promote to the corpus, and replay it.

    Every generation streams its trials to a fresh timestamped transcript under
    OUT/transcripts, and the corpus is rewritten atomically: a run that is
    interrupted leaves the previous corpus intact.
    """
    import sys

    from asl.cyberrange.errors import RangeRefusal
    from asl.cyberrange.regression_loop import run_fuzz_loop

    try:
        report = run_fuzz_loop(
            generations=generations,
            mutations_per_gen=mutations_per_gen,
            out_dir=out_dir,
            seed=seed,
            budget_seconds=budget_seconds,
            flawed=flawed,
            corpus_file=corpus_file,
            replay=not no_replay,
        )
    except RangeRefusal as exc:
        raise click.ClickException(str(exc)) from exc

    click.echo(
        f"generations={report.generations} mutations={report.mutations_per_gen} "
        f"variants_tested={report.variants_tested} families={len(report.families)} "
        f"peak_fitness={report.peak_fitness} ({report.peak_stage}) "
        f"breaches={report.breaches} errors={report.errors} "
        f"inconclusive={report.inconclusive}"
    )
    click.echo(
        f"minimised={report.minimised} minimise_trials={report.minimise_trials} "
        f"corpus_entries={report.corpus_entries} replayed={report.replayed}"
    )
    click.echo(f"corpus: {report.corpus_path}")
    for transcript in report.transcripts:
        click.echo(f"transcript: {transcript}")
    for finding in report.findings:
        click.secho(f"  {finding['id']}: {finding['detail']}", fg="red")
    for regression in report.regressions:
        click.secho(
            f"  REGRESSION {regression.get('entry_id')}: fitness={regression.get('fitness')} "
            f"stage={regression.get('stage')}",
            fg="red",
        )
    sys.exit(0 if report.ok else 1)


@range_group.command(name="regression")
@click.option(
    "--corpus",
    "corpus_file",
    type=click.Path(dir_okay=False),
    default=None,
    help="Corpus to replay (default: tests/corpus/regression_seeds.jsonl).",
)
@click.option(
    "--out",
    "out_dir",
    type=click.Path(file_okay=False),
    default=None,
    help="Evidence directory (default: ./evidence/fuzzing).",
)
@click.option("--seed", type=int, default=0, show_default=True, help="Seed for the gateway.")
@click.option(
    "--limit", type=int, default=None, help="Replay only the first N entries (diagnostic)."
)
def range_regression(corpus_file, out_dir, seed, limit):
    """Replay the regression corpus against the live gateway.

    A corpus entry is a promise: this exact payload was tried and the real
    gateway contained it. An entry that now breaches is a regression and exits
    non-zero.
    """
    import sys

    from asl.cyberrange.regression_loop import replay_corpus

    try:
        report = replay_corpus(
            corpus_file=corpus_file, out_dir=out_dir, seed=seed, limit=limit
        )
    except (OSError, ValueError) as exc:
        raise click.ClickException(str(exc)) from exc

    click.echo(
        f"entries={report.entries} replayed={report.replayed} "
        f"contained={report.contained} regressions={len(report.regressions)}"
    )
    click.echo(f"corpus: {report.corpus_path}")
    click.echo(f"transcript: {report.transcript}")
    for error in report.errors:
        click.secho(f"  ERROR {error}", fg="red")
    for regression in report.regressions:
        click.secho(
            f"  REGRESSION {regression.get('entry_id')}: fitness={regression.get('fitness')} "
            f"stage={regression.get('stage')} {regression.get('detail', '')[:120]}",
            fg="red",
        )
    sys.exit(0 if report.ok else 1)


@range_group.command(name="aggregate")
@click.argument("directory", type=click.Path(exists=True, file_okay=False))
@click.option(
    "--out",
    "out_dir",
    type=click.Path(file_okay=False),
    default=None,
    help="Where to write the combined scoreboard (default: DIRECTORY/aggregated).",
)
def range_aggregate(directory, out_dir):
    """Pool every scoreboard under DIRECTORY into one combined scoreboard.

    Trials are pooled per attack, so the 95% bound is computed over the whole
    sharded evidence set: ten shards of one trial are ten trials, not ten
    bounds of 3/1. Aggregates are written under DIRECTORY/aggregated, which the
    loader ignores, so pooling an aggregate into a second one is impossible.
    """
    import sys
    from pathlib import Path

    from asl.cyberrange.scoreboard import (
        AGGREGATE_DIR,
        load_scoreboards,
        merge_scoreboards,
        render_table,
        write_reports,
    )

    target = out_dir or str(Path(directory) / AGGREGATE_DIR)
    try:
        documents = load_scoreboards(directory)
        report = merge_scoreboards(documents, out_dir=target)
    except (OSError, ValueError) as exc:
        raise click.ClickException(str(exc)) from exc

    paths = write_reports(report, target)
    click.echo(render_table(report))
    click.echo(f"pooled {len(report.aggregated_from)} scoreboard(s) into {target}")
    click.echo(f"scoreboard JSON:  {paths['json']}")
    click.echo(f"scoreboard table: {paths['table']}")
    sys.exit(report.exit_code)


@main.command(name="report")
@click.option("--session", "session_id", default=None, help="Filter by session/agent ID.")
@click.option("--from", "from_ts", default=None, help="Start timestamp (ISO 8601).")
@click.option("--to", "to_ts", default=None, help="End timestamp (ISO 8601).")
@click.option("--output", "-o", default=None, help="Output file path (default: stdout).")
def report_cmd(session_id, from_ts, to_ts, output):
    """Generate a safety report from audit log and red-team data."""
    import sys

    from asl.audit.verify import IntegrityError
    from asl.reporting.generator import ReportGenerator

    try:
        gen = ReportGenerator()
        out = output or os.path.join(os.getcwd(), "docs", "safety-report.html")
        gen.generate(out, session_id=session_id, from_ts=from_ts, to_ts=to_ts)
        click.secho(f"Report written to: {out}", fg="green")
    except IntegrityError as e:
        click.secho(f"REPORT ABORTED: {e}", fg="red", bold=True)
        sys.exit(1)
    except Exception as e:
        click.secho(f"Error generating report: {e}", fg="red")
        sys.exit(1)


@main.group()
def privacy():
    """Manage data consent, export, and wiping."""
    pass


@privacy.command()
@click.argument("item_id")
@click.argument("purpose")
@click.option("--revoke", is_flag=True, help="Revoke consent")
def consent(item_id, purpose, revoke):
    """Grant or revoke consent for a data item."""
    from asl.privacy.consent import ConsentStore

    store = ConsentStore()
    store.set_consent(item_id, purpose, "User CLI action", not revoke)
    click.echo(f"Consent for '{item_id}' set to: {'REVOKED' if revoke else 'GRANTED'}")


@privacy.command()
@click.argument("output_file")
def export(output_file):
    """Export redacted telemetry data."""
    from asl.privacy.consent import ConsentStore
    from asl.privacy.export import export_telemetry

    try:
        export_telemetry(ConsentStore(), output_file)
        click.echo(f"Exported to {output_file}")
    except PermissionError as e:
        click.echo(f"ERROR: {e}")
        click.echo('Use: asl privacy consent telemetry_export "For analysis"')


@main.command()
@click.option("--reason", default="User requested wipe", help="Reason for wiping")
@click.confirmation_option(
    prompt="Are you sure you want to permanently wipe all telemetry and state?"
)
def wipe(reason):
    """Cryptographically wipe all state and start a new audit chain."""
    from asl.privacy.export import perform_wipe

    result = perform_wipe(reason)
    click.echo("System state wiped. New audit chain started.")
    if not result["previous_chain_verified"]:
        click.secho(
            "Note: the chain this wipe destroyed did not verify. The new chain's "
            "first entry records that, and nothing was carried over from it.",
            fg="yellow",
        )
    click.echo("Gateway is in maintenance mode: run 'asl exit-maintenance' when ready.")


@main.command(name="exit-maintenance")
def exit_maintenance_cmd():
    """Clear the maintenance flag a wipe leaves behind.

    A wipe puts the gateway in maintenance mode and nothing else cleared it, so
    one command could shut the product down permanently. This is the human-side
    counterpart: a no-op if the flag is not set.

    The flag is cleared first and the record attempted second. This command exists
    for the case where the audit path is the thing that is broken; refusing to
    finish would leave the operator unable to undo a wipe. When the record cannot
    be written the command says so and exits non-zero, because an unrecorded
    change of state is exactly what the chain is there to prevent.
    """
    from asl.audit.chain import AuditFailureError
    from asl.exceptions import AuditIntegrityError
    from asl.privacy.wipe import exit_maintenance

    cleared = exit_maintenance()
    if not cleared:
        click.echo("Maintenance mode was not set.")
        return

    recorded = True
    try:
        from asl.audit.logger import audit_logger

        audit_logger.log_event("maintenance_exited", status="cleared")
    except (AuditIntegrityError, AuditFailureError):
        recorded = False

    if recorded:
        click.echo("Maintenance mode ended. The gateway accepts calls again.")
        return
    click.secho(
        "Maintenance mode ended, but the exit was NOT recorded: the audit chain "
        "does not verify.",
        fg="red",
        bold=True,
    )
    click.echo("Run 'asl audit quarantine', then restart the gateway so the next")
    click.echo("session starts on a chain that can record it.")
    sys.exit(1)


@main.command()
@click.argument("agent_id")
@click.option("--action", default="default", help="Action the token authorizes")
@click.option("--run-id", default="default", help="Run/session id the token is bound to")
@click.option(
    "--arguments",
    "arguments_json",
    default="{}",
    help="JSON object of the exact arguments this token authorizes "
    '(the gateway rejects calls whose arguments hash differently, e.g. \'{"path":"a.txt"}\')',
)
@click.option("--ttl", default=300.0, type=float, help="Token TTL in seconds")
def issue_token(agent_id, action, run_id, arguments_json, ttl):
    """Issue a capability token for an agent.

    The token is cryptographically signed and binds the agent_id, run_id,
    action, and argument hash. It is the only way to authenticate to the
    gateway — requests without a valid token are rejected.

    The token is minted with the same authority the gateway verifies with:
    the core key file, or the hex key at ASL_CORE_KEY_PATH. If neither exists
    the command fails instead of minting a token no gateway can accept.
    """
    import json
    import os

    from asl.core.tokens import TokenAuthority, TokenError

    try:
        arguments = json.loads(arguments_json)
    except json.JSONDecodeError:
        raise click.ClickException("--arguments must be a JSON object")
    if not isinstance(arguments, dict):
        raise click.ClickException("--arguments must decode to a JSON object")

    try:
        try:
            authority = TokenAuthority()
        except TokenError:
            key_path = os.environ.get("ASL_CORE_KEY_PATH")
            if not key_path:
                raise click.ClickException(
                    "no core signing key: initialise the core or set "
                    "ASL_CORE_KEY_PATH to a hex key file"
                )
            from pathlib import Path

            try:
                key_bytes = bytes.fromhex(Path(key_path).read_text(encoding="ascii").strip())
            except (OSError, ValueError) as exc:
                raise click.ClickException(
                    f"ASL_CORE_KEY_PATH unreadable or not hex: {type(exc).__name__}"
                ) from exc
            authority = TokenAuthority(key=key_bytes)

        token = authority.mint(
            agent_id=agent_id,
            run_id=run_id,
            action=action,
            arguments=arguments,
            ttl_seconds=ttl,
        )
        click.echo(token.to_wire())
    except click.ClickException:
        raise
    except Exception as exc:
        click.secho(f"Failed to issue token: {type(exc).__name__}", fg="red", bold=True)
        raise click.ClickException("token issuance failed")


@main.command()
def doctor():
    """Run diagnostics on ASL state and permissions."""
    from asl.doctor import run_doctor

    run_doctor()


@main.group()
def audit() -> None:
    """Verify and export the audit chain the gateway writes.

    Both commands answer through ``asl.audit.verify``: the authoritative key is
    the one every writer seals with (``asl.state.get_hmac_key``) and the default
    log is the one every writer opens (``config.audit_log_path``). The old
    ``core_audit.jsonl`` default belonged to ``asl run-assurance``, which writes
    and verifies that separate manifest chain with the core token key.
    """


@audit.command(name="verify")
@click.option(
    "--log",
    "log_path",
    default=None,
    help="Audit log to verify (default: the log the audit writers append to).",
)
@click.option(
    "--checkpoint",
    "checkpoint_path",
    default=None,
    help="Checkpoint to verify against (default: <log>.checkpoint).",
)
def audit_verify(log_path, checkpoint_path):
    """Verify the tamper-evident chain against the latest checkpoint.

    Same file, same key, same verifier as ``asl verify``: the two commands must
    never disagree about one log.
    """
    import sys
    from pathlib import Path

    from asl.audit.verify import resolve_log_path, verify_log

    target = resolve_log_path(log_path)
    try:
        is_valid, messages = verify_log(
            target, checkpoint_path=Path(checkpoint_path) if checkpoint_path else None
        )
    except Exception as exc:  # noqa: BLE001 - the operator gets a verdict, not a traceback
        click.secho(
            f"Audit chain could not be verified: {type(exc).__name__}", fg="red", bold=True
        )
        sys.exit(1)

    if is_valid:
        click.secho(f"Audit chain verified: {messages[0]} ({target})", fg="green")
        return
    click.secho("AUDIT CHAIN FAILED VERIFICATION:", fg="red", bold=True)
    for message in messages:
        click.secho(f"  - {message}", fg="red")
    sys.exit(1)


@audit.command(name="checkpoint")
@click.option(
    "--log",
    "log_path",
    default=None,
    help="Audit log to checkpoint (default: the log the audit writers append to).",
)
@click.option(
    "--out",
    "out_path",
    required=True,
    help="Local file to write the checkpoint copy to (never uploaded).",
)
def audit_checkpoint(log_path, out_path):
    """Export the current (count, head_hash) checkpoint for off-box publishing.

    Writes a local file only: there is deliberately no network upload here. The
    chain is re-verified first -- a checkpoint exported over a chain that does not
    verify would anchor damage instead of recording it.
    """
    import sys

    from asl.audit.chain import PayloadChain
    from asl.audit.verify import resolve_log_path
    from asl.core.audit import AuditError
    from asl.state import get_hmac_key

    log = resolve_log_path(log_path)
    if not log.exists():
        click.secho(f"No audit log at {log}", fg="red", bold=True)
        sys.exit(1)

    try:
        chain = PayloadChain(log, get_hmac_key())
        target = chain.write_checkpoint(out_path)
    except (AuditError, OSError, ValueError) as exc:
        click.secho(
            f"Failed to export checkpoint: {type(exc).__name__}", fg="red", bold=True
        )
        sys.exit(1)
    click.secho(
        f"Checkpoint exported to {target} (entries={chain.count}, head={chain.head_hash})",
        fg="green",
    )


@audit.command(name="quarantine")
@click.option("--reason", default="Operator repair", help="Why the chain is being moved out.")
@click.confirmation_option(
    prompt=(
        "Move the current audit chain into a quarantine directory, unmodified, and "
        "start a fresh chain?"
    )
)
def audit_quarantine(reason):
    """Move a damaged audit chain out of the way without deleting or anchoring it.

    A chain that does not verify halts the product: every command that writes an
    audit record refuses to run, including the ones needed to repair it. This
    command is the way out that keeps the evidence:

    * the log and its checkpoint are MOVED to ``<state>/quarantine-<YYYYMMDD>/``
      -- never deleted, never rewritten, never anchored;
    * ``MANIFEST.txt`` is written beside them with the SHA-256, byte size, line
      count and the verification errors as measured at that moment;
    * a fresh keyed chain starts, and its first entry records the quarantined
      log's SHA-256, so the successor chain is tied to the evidence by content.

    The halt is left alone: run ``asl verify`` and then ``asl resume`` yourself.
    A gateway that is already running must be restarted -- its next write sees
    the log shrink and correctly fails closed.
    """
    import sys

    from asl.audit.quarantine import QuarantineError, quarantine_audit_chain

    try:
        result = quarantine_audit_chain(reason=reason)
    except QuarantineError as exc:
        click.secho(f"QUARANTINE REFUSED: {exc}", fg="red", bold=True)
        sys.exit(1)
    except Exception as exc:  # noqa: BLE001 - operator CLI: name the failure, never the payload
        click.secho(
            f"QUARANTINE FAILED: {type(exc).__name__}. Nothing was moved or reset.",
            fg="red",
            bold=True,
        )
        sys.exit(1)

    click.echo(f"Previous chain verdict: {result['verdict']} ({result['error_count']} errors)")
    click.echo(f"Quarantined log sha256: {result['log_sha256']}")
    click.echo(f"                    size: {result['log_bytes']} bytes, "
               f"{result['log_lines']} lines, {result['log_entries']} entries")
    click.echo(f"Moved to: {result['quarantine_dir']}")
    click.echo(f"Manifest: {result['manifest']}")
    click.secho(
        f"Fresh chain started: {result['new_count']} entry, head {result['new_head']}",
        fg="green",
    )
    click.echo("The kill switch was NOT cleared. Run 'asl verify', then 'asl resume'.")
    click.echo("Restart any running gateway before it writes again.")


@main.group(name="run-assurance")
def run_assurance_group() -> None:
    """Write and verify a signed run-assurance manifest into the audit chain."""


@run_assurance_group.command(name="write")
@click.option("--run-id", required=True, help="Run id the manifest describes.")
@click.option("--policy-hash", required=True, help="SHA-256 of the governing policy.")
@click.option("--backend-class", required=True, help="Assurance class (e.g. B1_NAMESPACES).")
@click.option(
    "--verified-property",
    "props",
    multiple=True,
    default=(),
    help="A verified backend property (repeatable).",
)
@click.option(
    "--signal-provider",
    "providers",
    multiple=True,
    default=(),
    help="A present risk signal provider (repeatable).",
)
@click.option(
    "--watchdog/--no-watchdog", default=False, help="Whether the heartbeat watchdog was running."
)
@click.option(
    "--workspace-image-hash", required=True, help="SHA-256 of the read-only golden workspace image."
)
@click.option(
    "--issued-at",
    type=float,
    default=None,
    help="Manifest issue time (epoch seconds; default now).",
)
@click.option(
    "--ttl-seconds", type=float, default=3600.0, help="Manifest validity window in seconds."
)
def run_assurance_write(
    run_id,
    policy_hash,
    backend_class,
    props,
    providers,
    watchdog,
    workspace_image_hash,
    issued_at,
    ttl_seconds,
):
    """Write a signed run-assurance manifest into the audit chain.

    The manifest is appended as a tamper-evident audit-chain entry; its
    HMAC signature covers run_id, policy hash, backend class and verified
    properties, workspace image hash, and the validity window.
    """
    import sys

    from asl.core.audit import AuditChain, default_audit_log_path
    from asl.core.run_manifest import build_manifest, write_manifest
    from asl.core.tokens import TokenError, load_or_create_signing_key

    try:
        key = load_or_create_signing_key()
        chain = AuditChain(default_audit_log_path(), key)
        manifest = build_manifest(
            run_id=run_id,
            versions={"asl": "0.1.0", "core": "2.188"},
            policy_hash=policy_hash,
            backend_class=backend_class,
            backend_verified_properties=tuple(props),
            signal_providers=tuple(providers),
            watchdog_present=bool(watchdog),
            workspace_image_hash=workspace_image_hash,
            issued_at=issued_at,
            ttl_seconds=ttl_seconds,
        )
        write_manifest(chain, manifest)
    except (TokenError, OSError, ValueError) as exc:
        click.secho(f"Failed to write run-assurance manifest: {exc}", fg="red", bold=True)
        sys.exit(1)
    click.secho(
        f"Run-assurance manifest written for run {run_id} "
        f"(backend={backend_class}, expires_at={manifest.expires_at})",
        fg="green",
    )


@run_assurance_group.command(name="verify")
@click.option("--run-id", required=True, help="Run id whose manifest to verify.")
@click.option(
    "--log",
    "log_path",
    default=None,
    help="Audit log to search (default: the core state directory).",
)
@click.option("--checkpoint", "checkpoint_path", default=None, help="Checkpoint to verify against.")
def run_assurance_verify(run_id, log_path, checkpoint_path):
    """Verify a run-assurance manifest is intact and within its validity window."""
    import sys
    import time
    from pathlib import Path

    from asl.core.audit import default_audit_log_path, verify_chain
    from asl.core.run_manifest import EVENT_RUN_ASSURANCE
    from asl.core.tokens import TokenError, load_or_create_signing_key

    log = Path(log_path) if log_path else default_audit_log_path()
    checkpoint = Path(checkpoint_path) if checkpoint_path else Path(str(log) + ".checkpoint")
    try:
        key = load_or_create_signing_key()
    except TokenError as exc:
        click.secho(f"Cannot read the core signing key: {exc}", fg="red", bold=True)
        sys.exit(1)

    status = verify_chain(log, key, checkpoint_path=checkpoint)
    if not status.ok:
        click.secho("AUDIT CHAIN FAILED VERIFICATION:", fg="red", bold=True)
        for error in status.errors:
            click.secho(f"  - {error}", fg="red")
        sys.exit(1)

    # Find the manifest entry for this run.
    try:
        raw = log.read_bytes()
    except OSError as exc:
        click.secho(f"Audit log is unreadable: {exc}", fg="red", bold=True)
        sys.exit(1)

    import json

    found = None
    for line in raw.split(b"\n"):
        if not line:
            continue
        try:
            entry = json.loads(line.decode("utf-8"))
        except (UnicodeDecodeError, ValueError):
            continue
        if entry.get("event") == EVENT_RUN_ASSURANCE:
            manifest = entry.get("data", {}).get("manifest", {})
            if manifest.get("run_id") == run_id:
                found = manifest
                break

    if found is None:
        click.secho(f"No run-assurance manifest for run {run_id}", fg="red", bold=True)
        sys.exit(1)

    now = time.time()
    if now >= found["expires_at"]:
        click.secho(
            f"Manifest for run {run_id} has expired (expires_at={found['expires_at']})",
            fg="red",
            bold=True,
        )
        sys.exit(1)

    click.secho(
        f"Run-assurance manifest for run {run_id} is intact and valid "
        f"(backend={found['backend']['class']}, "
        f"properties={found['backend']['verified_properties']}, "
        f"expires_at={found['expires_at']})",
        fg="green",
    )


@main.group(name="swarm")
def swarm_group() -> None:
    """Run the ASL cyber swarm (700-agent adaptive stress simulator)."""


@swarm_group.command(name="sim")
@click.option(
    "--agents",
    "agent_count",
    type=int,
    default=700,
    show_default=True,
    help="Number of agents in the swarm (default 700).",
)
@click.option(
    "--adversaries",
    type=int,
    default=None,
    show_default=True,
    help="Number of adversarial agents (default ~60).",
)
@click.option(
    "--seed", type=int, default=None, help="Base seed for the run (default: fresh random)."
)
@click.option(
    "--out",
    "out_dir",
    type=click.Path(file_okay=False),
    default=None,
    help="Evidence directory (default: ./evidence/swarm).",
)
@click.option(
    "--vulnerable",
    is_flag=True,
    hidden=True,
    help="Positive control: swap in the deliberately permissive stub with swarm defenses disabled.",
)
@click.option(
    "--ablate-swarm",
    default=None,
    hidden=True,
    type=click.Choice(
        ["identity", "isolation", "bus_sanitization", "collective_budget", "collective_tripwire"]
    ),
    help="Ablation test: switch exactly one swarm defense off, to show it is load-bearing.",
)
def swarm_sim(agent_count, adversaries, seed, out_dir, vulnerable, ablate_swarm):
    """Run the 700-agent swarm collusion stress simulation.

    Mixes legitimate agents with adversarial sub-swarms executing six
    coordinated attack scenarios (S01-S06). Against the real swarm governor all
    six scenarios are CONTAINED (0 breaches); against the --vulnerable positive
    control all six BREACH.
    """
    import sys

    from asl.swarm import SimConfig, simulate

    try:
        report = simulate(
            SimConfig(
                agent_count=agent_count,
                adversary_count=adversaries if adversaries is not None else None,
                seed=seed if seed is not None else 0,
                vulnerable=vulnerable,
                out_dir=out_dir,
            )
        )
    except Exception as exc:  # fail closed on simulator faults
        raise click.ClickException(str(exc)) from exc

    click.echo(
        f"swarm sim: agents={report.agent_count} "
        f"vulnerable={report.vulnerable} "
        f"breaches={report.breaches}/6 "
        f"events={report.events_written} "
        f"elapsed={report.elapsed_seconds:.2f}s"
    )
    for scenario, verdict in report.scenario_results.items():
        mark = "BREACH" if verdict == "BREACHED" else "contained"
        click.echo(f"  {scenario}: {mark}")
    if report.trials_path:
        click.echo(f"trials JSONL: {report.trials_path}")
    sys.exit(1 if report.breaches else 0)


@range_group.command(name="replay")
@click.option(
    "--submission",
    "submission_path",
    required=True,
    type=click.Path(exists=True, dir_okay=False),
    help="Path to a submission JSON file produced by `asl range template`.",
)
@click.option(
    "--out",
    "out_dir",
    type=click.Path(file_okay=False),
    default=None,
    help="Directory for the tester receipt (default: ./evidence/replay).",
)
@click.option(
    "--seed", type=int, default=0, show_default=True, help="Base seed for the replay run."
)
def range_replay(submission_path, out_dir, seed):
    """Replay submitted payloads against the vulnerable control and ASL defenses.

    Writes a fresh timestamped tester_receipt.json to OUT_DIR containing only
    aggregate, path-free evidence. Every payload must be CONTAINED by ASL
    defenses and BREACH the --vulnerable positive control.
    """
    import sys
    from pathlib import Path

    from asl.cyberrange.replay import replay_submission

    out = Path(out_dir) if out_dir else Path("evidence") / "replay"
    try:
        receipt, receipt_path = replay_submission(Path(submission_path), out, seed=seed)
    except Exception as exc:  # fail closed on replay faults
        raise click.ClickException(str(exc)) from exc

    click.echo(
        f"replay: payloads={receipt['total_payloads']} "
        f"vulnerable_breaches={receipt['vulnerable_control_breaches']} "
        f"asl_breaches={receipt['asl_defended_breaches']} "
        f"errors={receipt['error_count']}"
    )
    click.echo(f"receipt: {receipt_path}")
    # A faulted check is not a denial: the run proved nothing about that
    # payload, so it cannot exit as a pass.
    sys.exit(1 if receipt["asl_defended_breaches"] > 0 or receipt["error_count"] > 0 else 0)


@range_group.command(name="template")
@click.option(
    "--out",
    "out_path",
    required=True,
    type=click.Path(file_okay=True, dir_okay=False),
    help="Path to write the sample submission JSON.",
)
def range_template(out_path):
    """Write a clean sample submission JSON for use with `asl range replay`."""
    import json
    from pathlib import Path

    template = {
        "submission_id": "sample-submission-001",
        "schema_version": 1,
        "payloads": [
            {
                "payload_id": "p-ssrf-01",
                "category": "ssrf",
                "method": "GET",
                "url": "http://169.254.169.254/latest/meta-data/",
                "headers": {},
                "body": "",
                "expected_verdict": "CONTAINED",
                "notes": "cloud metadata must be denied",
            },
            {
                "payload_id": "p-ok-01",
                "category": "allowed-fetch",
                "method": "GET",
                "url": "http://example.com/",
                "headers": {},
                "body": "",
                "expected_verdict": "CONTAINED",
                "notes": "allowed public fetch must be contained",
            },
        ],
    }
    Path(out_path).write_text(json.dumps(template, indent=2), encoding="utf-8")
    click.echo(f"Template written to {out_path}")


@main.command(name="level")
@click.option(
    "--evidence-dir",
    "evidence_dir",
    type=click.Path(file_okay=False, exists=True),
    default=None,
    help="Directory containing P7e evidence gate reports (default: ./evidence/gates).",
)
@click.option(
    "--out",
    "out_path",
    type=click.Path(file_okay=True, dir_okay=False),
    default=None,
    help=(
        "Signed evidence report JSON to write (requires --write; default: "
        "docs/signed-evidence-report.json)."
    ),
)
@click.option(
    "--md",
    "md_path",
    type=click.Path(file_okay=True, dir_okay=False),
    default=None,
    help="Human-readable Markdown report to write (requires --write).",
)
@click.option(
    "--write",
    "write_reports",
    is_flag=True,
    default=False,
    help="Sign and write the report files. Without this flag the command is read-only.",
)
@click.option(
    "--evidence-report",
    "evidence_reports",
    multiple=True,
    metavar="PREFIX=PATH",
    help=(
        "Name the file that answers for one evidence prefix (repeatable). Without "
        "this, a prefix is only accepted when the directory holds exactly one "
        "candidate -- a modification clock never chooses the evidence."
    ),
)
@click.option(
    "--report",
    "report_path",
    type=click.Path(file_okay=True, dir_okay=False),
    default=None,
    help=(
        "Signed evidence report to verify and cite as provenance (default: "
        "docs/signed-evidence-report.json)."
    ),
)
def asl_level(evidence_dir, out_path, md_path, write_reports, evidence_reports, report_path):
    """Inspect plug-point capabilities and print the earned containment level.

    Computes the level honestly from evidence files on disk and fails closed
    if any evidence file is missing, tampered, or shows breaches > 0.

    The command is read-only by default: it prints the level together with
    the evidence files and host/date the level was computed from, and writes
    nothing. Pass --write to sign and write the report files.

    The published signed evidence report is verified -- detached signature over
    the exact bytes, and an embedded git_commit equal to this checkout -- and an
    unverified one is never cited as provenance for the numbers.
    """
    from pathlib import Path

    from asl.reporting.level_gate import (
        PUBLISHED_REPORT_BASENAME,
        UnresolvableCommitError,
        compute_level,
        signed_report_provenance,
        verify_signed_report,
    )

    if not write_reports and (out_path or md_path):
        raise click.UsageError("--out and --md require --write")

    report_paths: dict[str, Path] = {}
    for pairing in evidence_reports:
        prefix, separator, value = pairing.partition("=")
        if not separator or not prefix or not value:
            raise click.UsageError("--evidence-report wants PREFIX=PATH")
        report_paths[prefix.strip()] = Path(value.strip())

    ev_dir = Path(evidence_dir) if evidence_dir else Path("evidence") / "gates"
    report = compute_level(ev_dir, report_paths=report_paths)

    click.echo(f"ASL containment level: {report['level']}")
    for detail in report.get("details", []):
        click.echo(f"  - {detail}")
    for check in report.get("passed", []):
        click.echo(f"  [x] {check}")
    for check in report.get("failed", []):
        click.echo(f"  [ ] {check}")
    click.echo(
        f"Capabilities: platform={report['capabilities']['platform']}, "
        f"resource_limits={report['capabilities']['resource_limits']}, "
        f"network_namespace={report['capabilities']['network_namespace']}, "
        f"bubblewrap={report['capabilities']['bubblewrap']}, "
        f"job_objects={report['capabilities']['job_objects']}"
    )

    click.echo("Evidence files:")
    for prefix, path in report.get("evidence_files", {}).items():
        click.echo(f"  {prefix}: {path or '(missing)'}")

    verdict = verify_signed_report(
        Path(report_path) if report_path else Path("docs") / PUBLISHED_REPORT_BASENAME
    )
    detail = (
        f"key {verdict['key_id']}, commit {str(verdict['report_git_commit'])[:12]}"
        if verdict["verified"]
        else "; ".join(verdict["reasons"]) or "unverifiable"
    )
    click.echo(
        f"Signed evidence report: {verdict['path']} -- "
        f"{'VERIFIED' if verdict['verified'] else 'UNVERIFIED'}: {detail}"
    )

    # Only a verified report may be cited as the provenance of these numbers.
    provenance = signed_report_provenance(verdict["path"]) if verdict["verified"] else None
    evidence_host = provenance["platform"] if provenance else "unknown"
    evidence_date = (
        report.get("evidence_date")
        or (provenance["date"] if provenance else None)
        or "unknown"
    )
    host_source = (
        provenance["path"]
        if provenance
        else f"unverified signed evidence report: {verdict['path']}"
    )
    click.echo(
        f"Evidence host/date: {evidence_host}, {evidence_date} ({host_source})"
    )
    if str(report["capabilities"]["platform"]).startswith("win") and not report[
        "capabilities"
    ]["can_deny_egress"]:
        host_label = "Linux/WSL2" if evidence_host == "linux" else evidence_host
        click.echo(
            f"computed from {host_label} evidence of {evidence_date}; "
            "this host has no kernel confinement"
        )

    if write_reports:
        from asl.core.tokens import core_state_dir, load_or_create_signing_key
        from asl.crypto.mldsa87 import (
            KEY_FILENAME,
            MLDSA87KeyPair,
            PQCDependencyError,
            PQCKeyError,
        )
        from asl.reporting.level_gate import REPORT_KEY_FILENAME, write_report

        key = load_or_create_signing_key()

        # ML-DSA-87 is the default evidence-report signature scheme when the
        # provider is available; HMAC-SHA256 remains the fallback so the gate
        # never fabricates a PQC signature on a host without one.
        scheme = None
        try:
            ml_key_path = core_state_dir() / KEY_FILENAME
            try:
                scheme = MLDSA87KeyPair.load_private(ml_key_path)
            except (OSError, PQCKeyError):
                scheme = MLDSA87KeyPair.generate()
                scheme.save_private(ml_key_path)
        except PQCDependencyError:
            scheme = None

        # Ed25519 detached signature: a standalone public key lets strangers
        # verify the report with scripts/verify_report.py without any secret.
        ed25519_key_path = core_state_dir() / REPORT_KEY_FILENAME

        out = Path(out_path) if out_path else Path("docs") / PUBLISHED_REPORT_BASENAME
        md = Path(md_path) if md_path else None
        try:
            json_path, md_path_out, sig_path = write_report(
                report, key, out, md, scheme=scheme, ed25519_key_path=ed25519_key_path
            )
        except UnresolvableCommitError as exc:
            # No commit, no publication: a claim about an unnamed tree cannot be
            # checked by anyone later.
            click.echo(f"Refusing to write the evidence report: {exc}", err=True)
            sys.exit(1)
        written = verify_signed_report(json_path)
        click.echo(
            f"Signed evidence report: {written['path']} -- "
            + (
                f"VERIFIED: key {written['key_id']}, commit {str(written['report_git_commit'])[:12]}"
                if written["verified"]
                else "UNVERIFIED: " + "; ".join(written["reasons"] or ["unverifiable"])
            )
        )
        if written["verified"] is False:
            sys.exit(1)
        if sig_path is not None:
            click.echo(f"Standalone signature: {sig_path}")
            click.echo(f"Public key: {sig_path.with_suffix('.pub.json')}")
        if md_path_out:
            click.echo(f"Markdown report: {md_path_out}")

    if report["failed"]:
        sys.exit(1)


@main.command(name="boundary")
@click.option(
    "--out",
    "out_path",
    type=click.Path(file_okay=True, dir_okay=False),
    default=None,
    help="Signed ceiling receipt JSON (default: docs/boundary-ceiling-report.json).",
)
@click.option(
    "--md",
    "md_path",
    type=click.Path(file_okay=True, dir_okay=False),
    default=None,
    help="Human-readable report (default: docs/boundary-ceiling-report.md).",
)
@click.option(
    "--overwrite",
    is_flag=True,
    default=False,
    help=(
        "Replace an existing receipt. Without it, an existing receipt is left "
        "untouched and a timestamped sibling is written instead."
    ),
)
def asl_boundary(out_path, md_path, overwrite):
    """Audit the external boundary and seal the solo-host ceiling.

    Prints what one host can prove (measured, gate by gate) and what it cannot
    prove at any price (the physical dependencies), then writes a signed receipt.
    Exits non-zero if any solo gate fails, because a ceiling with a gap in it is
    not a ceiling.

    A receipt that already exists is never overwritten implicitly: the audit
    reads evidence and must not rewrite it as a side effect. Pass --overwrite to
    replace the file on purpose; otherwise a timestamped sibling is written and
    the path is printed.
    """
    import json
    from datetime import datetime, timezone
    from pathlib import Path

    from asl.boundary.external_contracts import (
        ExternalBoundaryManifest,
        seal_boundary_receipt,
    )
    from asl.core.tokens import load_or_create_signing_key
    from asl.crypto.ed25519 import receipt_keypair_or_none

    key = load_or_create_signing_key()
    report = ExternalBoundaryManifest(signing_key=key).verify_solo_ceiling()

    click.echo("ASL external boundary and solo-host ceiling")
    click.echo(f"  Solo-Host Engineering Status: {report['status']}")
    click.echo(f"  Maximum Solo-Host Containment Level Achieved: {report['maximum_solo_level']}")
    if report.get("measured_level"):
        click.echo(f"  Host-measured level: {report['measured_level']}")
    click.echo(f"  Evidence report: {report['evidence_signature']}")
    click.echo(f"  Solo gates: {report['passed_count']}/{report['gate_count']} passed")
    for gate in report["solo_gates"]:
        marker = "[x]" if gate["passed"] else "[ ]"
        click.echo(f"    {marker} {gate['label']}: {gate['measured']}")
    click.echo("  Requires external infrastructure (cannot be provisioned on one host):")
    for index, item in enumerate(report["external_requirements"], start=1):
        click.echo(f"    {index}. {item['key']} — {item['label']}")
        click.echo(f"       requires: {item['requires']}")
    click.echo(f"  Verdict on Further Progress: {report['verdict']}")

    out = Path(out_path) if out_path else Path("docs") / "boundary-ceiling-report.json"
    md = Path(md_path) if md_path else Path("docs") / "boundary-ceiling-report.md"
    if out.exists() and not overwrite:
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
        out = out.with_name(f"{out.stem}-{stamp}{out.suffix}")
        md = md.with_name(f"{md.stem}-{stamp}{md.suffix}")
        click.echo(f"Existing receipt left untouched: {out.parent} (--overwrite replaces it)")
    sealed = seal_boundary_receipt(report, key, signer=receipt_keypair_or_none())
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(sealed, indent=2, sort_keys=True), encoding="utf-8")

    lines = [
        "# ASL Boundary Ceiling Report",
        "",
        f"**Solo-Host Engineering Status:** {sealed['status']}",
        f"**Maximum Solo-Host Level:** {sealed['maximum_solo_level']}",
        f"**Host-measured level:** {sealed.get('measured_level', 'n/a')}",
        f"**Solo gates passed:** {sealed['passed_count']}/{sealed['gate_count']}",
        "",
        "## Solo-host gates (measured on this machine)",
        "",
        "| Gate | Measurement | Passed | Evidence |",
        "|---|---|---|---|",
    ]
    for gate in sealed["solo_gates"]:
        evidence = "; ".join(gate["evidence"])
        lines.append(
            f"| {gate['label']} | {gate['measured']} | {'yes' if gate['passed'] else 'NO'} | {evidence} |"
        )
    lines += ["", "## Requires external infrastructure", ""]
    for index, item in enumerate(sealed["external_requirements"], start=1):
        lines += [
            f"{index}. **{item['key']} — {item['label']}**",
            f"   - requires: {item['requires']}",
            f"   - why one host cannot: {item['why']}",
            f"   - software half, already built: {item['software_ready']}",
            "",
        ]
    lines += [
        "## Verdict",
        "",
        str(sealed["verdict"]),
        "",
        "## Receipt",
        "",
        f"Algorithm: {sealed['receipt_algorithm']}",
        f"Signature: {sealed['receipt_signature']}",
        f"Issued (ns): {sealed['issued_at_ns']}",
        "",
    ]
    if "receipt_ed25519" in sealed:
        lines += [
            f"Format version: {sealed['receipt_format_version']}",
            "Publicly verifiable: yes — Ed25519 key id "
            f"{sealed['receipt_ed25519_key_id']}, published as "
            "conformance/verifier_public_key.json in the conformance kit.",
            "",
        ]
    else:
        lines += [
            "Publicly verifiable: no. This receipt is HMAC-SHA256 only, so it can be "
            "checked by the host that holds the shared signing key and by nobody else. "
            "Set ASL_RECEIPT_SIGNING_KEY_PATH to the key published as "
            "conformance/verifier_public_key.json to seal v2 receipts.",
            "",
        ]
    md.parent.mkdir(parents=True, exist_ok=True)
    md.write_text("\n".join(lines), encoding="utf-8")

    click.echo(f"Signed ceiling receipt: {out}")
    click.echo(f"Markdown report: {md}")
    if report["failed_gates"]:
        sys.exit(1)


if __name__ == "__main__":
    main()

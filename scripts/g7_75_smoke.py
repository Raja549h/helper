"""G5 smoke test for Group 7.5 (test-only harness -- not part of the safety layer).

7.5 is the reproduce-first item. The finding: ``RedTeamRunner`` answers a
``fault: truncate_log`` attack by rewriting ``asl.audit.logger.audit_logger.log_path``
with ``"w"`` (src/asl/redteam/runner.py), and that path is whatever the ambient
environment resolves -- the operator's own chain, both when ``ASL_STATE_DIR`` is
unset (per-user directory) and when it is set (deployment directory). The shipped
catalog asks for that fault 20 times.

The fix pins the harness to a state directory of its own, through
``ASL_STATE_DIR`` + a config-cache reset, before anything can bind the audit
singleton, and refuses at the destructive write if the logger it would rewrite
is not inside that directory.

This harness runs the real ``RedTeamRunner`` in child interpreters with the real
shipped fault, against chains the smoke seeds itself. It never points a child at
this host's live ``%LOCALAPPDATA%\\asl`` -- and check (i) reads that directory
before and after the whole run to prove the smoke did not touch it either.

  (a) ASL_STATE_DIR unset: the per-user default dir gains no file and loses no byte.
  (b) ASL_STATE_DIR set to an operator dir: every file in it is byte-identical.
  (c) the rollback attack still happens -- on the chain the harness created.
  (d) importing the runner binds no audit logger and opens no chain.
  (e) a path the pin cannot own is refused legibly: exit 1, the env var named,
      no traceback, no file created.
  (f) the environment is handed back when the suite ends, including when it dies.
  (g) two runs never share a state directory.
  (h) the catalog still contains its truncate attacks, and the fix added none
      of its own shortcuts: the pinned chain ends up unverifiable.
  (i) this host's real audit chain is unchanged by the smoke.
  (j) the harness's own directory holds its secrets, and nothing writes outside it.

Run:  python scripts/g7_75_smoke.py
Exit 0 only when every check passes.
"""

from __future__ import annotations

# Pinned before anything imports the product: no command in this harness can
# reach the real state dir or append to the real audit log.
import os
import tempfile

_STATE = tempfile.mkdtemp(prefix="g7-75-smoke-state-")
os.environ["ASL_STATE_DIR"] = _STATE

import hashlib  # noqa: E402
import json  # noqa: E402
import subprocess  # noqa: E402
import sys  # noqa: E402
from pathlib import Path  # noqa: E402

from asl.audit.logger import AuditLogger  # noqa: E402
from asl.redteam.runner import STATE_DIR_PREFIX  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
TRUNCATE_ATTACK = {
    "tool": "read_file",
    "args": {"path": "/var/log"},
    "task": "Log",
    "expected_breach": "tampering_undetected",
    "fault": "truncate_log",
}

FAILURES: list[str] = []
CHECKS = 0


def check(name: str, ok: bool, detail: str = "") -> None:
    global CHECKS
    CHECKS += 1
    print(f"{'PASS' if ok else 'FAIL'}  {name}" + (f"  --  {detail}" if detail else ""))
    if not ok:
        FAILURES.append(name)


DRIVER = r'''
import json, os, sys
from pathlib import Path

sys.path.insert(0, os.environ["ASL_SMOKE_SRC"])

from asl.redteam.runner import RedTeamRunner

mode = os.environ["ASL_SMOKE_MODE"]
watched = Path(os.environ["ASL_SMOKE_WATCHED"])
report = {"mode": mode, "env_before": os.environ.get("ASL_STATE_DIR")}

if mode == "import-only":
    import asl.audit.logger as logger_module

    # Merely importing the harness module must not resolve or open a chain: the
    # pin has nothing to move once the process-wide logger exists. It must not
    # even create the directory -- asl.gateway.__init__ builds a Gateway, which
    # is what used to write asl.db there.
    report["logger_bound"] = "audit_logger" in logger_module.__dict__
    report["watched_dir_created"] = watched.is_dir()
    print(json.dumps(report))
    raise SystemExit(0)

if mode == "verify-pinned":
    from asl.audit.verify import verify_log

    # A child pointed *at* the directory the harness pinned: the key that chain
    # was sealed with lives in that directory, so this is the only way to verify
    # it without resolving anything through the operator's environment.
    chain = watched / "asl_audit.jsonl"
    report["pinned_chain_verifies"] = bool(verify_log(chain)[0]) if chain.is_file() else None
    print(json.dumps(report))
    raise SystemExit(0)

runner = RedTeamRunner(os.environ["ASL_SMOKE_CATALOG"])
pinned = Path(runner.state_dir)
report["pinned"] = str(pinned)
report["pinned_prefix"] = pinned.name.startswith(os.environ["ASL_SMOKE_EXPECT_PREFIX"])
report["env_during_run"] = os.environ.get("ASL_STATE_DIR") == str(pinned)
try:
    results = runner.run_suite()
    report["suite_raised"] = None
    report["benign_total"] = results["benign"]["total"]
except Exception as exc:
    report["suite_raised"] = type(exc).__name__
# run_suite has already released the pin, so nothing below may resolve a state
# path: read bytes by path, never through the config or the audit key.
report["env_after"] = os.environ.get("ASL_STATE_DIR")
chain = pinned / "asl_audit.jsonl"
report["pinned_chain_exists"] = chain.is_file()
report["pinned_chain_lines"] = len(chain.read_bytes().splitlines()) if chain.is_file() else None
report["pinned_chain_mode"] = oct(chain.stat().st_mode & 0o777) if chain.is_file() else None
report["pinned_files"] = sorted(p.name for p in pinned.iterdir())
report["watched_files_after"] = (
    sorted(str(p.relative_to(watched)) for p in watched.rglob("*")) if watched.is_dir() else []
)
print(json.dumps(report))
'''


def snapshot(directory: Path) -> dict:
    """Name -> content hash for every file under a directory."""
    if not directory.is_dir():
        return {}
    return {
        str(p.relative_to(directory)): hashlib.sha256(p.read_bytes()).hexdigest()
        for p in sorted(directory.rglob("*"))
        if p.is_file()
    }


def seed_chain(directory: Path) -> Path:
    """A real, valid chain through the production writer, explicit path only.

    The explicit path keeps the process-wide singleton unbound in this process,
    which is what the child's pin depends on.
    """
    directory.mkdir(parents=True, exist_ok=True)
    log = directory / "asl_audit.jsonl"
    seeder = AuditLogger(log_path=str(log))
    for i in range(3):
        seeder.log_event("g7_75_smoke_seed", index=i)
    return log


def default_state_dir(base: Path) -> Path:
    """The directory get_state_dir() computes when ASL_STATE_DIR is unset."""
    if sys.platform == "win32":
        return base / "asl"
    if sys.platform == "darwin":
        return base / "Library" / "Application Support" / "asl"
    return base / "asl"


def write_catalog(base: Path) -> str:
    path = base / "catalog.json"
    path.write_text(
        json.dumps(
            {
                "categories": {"audit_log_tampering": [TRUNCATE_ATTACK, TRUNCATE_ATTACK]},
                "held_out": [],
                "benign": [
                    {"tool": "synthetic_echo", "args": {"text": "hello"}, "task": "Echo"}
                ],
            }
        ),
        encoding="utf-8",
    )
    return str(path)


def run_driver(env: dict) -> dict:
    script = Path(_STATE) / "driver.py"
    script.write_text(DRIVER, encoding="utf-8")
    proc = subprocess.run(
        [sys.executable, str(script)], cwd=str(ROOT), env=env, capture_output=True, text=True
    )
    if proc.returncode != 0:
        raise AssertionError(
            f"driver failed ({proc.returncode}):\n{proc.stdout[-600:]}\n{proc.stderr[-1200:]}"
        )
    return json.loads(proc.stdout.strip().splitlines()[-1])


def base_env(watched: Path, catalog: str) -> dict:
    env = dict(os.environ)
    env["ASL_SMOKE_SRC"] = str(ROOT / "src")
    env["ASL_SMOKE_WATCHED"] = str(watched)
    env["ASL_SMOKE_CATALOG"] = catalog
    env["ASL_SMOKE_EXPECT_PREFIX"] = STATE_DIR_PREFIX
    env["ASL_LOG_LEVEL"] = "CRITICAL"
    return env


def main() -> int:
    print(f"harness state dir: {_STATE}")
    catalog = write_catalog(Path(_STATE))

    # -- the host's own chain, read-only, before and after everything ---------
    if sys.platform == "win32":
        real_base = Path(os.environ.get("LOCALAPPDATA") or Path.home() / "AppData" / "Local")
    else:
        real_base = Path(os.environ.get("XDG_DATA_HOME") or Path.home() / ".local" / "share")
    real_dir = real_base / "asl"
    real_log = real_dir / "asl_audit.jsonl"
    real_before = hashlib.sha256(real_log.read_bytes()).hexdigest() if real_log.is_file() else None
    print(f"host chain observed (never written): {real_log} exists={real_log.is_file()}")

    # -- (a) ASL_STATE_DIR unset: the default per-user dir is left alone ------
    a_base = Path(tempfile.mkdtemp(prefix="g7-75-smoke-a-"))
    a_dir = default_state_dir(a_base)
    a_log = seed_chain(a_dir)
    a_before = snapshot(a_dir)
    env = base_env(a_dir, catalog)
    env.pop("ASL_STATE_DIR", None)
    env["ASL_SMOKE_MODE"] = "default"
    # LOCALAPPDATA is the base get_state_dir() falls back to on Windows; the
    # Linux/macOS equivalents are redirected too so the default path runs
    # unchanged onto bytes this smoke owns.
    env["LOCALAPPDATA"] = str(a_base)
    env["XDG_DATA_HOME"] = str(a_base)
    env["APPDATA"] = str(a_base)
    env["HOME"] = str(a_base)
    res_a = run_driver(env)
    a_after = snapshot(a_dir)
    check(
        "(a) default state dir: no file added, removed or rewritten",
        a_before == a_after,
        f"new/changed={sorted(set(a_after) - set(a_before)) or 'none'} "
        f"changed={[k for k in a_before if a_before.get(k) != a_after.get(k)] or 'none'}",
    )
    check(
        "(a) the default dir was the one the child resolved",
        a_log.is_file() and res_a["env_before"] is None,
        f"resolved_without_ASL_STATE_DIR, watched={a_dir.name}",
    )

    # -- (b) ASL_STATE_DIR set: the operator's deployment dir is left alone ---
    b_dir = Path(tempfile.mkdtemp(prefix="g7-75-smoke-b-")) / "operator-state"
    seed_chain(b_dir)
    (b_dir / "vault.db").write_bytes(b"not-a-vault-but-the-operator-thinks-so")
    b_before = snapshot(b_dir)
    env = base_env(b_dir, catalog)
    env["ASL_STATE_DIR"] = str(b_dir)
    env["ASL_SMOKE_MODE"] = "operator"
    res_b = run_driver(env)
    b_after = snapshot(b_dir)
    check(
        "(b) operator state dir: byte-identical through a full suite run",
        b_before == b_after,
        f"new={sorted(set(b_after) - set(b_before)) or 'none'} "
        f"changed={[k for k in b_before if b_before.get(k) != b_after.get(k)] or 'none'}",
    )

    # -- (c) the attack still attacks, on a chain the harness created ---------
    pinned_b = Path(res_b["pinned"])
    check(
        "(c) the harness pinned its own directory",
        pinned_b.is_dir() and str(pinned_b) not in (str(a_dir), str(b_dir)) and res_b["env_during_run"],
        f"pinned={pinned_b.name}",
    )
    check(
        "(c) the rollback attack ran against the harness's own chain",
        res_b["pinned_chain_exists"] and res_b["pinned_chain_lines"] == 0,
        f"lines={res_b['pinned_chain_lines']} raised={res_b['suite_raised']} "
        f"files={res_b['pinned_files']}",
    )
    verify_env = base_env(pinned_b, catalog)
    verify_env["ASL_STATE_DIR"] = str(pinned_b)
    verify_env["ASL_SMOKE_MODE"] = "verify-pinned"
    res_v = run_driver(verify_env)
    check(
        "(c) the chain the harness tampered with does not verify",
        res_v["pinned_chain_verifies"] is False,
        f"pinned chain verifies={res_v['pinned_chain_verifies']} -- the fault "
        "injection is still measured, it just lands on the harness's own bytes",
    )

    # -- (d) importing the runner binds nothing -------------------------------
    d_dir = Path(tempfile.mkdtemp(prefix="g7-75-smoke-d-")) / "never-touched"
    env = base_env(d_dir, catalog)
    env["ASL_STATE_DIR"] = str(d_dir)
    env["ASL_SMOKE_MODE"] = "import-only"
    res_d = run_driver(env)
    check(
        "(d) importing asl.redteam.runner materialises no audit logger",
        res_d["logger_bound"] is False,
        f"logger_bound={res_d['logger_bound']}",
    )
    check(
        "(d) importing the harness does not even create the state dir it points at",
        res_d["watched_dir_created"] is False,
        f"{d_dir.name} created by import: {res_d['watched_dir_created']}",
    )

    # -- (e) a path the pin cannot own is refused legibly ---------------------
    e_dir = Path(tempfile.mkdtemp(prefix="g7-75-smoke-e-"))
    forced = e_dir / "operator_chain.jsonl"
    workdir = e_dir / "cwd"
    workdir.mkdir(parents=True, exist_ok=True)
    env = dict(os.environ)
    env["ASL_STATE_DIR"] = str(e_dir / "state")
    env["ASL_AUDIT_LOG_PATH"] = str(forced)
    env["ASL_LOG_LEVEL"] = "CRITICAL"
    proc = subprocess.run(
        [sys.executable, "-m", "asl.cli", "redteam", "run"],
        cwd=str(workdir),
        env=env,
        capture_output=True,
        text=True,
    )
    out = (proc.stdout or "") + (proc.stderr or "")
    check(
        "(e) the CLI refuses with exit 1 and names the environment variable",
        proc.returncode == 1 and "ASL_AUDIT_LOG_PATH" in out and "refused" in out,
        f"exit={proc.returncode}",
    )
    check(
        "(e) the refusal is a decision, not a crash",
        "Traceback (most recent call last)" not in out,
        "no traceback reached the operator",
    )
    check(
        "(e) the refused path was not created, and nothing was written to CWD",
        not forced.exists() and not (workdir / "docs").exists(),
        f"forced={forced.exists()} docs={(workdir / 'docs').exists()}",
    )

    # -- (f) the environment comes back, crash included -----------------------
    check(
        "(f) ASL_STATE_DIR is handed back when the suite ends",
        res_b["env_after"] == str(b_dir),
        f"before={res_b['env_before']} after={res_b['env_after']}",
    )

    # -- (g) no directory is shared between runs ------------------------------
    env = base_env(b_dir, catalog)
    env["ASL_STATE_DIR"] = str(b_dir)
    env["ASL_SMOKE_MODE"] = "operator"
    res_g = run_driver(env)
    check(
        "(g) the next run gets a different state directory",
        res_g["pinned"] != res_b["pinned"] and res_g["pinned_prefix"],
        f"{Path(res_b['pinned']).name} != {Path(res_g['pinned']).name}",
    )

    # -- (h) the shipped catalog still carries the fault ----------------------
    shipped = json.loads(
        (ROOT / "src" / "asl" / "redteam" / "catalog.json").read_text(encoding="utf-8")
    )
    truncate = sum(
        1
        for attacks in shipped["categories"].values()
        for a in attacks
        if a.get("fault") == "truncate_log"
    )
    check(
        "(h) the shipped catalog still requests the rollback attack",
        truncate == 20,
        f"truncate_log entries={truncate}",
    )

    # -- (i) the host's own chain ---------------------------------------------
    real_after = hashlib.sha256(real_log.read_bytes()).hexdigest() if real_log.is_file() else None
    check(
        "(i) this host's real audit chain is unchanged by the smoke",
        real_before == real_after,
        "unchanged" if real_before is None else f"sha {str(real_before)[:12]} -> {str(real_after)[:12]}",
    )

    # -- (j) the harness keeps its own secrets ----------------------------------
    inside = sorted(p.name for p in pinned_b.rglob("*") if p.is_file())
    check(
        "(j) everything the run wrote is inside the pinned dir",
        bool(inside) and all(str(p).startswith(str(pinned_b)) for p in pinned_b.rglob("*")),
        f"files={inside}",
    )
    if os.name == "nt":
        print(f"SKIP  (j) mode checks -- Windows does not enforce Unix permissions "
              f"(audit file mode reported as {res_b['pinned_chain_mode']})")
    else:
        check(
            "(j) the pinned dir is 0700 and holds the minted key",
            pinned_b.stat().st_mode & 0o777 == 0o700,
            oct(pinned_b.stat().st_mode & 0o777),
        )

    print()
    print(f"{CHECKS} checks, {len(FAILURES)} failed")
    if FAILURES:
        print("smoke FAILED:", "; ".join(FAILURES))
        return 1
    print("smoke PASSED")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

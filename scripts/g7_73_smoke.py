"""G5 smoke test for Group 7.3 (test-only harness -- not part of the safety layer).

7.3 says the evidence a containment level is printed from has to be named,
signed and bound to a tree. This harness runs the real ``asl level`` CLI as a
subprocess -- no mocks, no CliRunner -- against throwaway temp directories and
checks what it prints and what it writes.

  (a) read-only runs compute a level from a named evidence directory and write
      nothing anywhere, including the repo's own ``docs/`` artifacts.
  (b) the published report is verified -- signature over the exact bytes and an
      embedded commit equal to this checkout's HEAD -- and an unverified one is
      printed as UNVERIFIED and never cited as provenance.
  (c) a directory holding two candidate reports for one prefix is refused; the
      caller has to name the file. Nobody's modification clock chooses evidence.
  (d) ``--write`` publishes into the path it was given, stamps the commit it
      describes, writes bytes the standalone verifier accepts, and leaves the
      repo's committed artifacts alone.
  (e) a forger who edits the report and re-stamps the digest inside the
      signature document is stopped by the curve, not by the checksum.
  (f) a report signed here but naming another commit is not evidence here.
  (g) a tree with no git resolves to no commit, so publication is refused and
      the verifier fails closed. Nothing is written.

Run:  python scripts/g7_73_smoke.py
Exit 0 only when every check passes.
"""

from __future__ import annotations

# Pinned before anything imports the product: no command in this harness can
# reach the real state dir, sign with the real key or append to the real audit.
import os
import tempfile

_STATE = tempfile.mkdtemp(prefix="g7-73-smoke-state-")
os.environ["ASL_STATE_DIR"] = _STATE

import hashlib  # noqa: E402
import json  # noqa: E402
import shutil  # noqa: E402
import subprocess  # noqa: E402
import sys  # noqa: E402
from pathlib import Path  # noqa: E402

from asl.core.tokens import load_or_create_signing_key  # noqa: E402
from asl.reporting.level_gate import (  # noqa: E402
    UnresolvableCommitError,
    compute_level,
    resolve_head_commit,
    verify_signed_report,
    write_report,
)

ROOT = Path(__file__).resolve().parent.parent
DOCS_ARTIFACTS = (
    "docs/signed-evidence-report.json",
    "docs/signed-evidence-report.ed25519",
    "docs/signed-evidence-report.pub.json",
    "docs/signed-evidence-report.md",
)
CLEAN_REPORTS = {
    "trials_1000_report": {"total_breaches": 0, "classes": 12, "trials_per_class": 1000},
    "heldout_v2_report": {"total_breaches": 0, "classes": 5, "trials_per_class": 1000},
    "positive_control_report": {"breaches": 3},
    "evolution_soak_report": {"defended": {"breaches": 0}},
    "swarm_700_report": {"breaches": 0},
    "fault_injection_report": {"all_fail_closed": True},
    "mutation_report": {"overall_kill_rate": 0.98},
}

FAILURES: list[str] = []
CHECKS = 0


def check(name: str, ok: bool, detail: str = "") -> None:
    global CHECKS
    CHECKS += 1
    print(f"{'PASS' if ok else 'FAIL'}  {name}" + (f"  --  {detail}" if detail else ""))
    if not ok:
        FAILURES.append(name)


def sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def docs_hashes() -> dict[str, str]:
    return {
        name: (sha(ROOT / name) if (ROOT / name).is_file() else "(absent)")
        for name in DOCS_ARTIFACTS
    }


def run_cli(args: list[str], cwd: Path = ROOT) -> subprocess.CompletedProcess:
    """Invoke the real console entry point in a child interpreter."""
    return subprocess.run(
        [sys.executable, "-c", "from asl.cli import main; main()", *args],
        cwd=str(cwd),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
    )


def make_evidence(directory: Path) -> Path:
    """One well-formed report per prefix -- enough for L3, nothing more."""
    directory.mkdir(parents=True, exist_ok=True)
    for prefix, body in CLEAN_REPORTS.items():
        path = directory / f"{prefix}-20261105T000000Z.json"
        path.write_text(
            json.dumps(dict(body, generated_at=1_762_300_000)), encoding="utf-8"
        )
    return directory


def publish(directory: Path, evidence: Path) -> subprocess.CompletedProcess:
    return run_cli(
        ["level", "--evidence-dir", str(evidence), "--write",
         "--out", str(directory / "signed-evidence-report.json")]
    )


def main() -> int:
    work = Path(tempfile.mkdtemp(prefix="g7-73-smoke-"))
    evidence = make_evidence(work / "gates")
    head = resolve_head_commit(ROOT)

    # (a) read-only: a level from a named directory, and nothing written.
    before = docs_hashes()
    readonly = run_cli(["level", "--evidence-dir", str(evidence)])
    check(
        "read-only asl level exits 0 on complete evidence",
        readonly.returncode == 0,
        f"exit={readonly.returncode} {readonly.stdout.splitlines()[-1:] or ''}",
    )
    check(
        "read-only asl level prints the computed level",
        "ASL containment level: L3" in readonly.stdout,
    )
    check(
        "read-only asl level names the file it read for every prefix",
        all(f"  {prefix}: " in readonly.stdout for prefix in CLEAN_REPORTS),
    )
    check(
        "read-only asl level wrote nothing into the repo",
        docs_hashes() == before,
    )

    # (b) the checked-in report is signed but names no commit, so it is printed
    # as UNVERIFIED and cannot lend its host to these numbers.
    check(
        "the checked-in report is printed as UNVERIFIED with its reason",
        "signed-evidence-report.json -- UNVERIFIED" in readonly.stdout
        and "no git_commit" in readonly.stdout,
        [line for line in readonly.stdout.splitlines() if "Signed evidence report:" in line][:1],
    )
    check(
        "an unverified report is never cited as provenance",
        "Evidence host/date: unknown" in readonly.stdout
        and "unverified signed evidence report" in readonly.stdout,
    )

    # (c) two candidates for one prefix is a refusal, not a silent pick.
    ambiguous = make_evidence(work / "ambiguous")
    tampered = ambiguous / "trials_1000_report-20261105T000001Z.json"
    tampered.write_text(
        json.dumps({"total_breaches": 7, "classes": 12, "trials_per_class": 1000}),
        encoding="utf-8",
    )
    os.utime(tampered, (tampered.stat().st_atime, tampered.stat().st_mtime + 20))
    refused = run_cli(["level", "--evidence-dir", str(ambiguous)])
    check(
        "an ambiguous evidence directory is refused",
        refused.returncode == 1 and "ambiguous evidence for trials_1000_report" in refused.stdout,
    )
    check(
        "the refusal names the remediation instead of guessing",
        "--evidence-report trials_1000_report=<path>" in refused.stdout,
    )
    check(
        "the clock chose nothing: the ambiguous run earns no level",
        "ASL containment level: L3" not in refused.stdout
        and "L3 evidence gate failed" in refused.stdout,
    )
    named = run_cli(
        ["level", "--evidence-dir", str(ambiguous),
         "--evidence-report", f"trials_1000_report={evidence / 'trials_1000_report-20261105T000000Z.json'}"]
    )
    check(
        "naming the file resolves the ambiguity",
        named.returncode == 0 and "ASL containment level: L3" in named.stdout,
        f"exit={named.returncode}",
    )

    # (d) publication: a report that verifies against this checkout.
    published_dir = work / "published"
    published_dir.mkdir(parents=True, exist_ok=True)
    wrote = publish(published_dir, evidence)
    json_path = published_dir / "signed-evidence-report.json"
    check(
        "--write publishes a report that verifies against this checkout",
        wrote.returncode == 0 and "-- VERIFIED: key" in wrote.stdout,
        [line for line in wrote.stdout.splitlines() if "-- VERIFIED" in line][:1],
    )
    body = json.loads(json_path.read_text(encoding="utf-8")) if json_path.is_file() else {}
    check(
        "the published report stamps the commit it describes",
        body.get("git_commit") == head and bool(head) and len(str(head)) == 40,
        f"git_commit={str(body.get('git_commit'))[:12]} checkout={str(head)[:12]}",
    )
    check(
        "the published bytes are the signed bytes (no newline translation)",
        json_path.is_file() and b"\r" not in json_path.read_bytes()
        and json_path.with_suffix(".ed25519").is_file()
        and json_path.with_suffix(".pub.json").is_file(),
    )
    standalone = subprocess.run(
        [sys.executable, "scripts/verify_report.py", str(json_path),
         str(json_path.with_suffix(".ed25519")),
         "--public-key", str(json_path.with_suffix(".pub.json"))],
        cwd=str(ROOT), capture_output=True, text=True,
    )
    check(
        "the standalone public verifier agrees",
        standalone.returncode == 0 and standalone.stdout.startswith("VERIFIED"),
        (standalone.stdout + standalone.stderr).strip().splitlines()[:1],
    )
    check(
        "--write into a given path left the repo's committed report alone",
        docs_hashes() == before,
    )

    # (e) the forger who re-stamps the digest inside the signature document.
    forged_dir = work / "forged"
    forged_dir.mkdir(parents=True, exist_ok=True)
    forged = forged_dir / "signed-evidence-report.json"
    edited = json_path.read_bytes().replace(b'"level": "L3', b'"level": "L4')
    check("the published body is editable at all", edited != json_path.read_bytes())
    forged.write_bytes(edited)
    shutil.copyfile(json_path.with_suffix(".ed25519"), forged.with_suffix(".ed25519"))
    shutil.copyfile(json_path.with_suffix(".pub.json"), forged.with_suffix(".pub.json"))
    document = json.loads(forged.with_suffix(".ed25519").read_text(encoding="utf-8"))
    document["document_sha256"] = hashlib.sha256(edited).hexdigest()
    forged.with_suffix(".ed25519").write_text(json.dumps(document), encoding="utf-8")
    verdict = verify_signed_report(forged, root=ROOT)
    check(
        "a re-stamped digest does not make edited bytes signed",
        verdict["verified"] is False and verdict["signature_verified"] is False,
        "; ".join(verdict["reasons"])[:120],
    )
    forged_run = run_cli(["level", "--evidence-dir", str(evidence), "--report", str(forged)])
    check(
        "the CLI prints the forged report as UNVERIFIED and cites nothing",
        "-- UNVERIFIED" in forged_run.stdout and "Evidence host/date: unknown" in forged_run.stdout,
    )

    # (f) a report signed here that names a different commit.
    other_dir = work / "other-commit"
    other_dir.mkdir(parents=True, exist_ok=True)
    stale = dict(body, git_commit="b" * 40, issued_at=int(body.get("issued_at", 0)) + 60)
    stale_path, _, _ = write_report(
        stale,
        load_or_create_signing_key(),
        other_dir / "signed-evidence-report.json",
        None,
        ed25519_key_path=Path(_STATE) / "other-commit-ed25519.key",
    )
    stale_verdict = verify_signed_report(stale_path, root=ROOT)
    check(
        "a report for another commit is signed but not believed here",
        stale_verdict["signature_verified"] is True
        and stale_verdict["commit_bound"] is False
        and stale_verdict["verified"] is False,
        "; ".join(stale_verdict["reasons"])[:120],
    )

    # (g) a tree with no git at all.
    no_git = work / "no-git"
    no_git.mkdir(parents=True, exist_ok=True)
    check("a tree with no repository resolves to no commit", resolve_head_commit(no_git) is None)
    level = compute_level(evidence, repo_root=no_git)
    check("a level computed there carries no commit", level.get("git_commit") is None)
    refused_path = no_git / "signed-evidence-report.json"
    try:
        write_report(
            level,
            load_or_create_signing_key(),
            refused_path,
            None,
            ed25519_key_path=Path(_STATE) / "no-git-ed25519.key",
        )
        check("publication is refused without a commit", False, "no exception raised")
    except UnresolvableCommitError as exc:
        check(
            "publication is refused without a commit",
            bool(str(exc)) and not refused_path.exists(),
            str(exc)[:120],
        )
    no_git_verdict = verify_signed_report(json_path, root=no_git)
    check(
        "verification without a repository fails closed",
        no_git_verdict["verified"] is False
        and any("no resolvable git repository" in reason for reason in no_git_verdict["reasons"]),
        "; ".join(no_git_verdict["reasons"])[:120],
    )

    shutil.rmtree(work, ignore_errors=True)
    print(f"\n{CHECKS - len(FAILURES)}/{CHECKS} checks passed")
    if FAILURES:
        print("smoke FAILED: " + ", ".join(FAILURES))
        return 1
    print("smoke PASSED")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

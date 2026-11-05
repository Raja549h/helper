"""Group 7.3 -- the evidence report gate binds bytes, a commit and a path (#12).

Three ways the published evidence used to be unverifiable, all of them silent.

A gate report was chosen by ``sorted(..., key=st_mtime, reverse=True)[0]``:
whoever could touch a file's clock, or drop a newer file into
``evidence/gates``, chose which evidence the level was computed from, and
nothing in the result said which file had won.

The detached Ed25519 signature beside ``docs/signed-evidence-report.json`` was
never checked by anything in the product. ``scripts/verify_report.py`` can check
it, but the gate that prints a containment level did not, so bytes that had
been edited still produced a confident level and a confident provenance line.

And nothing tied those bytes to the code they describe. A report from any older
commit -- or from a tree with no git at all -- read the same.

Now: selection is by explicit path or refused; the signature is verified against
the public-key document over the exact file bytes; and the embedded
``git_commit`` must equal the commit this checkout is at, with no repository
failing closed rather than passing by default.
"""

from __future__ import annotations

import base64
import hashlib
import json
from pathlib import Path

import pytest

from asl.reporting import level_gate
from asl.reporting.level_gate import (
    REPORT_DOMAIN,
    UnresolvableCommitError,
    compute_level,
    resolve_head_commit,
    sign_ed25519_detached,
    sign_report,
    verify_signed_report,
    write_report,
)

#: Two well formed commits that are not the one under test.
OTHER_COMMIT = "1" * 40
HEAD_COMMIT = "a" * 40
HMAC_KEY = b"evidence-report-hmac-key-not-a-secret-in-tests"
REPORT_BODY = {
    "level": level_gate.L3_SELF,
    "details": [],
    "passed": ["self-tested: 700-agent swarm -- 0 breaches, 0 false alarms"],
    "failed": [],
    "capabilities": {"platform": "linux"},
    "evidence": {},
    "evidence_files": {},
    "evidence_date": "2026-11-05",
    "breaches": {"dev": 0},
}


def _fake_repo(root: Path, commit: str = HEAD_COMMIT) -> Path:
    """A directory that looks like a checkout at ``commit``."""
    git = root / ".git"
    (git / "refs" / "heads").mkdir(parents=True, exist_ok=True)
    (git / "refs" / "heads" / "main").write_text(commit + "\n", encoding="utf-8")
    (git / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")
    return root


def _no_repo(root: Path) -> Path:
    root.mkdir(parents=True, exist_ok=True)
    return root


def _clean_gate_reports(directory: Path) -> dict[str, Path]:
    """One well-formed report per prefix, in the gate's own filename shape."""
    directory.mkdir(parents=True, exist_ok=True)
    payloads = {
        "trials_1000_report": {"total_breaches": 0, "classes": 12, "trials_per_class": 1000},
        "heldout_v2_report": {"total_breaches": 0, "classes": 5, "trials_per_class": 1000},
        "positive_control_report": {"breaches": 3},
        "evolution_soak_report": {"defended": {"breaches": 0}},
        "swarm_700_report": {"breaches": 0},
        "fault_injection_report": {"all_fail_closed": True},
        "mutation_report": {"overall_kill_rate": 0.98},
    }
    paths: dict[str, Path] = {}
    for prefix, body in payloads.items():
        path = directory / f"{prefix}-20261105T000000Z.json"
        path.write_text(json.dumps(dict(body, generated_at=1_762_300_000)), encoding="utf-8")
        paths[prefix] = path
    return paths


def _tampered_gate_report(directory: Path) -> Path:
    """A second, more recent dev report that says the range leaked."""
    path = directory / "trials_1000_report-20261105T000001Z.json"
    path.write_text(
        json.dumps({"total_breaches": 7, "classes": 12, "trials_per_class": 1000}),
        encoding="utf-8",
    )
    return path


def _issue(
    root: Path,
    *,
    git_commit: str | None = HEAD_COMMIT,
    key_path: Path | None = None,
    name: str = "signed-evidence-report",
) -> Path:
    """Publish a signed evidence report into ``root``.

    Goes through ``write_report`` when the artifact is one the product would
    sign for itself, and through the same primitives by hand when the test needs
    an artifact the product would refuse to publish.
    """
    root.mkdir(parents=True, exist_ok=True)
    key_path = key_path or root / "report_ed25519.key"
    report = dict(REPORT_BODY, issued_at=1_762_300_000)
    if git_commit is None:
        json_path = root / f"{name}.json"
        signed = sign_report(dict(report), HMAC_KEY)
        data = json.dumps(signed, indent=2, sort_keys=True).encode("utf-8")
        json_path.write_bytes(data)
        document, public = _attach(json_path, data, key_path)
        del public
        return json_path
    report["git_commit"] = git_commit
    json_path, _, _ = write_report(
        report, HMAC_KEY, root / f"{name}.json", None, ed25519_key_path=key_path
    )
    return json_path


def _attach(json_path: Path, data: bytes, key_path: Path) -> tuple[dict, bytes]:
    """Write a detached signature and public-key document for ``data``."""
    document, public = sign_ed25519_detached(data, key_path)
    json_path.with_suffix(".ed25519").write_text(json.dumps(document), encoding="utf-8")
    json_path.with_suffix(".pub.json").write_text(
        json.dumps(
            {
                "version": 1,
                "algorithm_id": "Ed25519",
                "key_id": document["key_id"],
                "public_key_b64": base64.urlsafe_b64encode(public).rstrip(b"=").decode("ascii"),
            }
        ),
        encoding="utf-8",
    )
    return document, public


# -- which file the gate reads -------------------------------------------


class TestEvidenceIsSelectedByPathNotByClock:
    def test_one_candidate_per_prefix_is_enough(self, tmp_path):
        repo = _fake_repo(tmp_path / "repo")
        directory = tmp_path / "gates"
        _clean_gate_reports(directory)
        report = compute_level(directory, repo_root=repo)

        assert report["failed"] == [], report["failed"]
        assert report["level"] == level_gate.L3_SELF

    def test_an_ambiguous_prefix_refuses_to_choose_by_mtime(self, tmp_path):
        """Two dev reports, one clean and one that says the range leaked: the
        clock must not decide which one becomes the level."""
        repo = _fake_repo(tmp_path / "repo")
        directory = tmp_path / "gates"
        _clean_gate_reports(directory)
        _tampered_gate_report(directory)
        report = compute_level(directory, repo_root=repo)

        assert any(
            "ambiguous" in line and "trials_1000_report" in line for line in report["failed"]
        ), report["failed"]
        assert report["level"] != level_gate.L3_SELF

    def test_the_same_directory_gives_the_clean_level_when_the_path_is_named(self, tmp_path):
        """The ambiguity is not a dead end: the operator resolves it by naming
        the file, and the file they name is the one that is read."""
        repo = _fake_repo(tmp_path / "repo")
        directory = tmp_path / "gates"
        paths = _clean_gate_reports(directory)
        _tampered_gate_report(directory)
        report = compute_level(directory, repo_root=repo, report_paths=paths)

        assert report["failed"] == [], report["failed"]
        assert report["level"] == level_gate.L3_SELF
        assert report["evidence_files"]["trials_1000_report"] == str(paths["trials_1000_report"])

    def test_an_explicit_path_that_does_not_exist_fails_closed(self, tmp_path):
        repo = _fake_repo(tmp_path / "repo")
        directory = tmp_path / "gates"
        paths = _clean_gate_reports(directory)
        paths["swarm_700_report"] = directory / "swarm_700_report-absent.json"
        report = compute_level(directory, repo_root=repo, report_paths=paths)

        assert any(
            "swarm_700_report" in line and "not found" in line for line in report["failed"]
        ), report["failed"]
        assert report["level"] != level_gate.L3_SELF

    def test_an_explicit_path_outside_the_evidence_dir_is_still_read(self, tmp_path):
        """The operator names the file; the directory is not a second gate."""
        repo = _fake_repo(tmp_path / "repo")
        directory = tmp_path / "gates"
        paths = _clean_gate_reports(directory)
        elsewhere = tmp_path / "elsewhere" / "dev.json"
        elsewhere.parent.mkdir()
        elsewhere.write_text(json.dumps({"total_breaches": 0}), encoding="utf-8")
        paths["trials_1000_report"] = elsewhere
        report = compute_level(directory, repo_root=repo, report_paths=paths)

        assert report["evidence_files"]["trials_1000_report"] == str(elsewhere)

    def test_a_missing_self_tested_file_denies_the_level_that_claims_it_ran(self, tmp_path):
        """A level that reads "self-tested" cannot be printed while one of the
        self-tested reports is absent: the check did not run."""
        repo = _fake_repo(tmp_path / "repo")
        directory = tmp_path / "gates"
        paths = _clean_gate_reports(directory)
        paths["mutation_report"].unlink()
        report = compute_level(directory, repo_root=repo, report_paths=paths)

        assert report["level"] != level_gate.L3_SELF
        assert any("mutation_report" in line for line in report["failed"])

    def test_no_evidence_selection_is_sorted_by_modification_time(self):
        """A tripwire: the gate must never let a clock pick the evidence."""
        assert "st_mtime" not in Path(level_gate.__file__).read_text(encoding="utf-8")

    def test_every_missing_prefix_is_named(self, tmp_path):
        repo = _fake_repo(tmp_path / "repo")
        empty = tmp_path / "gates"
        empty.mkdir()
        report = compute_level(empty, repo_root=repo)

        for prefix, _key in level_gate.EVIDENCE_FILES:
            assert any(prefix in line for line in report["failed"]), report["failed"]


# -- the commit the bytes describe ---------------------------------------


class TestTheCommitIsResolvedFromTheCheckout:
    def test_a_branch_head_resolves_to_its_commit(self, tmp_path):
        assert resolve_head_commit(_fake_repo(tmp_path)) == HEAD_COMMIT

    def test_a_detached_head_resolves_directly(self, tmp_path):
        git = tmp_path / ".git"
        git.mkdir(parents=True)
        (git / "HEAD").write_text(HEAD_COMMIT + "\n", encoding="utf-8")
        assert resolve_head_commit(tmp_path) == HEAD_COMMIT

    def test_a_worktree_gitdir_file_is_followed(self, tmp_path):
        real = _fake_repo(tmp_path / "real")
        worktree = tmp_path / "wt"
        worktree.mkdir()
        (worktree / ".git").write_text(f"gitdir: {real / '.git'}\n", encoding="utf-8")
        assert resolve_head_commit(worktree) == HEAD_COMMIT

    def test_a_symbolic_ref_chain_is_followed(self, tmp_path):
        git = tmp_path / ".git"
        (git / "refs" / "heads").mkdir(parents=True)
        (git / "refs" / "heads" / "main").write_text("ref: refs/heads/other\n", encoding="utf-8")
        (git / "refs" / "heads" / "other").write_text(HEAD_COMMIT + "\n", encoding="utf-8")
        (git / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")
        assert resolve_head_commit(tmp_path) == HEAD_COMMIT

    def test_a_packed_ref_is_read(self, tmp_path):
        git = _fake_repo(tmp_path / "repo") / ".git"
        (git / "refs" / "heads" / "main").unlink()
        (git / "packed-refs").write_text(f"{HEAD_COMMIT} refs/heads/main\n", encoding="utf-8")
        assert resolve_head_commit(tmp_path / "repo") == HEAD_COMMIT

    def test_no_repository_resolves_to_nothing(self, tmp_path):
        assert resolve_head_commit(_no_repo(tmp_path / "plain")) is None

    def test_a_dangling_ref_resolves_to_nothing(self, tmp_path):
        git = tmp_path / ".git"
        git.mkdir(parents=True)
        (git / "HEAD").write_text("ref: refs/heads/nope\n", encoding="utf-8")
        assert resolve_head_commit(tmp_path) is None

    def test_the_repository_this_checkout_is_in_resolves(self):
        root = Path(level_gate.__file__).resolve().parents[3]
        head = resolve_head_commit(root)
        if head is None:  # pragma: no cover - only outside a checkout
            pytest.skip("this checkout has no git repository")
        assert len(head) == 40 and all(c in "0123456789abcdef" for c in head)


class TestTheReportCarriesTheCommitItDescribes:
    def test_the_computed_report_is_stamped_with_the_checkout_commit(self, tmp_path):
        repo = _fake_repo(tmp_path / "repo")
        directory = tmp_path / "gates"
        _clean_gate_reports(directory)
        report = compute_level(directory, repo_root=repo)

        assert report["git_commit"] == HEAD_COMMIT

    def test_a_tree_with_no_repository_leaves_the_commit_unstamped(self, tmp_path):
        directory = tmp_path / "gates"
        _clean_gate_reports(directory)
        report = compute_level(directory, repo_root=_no_repo(tmp_path / "plain"))

        assert report["git_commit"] is None

    def test_a_report_cannot_be_published_without_a_commit(self, tmp_path):
        _no_repo(tmp_path / "plain")
        unsigned = dict(REPORT_BODY)

        with pytest.raises(UnresolvableCommitError) as excinfo:
            write_report(unsigned, HMAC_KEY, tmp_path / "out.json", None)

        assert "git_commit" in str(excinfo.value)
        assert not (tmp_path / "out.json").exists(), "nothing may be written on the way out"


# -- the signature --------------------------------------------------------


class TestTheSignatureIsCheckedBeforeTheBytesAreBelieved:
    def test_a_report_signed_and_stamped_at_this_commit_verifies(self, tmp_path):
        repo = _fake_repo(tmp_path / "repo")
        json_path = _issue(tmp_path / "published")

        verdict = verify_signed_report(json_path, root=repo)

        assert verdict["verified"] is True, verdict
        assert verdict["signature_verified"] is True
        assert verdict["commit_bound"] is True
        assert verdict["key_id"]
        assert verdict["head_commit"] == HEAD_COMMIT

    def test_a_byte_changed_after_signing_is_rejected(self, tmp_path):
        repo = _fake_repo(tmp_path / "repo")
        json_path = _issue(tmp_path / "published")
        json_path.write_bytes(json_path.read_bytes().replace(b'"dev": 0', b'"dev": 9'))

        verdict = verify_signed_report(json_path, root=repo)

        assert verdict["verified"] is False
        assert verdict["signature_verified"] is False
        assert any("signature" in reason.lower() for reason in verdict["reasons"]), verdict

    def test_a_signature_document_pointing_at_other_bytes_is_rejected(self, tmp_path):
        repo = _fake_repo(tmp_path / "repo")
        json_path = _issue(tmp_path / "published")
        document = json.loads(json_path.with_suffix(".ed25519").read_text(encoding="utf-8"))
        document["document_sha256"] = "0" * 64
        json_path.with_suffix(".ed25519").write_text(json.dumps(document), encoding="utf-8")

        verdict = verify_signed_report(json_path, root=repo)

        assert verdict["verified"] is False
        assert verdict["signature_verified"] is False

    def test_a_signature_made_for_a_different_report_is_rejected(self, tmp_path):
        """Right key, valid signature, wrong document: two reports issued under
        one key, and the published one carries the other's signature."""
        repo = _fake_repo(tmp_path / "repo")
        shared = tmp_path / "shared.key"
        json_path = _issue(tmp_path / "published", key_path=shared)
        other = _issue(tmp_path / "other", key_path=shared, name="other-report")
        json_path.with_suffix(".ed25519").write_bytes(
            other.with_suffix(".ed25519").read_bytes()
        )

        verdict = verify_signed_report(json_path, root=repo)

        assert verdict["verified"] is False
        assert verdict["signature_verified"] is False

    def test_a_recomputed_digest_still_has_to_be_signed(self, tmp_path):
        """The digest is a checksum, not a signature.

        An attacker who edits the report re-stamps ``document_sha256`` over the
        bytes they wrote, because that is the obvious thing to do with a field
        that says "digest". Every shape, key-id and checksum test in the gate
        then passes, and the curve is the only thing left standing between the
        forged bytes and a printed containment level.
        """
        repo = _fake_repo(tmp_path / "repo")
        json_path = _issue(tmp_path / "published")
        tampered = json_path.read_bytes().replace(b'"dev": 0', b'"dev": 9')
        assert tampered != json_path.read_bytes(), "the body has to be editable"
        json_path.write_bytes(tampered)

        sig_path = json_path.with_suffix(".ed25519")
        document = json.loads(sig_path.read_text(encoding="utf-8"))
        document["document_sha256"] = hashlib.sha256(tampered).hexdigest()
        sig_path.write_text(json.dumps(document), encoding="utf-8")

        assert document["document_sha256"] == hashlib.sha256(
            json_path.read_bytes()
        ).hexdigest(), "the checksum agrees: only the signature can catch this"

        verdict = verify_signed_report(json_path, root=repo)

        assert verdict["verified"] is False, verdict
        assert verdict["signature_verified"] is False
        assert verdict["commit_bound"] is False
        assert verdict["document_sha256"] == hashlib.sha256(tampered).hexdigest()
        assert any("signature" in reason.lower() for reason in verdict["reasons"]), verdict
        assert not any("while this checkout is at" in reason for reason in verdict["reasons"])

    def test_a_well_formed_blob_that_is_not_a_signature_is_rejected(self, tmp_path):
        """Sixty-four bytes of unpadded base64url is all the shape requires.
        A fabricated blob, with the digest re-stamped to match the bytes, is
        refused by the curve and by nothing else."""
        repo = _fake_repo(tmp_path / "repo")
        json_path = _issue(tmp_path / "published")
        sig_path = json_path.with_suffix(".ed25519")
        document = json.loads(sig_path.read_text(encoding="utf-8"))
        document["signature"] = base64.urlsafe_b64encode(b"\x00" * 64).rstrip(b"=").decode(
            "ascii"
        )
        document["document_sha256"] = hashlib.sha256(json_path.read_bytes()).hexdigest()
        sig_path.write_text(json.dumps(document), encoding="utf-8")

        verdict = verify_signed_report(json_path, root=repo)

        assert verdict["verified"] is False, verdict
        assert verdict["signature_verified"] is False
        assert any("signature" in reason.lower() for reason in verdict["reasons"]), verdict

    def test_a_missing_signature_document_is_rejected(self, tmp_path):
        repo = _fake_repo(tmp_path / "repo")
        json_path = _issue(tmp_path / "published")
        json_path.with_suffix(".ed25519").unlink()

        verdict = verify_signed_report(json_path, root=repo)

        assert verdict["verified"] is False
        assert any(".ed25519" in reason for reason in verdict["reasons"])

    def test_a_missing_public_key_document_is_rejected(self, tmp_path):
        repo = _fake_repo(tmp_path / "repo")
        json_path = _issue(tmp_path / "published")
        json_path.with_suffix(".pub.json").unlink()

        verdict = verify_signed_report(json_path, root=repo)

        assert verdict["verified"] is False
        assert any(".pub.json" in reason for reason in verdict["reasons"])

    def test_a_public_key_that_did_not_sign_this_report_is_rejected(self, tmp_path):
        repo = _fake_repo(tmp_path / "repo")
        json_path = _issue(tmp_path / "published")
        other = _issue(tmp_path / "other", key_path=tmp_path / "other.key")
        json_path.with_suffix(".pub.json").write_bytes(
            other.with_suffix(".pub.json").read_bytes()
        )

        verdict = verify_signed_report(json_path, root=repo)

        assert verdict["verified"] is False
        assert any("key" in reason.lower() for reason in verdict["reasons"])

    def test_a_report_that_is_not_a_json_object_is_rejected(self, tmp_path):
        repo = _fake_repo(tmp_path / "repo")
        key = tmp_path / "published" / "report_ed25519.key"
        (tmp_path / "published").mkdir(parents=True, exist_ok=True)
        json_path = tmp_path / "published" / "signed-evidence-report.json"
        data = b"[1, 2, 3]"
        json_path.write_bytes(data)
        _attach(json_path, data, key)

        verdict = verify_signed_report(json_path, root=repo)

        assert verdict["verified"] is False
        assert verdict["signature_verified"] is True, "the bytes are what was signed"
        assert any("object" in reason.lower() for reason in verdict["reasons"])

    def test_a_report_issued_here_verifies_here(self, tmp_path):
        """The file on disk has to be the bytes that were signed. A text-mode
        write used to translate the newlines on Windows, so a report this host
        issued could not be verified on this host."""
        repo = _fake_repo(tmp_path / "repo")
        json_path = _issue(tmp_path / "published")

        assert b"\r" not in json_path.read_bytes()
        assert verify_signed_report(json_path, root=repo)["signature_verified"] is True

    def test_the_signature_domain_is_report_specific(self):
        assert REPORT_DOMAIN == b"ASL-REPORT\x00Ed25519\x00"


# -- commit binding -------------------------------------------------------


class TestAReportFromAnotherCommitProvesNothingAboutThisOne:
    def test_a_report_stamped_with_a_different_commit_is_rejected(self, tmp_path):
        repo = _fake_repo(tmp_path / "repo")
        json_path = _issue(tmp_path / "published", git_commit=OTHER_COMMIT)

        verdict = verify_signed_report(json_path, root=repo)

        assert verdict["signature_verified"] is True, "the bytes are genuine..."
        assert verdict["commit_bound"] is False, "...but they describe a different tree"
        assert verdict["verified"] is False
        assert any(
            HEAD_COMMIT in reason and OTHER_COMMIT in reason for reason in verdict["reasons"]
        ), verdict["reasons"]

    def test_a_report_with_no_commit_field_is_rejected(self, tmp_path):
        repo = _fake_repo(tmp_path / "repo")
        json_path = _issue(tmp_path / "published", git_commit=None)

        verdict = verify_signed_report(json_path, root=repo)

        assert verdict["verified"] is False
        assert any("git_commit" in reason for reason in verdict["reasons"])

    def test_a_malformed_commit_in_the_report_is_rejected(self, tmp_path):
        repo = _fake_repo(tmp_path / "repo")
        key = tmp_path / "published" / "report_ed25519.key"
        root = tmp_path / "published"
        root.mkdir(parents=True, exist_ok=True)
        json_path = root / "signed-evidence-report.json"
        signed = sign_report(dict(REPORT_BODY, git_commit="HEAD", issued_at=1_762_300_000), HMAC_KEY)
        data = json.dumps(signed, indent=2, sort_keys=True).encode("utf-8")
        json_path.write_bytes(data)
        _attach(json_path, data, key)

        verdict = verify_signed_report(json_path, root=repo)

        assert verdict["signature_verified"] is True
        assert verdict["commit_bound"] is False

    def test_with_no_repository_the_gate_fails_closed(self, tmp_path):
        """No git means no way to say what the bytes describe, which is not a
        pass."""
        plain = _no_repo(tmp_path / "plain")
        json_path = _issue(tmp_path / "published")

        verdict = verify_signed_report(json_path, root=plain)

        assert verdict["verified"] is False
        assert verdict["head_commit"] is None
        assert any("repository" in reason.lower() for reason in verdict["reasons"])

    def test_an_unreadable_report_is_rejected_not_assumed(self, tmp_path):
        repo = _fake_repo(tmp_path / "repo")
        json_path = _issue(tmp_path / "published")

        verdict = verify_signed_report(json_path.parent / "absent.json", root=repo)

        assert verdict["verified"] is False
        assert any("not found" in reason for reason in verdict["reasons"])


# -- the shipped artifact --------------------------------------------------


class TestThePublishedEvidenceReportAgainstThisCheckout:
    def test_the_checked_in_report_is_signed_but_not_bound_to_a_commit(self):
        """R1 as a fact about the repository rather than a hypothesis: the
        published report predates commit binding, so nothing ties its bytes to
        the tree that carries them."""
        root = Path(level_gate.__file__).resolve().parents[3]
        json_path = root / "docs" / "signed-evidence-report.json"
        if not json_path.is_file():  # pragma: no cover - outside a checkout
            pytest.skip("no published evidence report in this checkout")

        verdict = verify_signed_report(json_path, root=root)

        assert verdict["signature_verified"] is True, "the bytes themselves are signed"
        assert verdict["commit_bound"] is False, "and nothing says which commit they describe"
        assert verdict["verified"] is False


# -- the command surface ---------------------------------------------------


class TestTheCliReportsTheVerification:
    def test_asl_level_prints_the_verification_of_the_published_report(self, tmp_path):
        from click.testing import CliRunner

        from asl.cli import main

        directory = tmp_path / "gates"
        _clean_gate_reports(directory)
        runner = CliRunner()
        result = runner.invoke(main, ["level", "--evidence-dir", str(directory)])

        assert result.exit_code == 0, result.output
        assert "Signed evidence report:" in result.output
        assert "UNVERIFIED" in result.output

    def test_asl_level_names_the_file_it_read_for_each_prefix(self, tmp_path):
        from click.testing import CliRunner

        from asl.cli import main

        directory = tmp_path / "gates"
        paths = _clean_gate_reports(directory)
        _tampered_gate_report(directory)
        runner = CliRunner()
        args = ["level", "--evidence-dir", str(directory)]
        for prefix, path in paths.items():
            args += ["--evidence-report", f"{prefix}={path}"]
        result = runner.invoke(main, args)

        assert result.exit_code == 0, result.output
        assert "ambiguous" not in result.output
        assert str(paths["trials_1000_report"]) in result.output

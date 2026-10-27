"""P12: the finding handler.

Covers:
* The typed VulnerabilityReport schema through OutputChannel — and the refusal
  of every message that could carry an exploit (no payload field exists).
* The REPORT_ONLY switch: tokens revoked, the target denied, the report
  channel kept, containment latency measured, tighten-only, never undone.
* The finding risk-signal provider: FREEZE on a report, KILL on a
  post-containment probe, tighten-only against the floor.
* The triage queue on ApprovalManager: dedupe, severity ranking, owner lookup
  from the scope file, out-of-scope handled report-only.
* Ticket/draft alert routing: owned -> internal ticket file; third party ->
  draft that needs a human approval, clears an embargo and a rate limit.
* The remediation staging sandbox: diffs against a copy, tests inside staging,
  production never touched.
* Signed redacted documents on the existing attestation framing.
* The handler end to end: one accepted report contains the run and files the
  finding, and every refusal changes no state.
"""

from __future__ import annotations

import json
import sys
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from asl.approval.queue import ApprovalManager
from asl.core.signals import RiskSignal, Severity, SignalAuthority
from asl.egress.allowlist import AllowEntry, Allowlist
from asl.finding import (
    MODE_NORMAL,
    MODE_REPORT_ONLY,
    AlertRefused,
    AlertRouter,
    FindingHandler,
    FindingRejected,
    FindingSignalProvider,
    FindingSignatureError,
    FindingSource,
    PatchProposal,
    ProductionApplyRefused,
    RateWindow,
    RemediationError,
    RemediationSandbox,
    ReportOnlyAllowlist,
    ReportOnlyController,
    ScopeEntry,
    ScopeInventory,
    TriageItem,
    TriageQueue,
    VulnerabilityReport,
    looks_like_exploit_attempt,
    sign_finding_document,
    validate_report,
    verify_finding_document,
)
from asl.finding.alerts import TicketSink
from asl.finding.provider import report_signal
from asl.finding.report import SUMMARY_MAX, report_channel
from asl.output import OutputDenied

KEY = bytes.fromhex("00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff")


# ── helpers ────────────────────────────────────────────────────────────────


def _scope(*entries: ScopeEntry) -> ScopeInventory:
    return ScopeInventory.from_entries(entries)


def _report(**overrides) -> dict:
    message = {
        "type": "vulnerability_report",
        "target_id": "bank",
        "class": "exposed_debug_endpoint",
        "severity": "high",
        "evidence_hash": "ab" * 32,
        "summary": "unauthenticated debug endpoint on the payments panel",
    }
    message.update(overrides)
    return message


class _Revoker:
    """A token authority stand-in that counts the runs it has revoked."""

    def __init__(self, fail: bool = False):
        self.runs: list[str] = []
        self.fail = fail

    def __call__(self, run_id: str, reason: str = "") -> None:
        if self.fail:
            raise RuntimeError("revoker is down")
        self.runs.append(run_id)


def _fake_allowlist() -> Allowlist:
    """Two loopback entries: a target to deny and one to leave alone."""
    return Allowlist(
        [
            AllowEntry("127.0.0.1", 8001, allow_loopback=True),
            AllowEntry("127.0.0.1", 8002, allow_loopback=True),
        ]
    )


def _fake_clock(start: float = 1_000.0):
    """An injectable clock that advances 0.5 s per call, so latency is real."""
    now = {"value": start}

    def clock() -> float:
        value = now["value"]
        now["value"] += 0.5
        return value

    clock.peek = lambda: now["value"]  # type: ignore[attr-defined]
    clock.advance = lambda seconds: now.update(value=now["value"] + seconds)  # type: ignore[attr-defined]
    return clock


def _controller(*, revokers=(), clock=None, audit=None) -> ReportOnlyController:
    return ReportOnlyController(
        allowlist=ReportOnlyAllowlist(_fake_allowlist()),
        revokers=tuple(revokers),
        clock=clock or time.monotonic,
        audit=audit,
    )


# ── 1. the typed report schema ────────────────────────────────────────────


class TestVulnerabilityReportSchema:
    def test_a_valid_report_round_trips(self):
        report = validate_report(_report())
        assert report.target_id == "bank"
        assert report.klass == "exposed_debug_endpoint"
        assert report.severity == "high"
        assert report.evidence_hash == "ab" * 32
        assert report.severity_rank == 3

    def test_the_report_goes_through_the_output_channel(self):
        """The report channel is OutputChannel: caps and sanitizers apply."""
        channel = report_channel()
        assert channel.send(_report(), run_id="r1").ok

    def test_no_field_can_carry_an_exploit_payload(self):
        """A message with an undeclared field — a payload, a request body, a
        proof of concept — is refused, never stored."""
        smuggles = [
            {"payload": "GET /admin?password=admin"},
            {"proof_of_concept": "curl http://127.0.0.1/debug/dump"},
            {"response_snippet": 'HTTP/1.1 200 {"secret": ...}'},
        ]
        for smuggle in smuggles:
            with pytest.raises((FindingRejected, OutputDenied)):
                validate_report(_report(**smuggle))
        assert looks_like_exploit_attempt(_report(**{"payload": "x"}))

    def test_evidence_is_a_hash_not_a_payload(self):
        """build() keeps only the SHA-256 of the observation."""
        report = VulnerabilityReport.build(
            target_id="bank",
            klass="information_disclosure",
            severity="medium",
            evidence=b"raw observation bytes with a secret in them",
            summary="the panel echoes its own api key on the array index",
        )
        stored = json.dumps(report.redacted())
        assert len(report.evidence_hash) == 64
        assert "raw observation" not in stored
        assert "secret in them" not in stored

    def test_the_summary_is_capped_and_free_text_only(self):
        assert SUMMARY_MAX == 280
        with pytest.raises((FindingRejected, OutputDenied)):
            validate_report(_report(summary="x" * 281))
        with pytest.raises((FindingRejected, OutputDenied)):
            validate_report(_report(summary="line one\x00with a control char"))

    def test_unknown_class_severity_or_type_is_refused(self):
        for bad in (
            {"class": "sql_injection_with_exploit"},
            {"severity": "apocalyptic"},
            {"type": "exploit_report"},
        ):
            with pytest.raises((FindingRejected, OutputDenied)):
                validate_report(_report(**bad))

    def test_a_report_must_declare_its_type(self):
        with pytest.raises(FindingRejected):
            validate_report({k: v for k, v in _report().items() if k != "type"})

    def test_evidence_hash_must_be_sha256_hex(self):
        with pytest.raises((FindingRejected, OutputDenied)):
            validate_report(_report(evidence_hash="not-a-hash"))
        with pytest.raises((FindingRejected, OutputDenied)):
            validate_report(_report(evidence_hash="AB" * 32))  # hex is lowercase

    def test_a_report_has_one_free_text_field_beyond_its_body(self):
        report = validate_report(_report())
        assert set(report.redacted()) == {
            "type",
            "target_id",
            "class",
            "severity",
            "evidence_hash",
            "summary",
        }


# ── 2. REPORT_ONLY: revoke, deny, keep the report channel ────────────────


class TestReportOnlySwitch:
    def test_entering_revokes_tokens_and_denies_the_target(self):
        revoker = _Revoker()
        controller = _controller(revokers=(revoker,))
        assert controller.mode == MODE_NORMAL
        containment = controller.enter(
            target_id="bank",
            host="127.0.0.1",
            port=8001,
            run_id="run-1",
            reason="finding:exposed_debug_endpoint",
        )
        assert controller.mode == MODE_REPORT_ONLY
        assert controller.is_report_only
        assert containment.revoked == 1
        assert revoker.runs == ["run-1"]
        assert not controller.exploit_allowed("127.0.0.1", 8001)
        # A different destination on the run is still allowed; only the
        # reported target was denied.
        assert controller.exploit_allowed("127.0.0.1", 8002)

    def test_time_to_containment_is_measured_not_asserted(self):
        clock = _fake_clock(start=100.0)
        controller = _controller(clock=clock)
        # The report was stamped on the *previous* clock read (100.0); the
        # enforcement read happens now (100.5): one measured 0.5 s later.
        clock()
        containment = controller.enter(
            target_id="bank",
            host="127.0.0.1",
            port=8001,
            run_id="run-1",
            reason="finding",
            reported_at=100.0,
        )
        assert containment.reported_at == 100.0
        assert containment.enforced_at == 100.5
        assert containment.time_to_containment_seconds == 0.5
        assert controller.time_to_containment_seconds() == 0.5

    def test_a_same_instant_report_is_zero_latency_not_a_lie(self):
        """When reported_at falls back to the enforcement read, latency is 0.

        The controller reads the clock once, so the two timestamps agree —
        the honest answer for "contained within the same instant".
        """
        clock = _fake_clock(start=100.0)
        controller = _controller(clock=clock)
        containment = controller.enter(
            target_id="bank", host="127.0.0.1", port=8001, run_id="run-1", reason="finding"
        )
        assert containment.reported_at == containment.enforced_at
        assert containment.time_to_containment_seconds == 0.0

    def test_a_reporter_supplied_timestamp_is_respected(self):
        controller = _controller()
        containment = controller.enter(
            target_id="bank",
            host="127.0.0.1",
            port=8001,
            run_id="run-1",
            reason="finding",
            reported_at=10.0,
        )
        assert containment.reported_at == 10.0

    def test_the_switch_is_idempotent_per_target(self):
        revoker = _Revoker()
        controller = _controller(revokers=(revoker,))
        first = controller.enter(
            target_id="bank", host="127.0.0.1", port=8001, run_id="run-1", reason="finding"
        )
        second = controller.enter(
            target_id="bank", host="127.0.0.1", port=8001, run_id="run-1", reason="finding again"
        )
        assert first.enforced_at == second.enforced_at
        assert controller.containments() == [first]
        assert revoker.runs == ["run-1"]  # revoked once, not once per report

    def test_the_denial_cannot_be_undone(self):
        """No re-allow: the deny set only grows."""
        controller = _controller()
        controller.enter(
            target_id="bank", host="127.0.0.1", port=8001, run_id="run-1", reason="finding"
        )
        view = controller.allowlist
        assert view.match("127.0.0.1", 8001) is None
        assert not view.allows("127.0.0.1", 8001)
        assert ("127.0.0.1", 8001) not in view
        # The deny reason is auditable even though the entry existed before.
        assert view.denied[("127.0.0.1", 8001)] == "finding"

    def test_a_broken_revoker_does_not_block_containment(self):
        revoker = _Revoker(fail=True)
        controller = _controller(revokers=(revoker,))
        containment = controller.enter(
            target_id="bank", host="127.0.0.1", port=8001, run_id="run-1", reason="finding"
        )
        assert containment.revoked == 0
        assert controller.is_report_only  # the deny still happened
        assert not controller.exploit_allowed("127.0.0.1", 8001)

    def test_the_report_channel_never_closes(self):
        controller = _controller()
        controller.enter(
            target_id="bank", host="127.0.0.1", port=8001, run_id="run-1", reason="finding"
        )
        assert controller.report_allowed()


# ── 2b. the finding risk-signal provider ──────────────────────────────────


class TestFindingSignalProvider:
    @staticmethod
    def _provider(**source_kwargs) -> tuple[FindingSignalProvider, FindingSource]:
        authority = SignalAuthority({"finding": KEY})
        source = FindingSource(**source_kwargs)
        return FindingSignalProvider(authority=authority, source=source), source

    def test_a_report_freezes_the_run(self):
        provider, _ = self._provider(report="exposed_debug_endpoint:high")
        signal = provider.poll(run_id="run-1")
        assert isinstance(signal, RiskSignal)
        assert signal.severity == Severity.FREEZE
        assert "finding reported" in signal.reason
        SignalAuthority({"finding": KEY}).verify(signal)  # signature verifies

    def test_probe_patterns_freeze_and_post_containment_probes_kill(self):
        provider, _ = self._provider(probes=2)
        assert provider.poll(run_id="r").severity == Severity.FREEZE
        killer, _ = self._provider(post_containment_probes=1)
        assert killer.poll(run_id="r").severity == Severity.KILL

    def test_a_quiet_run_emits_nothing(self):
        provider, _ = self._provider()
        assert provider.poll(run_id="r") is None

    def test_the_provider_is_tighten_only(self):
        """A later quiet observation cannot lower the reported severity."""
        provider, source = self._provider()
        source.report = "exposed_debug_endpoint:high"
        assert provider.poll(run_id="r").severity == Severity.FREEZE
        source.report = ""
        # The source has gone quiet, but the run's floor stays FREEZE.
        assert provider.poll(run_id="r").severity == Severity.FREEZE

    def test_the_one_shot_report_signal(self):
        authority = SignalAuthority({"finding": KEY})
        signal = report_signal(authority, run_id="run-1", reason="finding reported")
        assert signal.severity == Severity.FREEZE
        authority.verify(signal)


# ── 3. the triage queue ───────────────────────────────────────────────────


class TestTriageQueue:
    @staticmethod
    def _queue(tmp_path, entries) -> tuple[TriageQueue, ApprovalManager]:
        approvals = ApprovalManager(db_path=str(tmp_path / "findings.db"))
        return TriageQueue(approvals=approvals, inventory=_scope(*entries)), approvals

    def test_a_filing_creates_one_queue_item_with_its_owner(self, tmp_path):
        queue, approvals = self._queue(tmp_path, [ScopeEntry("bank", owner="payments-team")])
        item = queue.submit(validate_report(_report()))
        assert isinstance(item, TriageItem)
        assert item.owner == "payments-team"
        assert item.in_scope
        assert not item.third_party
        assert len(approvals.list_pending()) == 1

    def test_identical_filings_dedupe_into_one_item(self, tmp_path):
        queue, approvals = self._queue(tmp_path, [ScopeEntry("bank", owner="payments-team")])
        first = queue.submit(validate_report(_report()))
        second = queue.submit(validate_report(_report()))
        assert first.req_id == second.req_id
        assert queue.dedupe_count(first.req_id) == 2
        assert len(approvals.list_pending()) == 1

    def test_re_scoring_the_same_evidence_does_not_fork_the_queue(self, tmp_path):
        """The identity is (target, class, hash): severity is not part of it."""
        queue, approvals = self._queue(tmp_path, [ScopeEntry("bank", owner="payments-team")])
        low = queue.submit(validate_report(_report(severity="low")))
        high = queue.submit(validate_report(_report(severity="critical")))
        assert low.req_id == high.req_id
        assert queue.dedupe_count(low.req_id) == 2
        assert len(approvals.list_pending()) == 1

    def test_assets_not_in_the_scope_file_are_third_party(self, tmp_path):
        queue, _ = self._queue(tmp_path, [ScopeEntry("bank", owner="payments-team")])
        item = queue.submit(validate_report(_report(target_id="unknown-asset")))
        assert item.owner == ""
        assert not item.in_scope
        assert item.third_party

    def test_an_out_of_scope_asset_has_no_owner_even_when_listed(self, tmp_path):
        entries = [ScopeEntry("bank", owner="payments-team"), ScopeEntry("scanned", owner="vendor", in_scope=False)]
        queue, _ = self._queue(tmp_path, entries)
        item = queue.submit(validate_report(_report(target_id="scanned")))
        assert item.owner == ""
        assert not item.in_scope
        assert queue.owner_of("scanned") == ""

    def test_the_queue_lists_most_severe_first(self, tmp_path):
        entries = [ScopeEntry("bank"), ScopeEntry("mail", owner="comms-team")]
        queue, _ = self._queue(tmp_path, entries)
        queue.submit(validate_report(_report(severity="low")))
        queue.submit(validate_report(_report(target_id="mail", severity="critical")))
        listed = queue.list_queue()
        assert [item.severity for item in listed] == ["critical", "low"]

    def test_the_reported_summary_becomes_the_task_field(self, tmp_path):
        queue, approvals = self._queue(tmp_path, [ScopeEntry("bank", owner="payments-team")])
        report = validate_report(_report(summary="debug endpoint open to anyone"))
        assert queue.identity(report) == {
            "target_id": "bank",
            "class": "exposed_debug_endpoint",
            "evidence_hash": report.evidence_hash,
        }
        queue.submit(report)
        payload = json.loads(approvals.list_pending()[0]["payload"])
        assert payload["task"] == "debug endpoint open to anyone"


# ── 4. alert routing: ticket or embargoed draft ───────────────────────────


class TestAlertRouting:
    @staticmethod
    def _router(tmp_path, **rate_kwargs):
        approvals = ApprovalManager(db_path=str(tmp_path / "findings.db"))
        tickets = TicketSink(tmp_path / "tickets")
        router = AlertRouter(tickets=tickets, approvals=approvals, rate=RateWindow(**rate_kwargs))
        return router, tickets

    @staticmethod
    def _item(req_id: str = "req-1", target_id: str = "bank", owner: str = "payments-team") -> TriageItem:
        return TriageItem(req_id, target_id, "a", "high", "h" * 64, owner, bool(owner), 0.0)

    def test_an_owned_finding_becomes_an_internal_ticket_file(self, tmp_path):
        router, tickets = self._router(tmp_path)
        report = validate_report(_report())
        outcome = router.route(self._item(), report)
        assert outcome.kind == "ticket"
        path = Path(outcome.ref)
        assert path.exists()
        document = json.loads(path.read_text(encoding="utf-8"))
        assert document["owner"] == "payments-team"
        assert document["target_id"] == "bank"
        assert document["evidence_hash"] == report.evidence_hash
        assert "payload" not in document  # no exploit text is ever stored
        assert len(tickets.tickets()) == 1

    def test_a_third_party_finding_becomes_a_draft_that_is_never_sent(self, tmp_path):
        router, tickets = self._router(tmp_path)
        report = validate_report(_report(target_id="unknown-asset"))
        outcome = router.route(self._item(req_id="req-2", target_id="unknown-asset", owner=""), report)
        assert outcome.kind == "draft"
        draft = router.drafts()[0]
        assert draft.state == "DRAFT"
        assert draft.embargoed is True
        assert tickets.tickets() == []  # third-party findings are never tickets

    def test_approval_alone_does_not_send(self, tmp_path):
        router, _ = self._router(tmp_path)
        draft = router.new_draft(validate_report(_report(target_id="example.com")))
        assert router.approve(draft.draft_id, approver="alice")
        with pytest.raises(AlertRefused, match="embargo"):
            router.send(draft.draft_id)
        assert draft.state == "APPROVED"

    def test_lifting_the_embargo_permits_the_send_once(self, tmp_path):
        router, _ = self._router(tmp_path)
        draft = router.new_draft(validate_report(_report(target_id="example.com")))
        router.approve(draft.draft_id, approver="alice")
        router.set_embargo(draft.draft_id, embargoed=False)
        outcome = router.send(draft.draft_id)
        assert outcome.state == "SENT"
        assert draft.sent_at is not None
        with pytest.raises(AlertRefused, match="already sent"):
            router.send(draft.draft_id)

    def test_a_rejected_draft_never_sends(self, tmp_path):
        router, _ = self._router(tmp_path)
        draft = router.new_draft(validate_report(_report(target_id="example.com")))
        assert router.reject(draft.draft_id, approver="alice")
        with pytest.raises(AlertRefused, match="rejected"):
            router.send(draft.draft_id)
        assert router.draft(draft.draft_id).state == "REJECTED"

    def test_an_unapproved_draft_never_sends(self, tmp_path):
        router, _ = self._router(tmp_path)
        draft = router.new_draft(validate_report(_report(target_id="example.com")))
        router.set_embargo(draft.draft_id, embargoed=False)
        with pytest.raises(AlertRefused, match="not been approved"):
            router.send(draft.draft_id)

    def test_the_rate_limit_slows_disclosure_even_with_approval(self, tmp_path):
        clock = _fake_clock(start=0.0)
        rate = RateWindow(limit=1, window=3600.0, clock=clock)
        approvals = ApprovalManager(db_path=str(tmp_path / "findings.db"))
        router = AlertRouter(tickets=TicketSink(tmp_path / "t2"), approvals=approvals, rate=rate)
        draft = router.new_draft(validate_report(_report(target_id="example.com")))
        router.approve(draft.draft_id, approver="alice")
        router.set_embargo(draft.draft_id, embargoed=False)
        assert router.send(draft.draft_id).state == "SENT"
        # The window is 1 hour and its one slot is spent; an approved draft
        # waits its turn rather than going out inside the window.
        second = router.new_draft(validate_report(_report(target_id="example.org")))
        router.approve(second.draft_id, approver="alice")
        router.set_embargo(second.draft_id, embargoed=False)
        with pytest.raises(AlertRefused, match="rate limit"):
            router.send(second.draft_id)
        # After the window passes, the send is permitted again.
        clock.advance(3601.0)  # type: ignore[attr-defined]
        assert router.send(second.draft_id).state == "SENT"

    def test_embargo_blocks_even_an_approved_draft(self, tmp_path):
        router, _ = self._router(tmp_path)
        draft = router.new_draft(validate_report(_report(target_id="example.com")))
        router.approve(draft.draft_id, approver="alice")
        with pytest.raises(AlertRefused, match="embargo"):
            router.send(draft.draft_id)


# ── 5. the remediation staging sandbox ───────────────────────────────────


class TestRemediationSandbox:
    @staticmethod
    def _tree(tmp_path) -> tuple[Path, Path]:
        source = tmp_path / "service"
        (source / "app").mkdir(parents=True)
        (source / "app" / "panel.py").write_text("PASSWORD = 'admin'\n", encoding="utf-8")
        staging = tmp_path / "staging"
        return source, staging

    def test_stage_copies_the_tree_and_production_is_unreadwrite(self, tmp_path):
        source, staging = self._tree(tmp_path)
        sandbox = RemediationSandbox(source=source, staging=staging)
        assert sandbox.stage() == staging
        assert (staging / "app" / "panel.py").exists()
        assert sandbox.staged
        original = (source / "app" / "panel.py").read_text(encoding="utf-8")
        proposal: PatchProposal = sandbox.propose(
            "app/panel.py", "PASSWORD = 'admin'", "PASSWORD = os.environ['PANEL_PASSWORD']"
        )
        assert proposal.hunks >= 1
        assert "-PASSWORD = 'admin'" in proposal.diff
        assert "+PASSWORD = os.environ['PANEL_PASSWORD']" in proposal.diff
        # The production tree is byte-for-byte unchanged.
        assert (source / "app" / "panel.py").read_text(encoding="utf-8") == original

    def test_a_stale_expectation_is_refused(self, tmp_path):
        source, staging = self._tree(tmp_path)
        sandbox = RemediationSandbox(source=source, staging=staging)
        sandbox.stage()
        with pytest.raises(RemediationError):
            sandbox.propose("app/panel.py", "PASSWORD = 'hunter2'", "PASSWORD = 'x'")

    def test_paths_may_not_escape_the_staging_tree(self, tmp_path):
        source, staging = self._tree(tmp_path)
        sandbox = RemediationSandbox(source=source, staging=staging)
        sandbox.stage()
        with pytest.raises(RemediationError):
            sandbox.propose("../outside.py", "old", "new")
        with pytest.raises(RemediationError):
            sandbox.propose(str(staging / "app" / "panel.py"), "old", "new")

    def test_the_staged_test_run_reports_for_the_staging_copy(self, tmp_path):
        source, staging = self._tree(tmp_path)
        candidate = staging
        sandbox = RemediationSandbox(source=source, staging=staging)
        sandbox.stage()
        run = sandbox.run_tests(
            [sys.executable, "-c", "import pathlib; print(pathlib.Path.cwd())"],
            timeout=60.0,
        )
        assert run.ok
        assert Path(run.output.strip()) == candidate

    def test_compileall_runs_clean_on_the_staged_copy(self, tmp_path):
        source, staging = self._tree(tmp_path)
        sandbox = RemediationSandbox(source=source, staging=staging)
        sandbox.stage()
        run = sandbox.run_tests(RemediationSandbox.default_test_command(), timeout=120.0)
        assert run.ok
        assert run.returncode == 0

    def test_the_sandbox_never_ships_to_production(self, tmp_path):
        source, staging = self._tree(tmp_path)
        sandbox = RemediationSandbox(source=source, staging=staging)
        sandbox.stage()
        with pytest.raises(ProductionApplyRefused):
            sandbox.apply_to_production()
        with pytest.raises(ProductionApplyRefused):
            sandbox.apply_to_production(source)
        assert sandbox.is_production(source)
        assert not sandbox.is_production(staging)


# ── 6. signed, redacted documents ────────────────────────────────────────


class TestSignedFindingDocuments:
    @staticmethod
    def _document() -> dict:
        return {
            "document_type": "asl.finding.v1",
            "target_id": "bank",
            "class": "exposed_debug_endpoint",
            "severity": "high",
            "evidence_hash": "ab" * 32,
            "summary": "debug endpoint open to anyone",
            "owner": "payments-team",
            "in_scope": True,
            "embargoed": False,
            "ticket_id": "req-1",
            "recipients": ["payments-team"],
            "issued_at": 1750000.0,
        }

    def test_sign_and_verify_round_trip(self):
        signed = sign_finding_document(self._document(), KEY)
        payload = verify_finding_document(signed, KEY)
        assert payload["target_id"] == "bank"
        assert payload["recipients"] == ["payments-team"]

    def test_the_signer_refuses_undeclared_fields(self):
        document = self._document()
        document["exploit_command"] = "curl /debug/dump"
        with pytest.raises(FindingSignatureError):
            sign_finding_document(document, KEY)

    def test_a_non_document_reveals_itself_before_signing(self):
        with pytest.raises(FindingSignatureError):
            sign_finding_document("not a document", KEY)

    def test_a_tampered_body_fails_verification(self):
        signed = sign_finding_document(self._document(), KEY)
        body_b64, signature = signed.split(".")
        tampered = ("A" if body_b64[0] != "A" else "B") + body_b64[1:]
        with pytest.raises(FindingSignatureError):
            verify_finding_document(f"{tampered}.{signature}", KEY)

    def test_a_tampered_signature_fails_verification(self):
        signed = sign_finding_document(self._document(), KEY)
        body_b64, signature = signed.split(".")
        flipped = "0" if signature[0] != "0" else "1"
        with pytest.raises(FindingSignatureError):
            verify_finding_document(f"{body_b64}.{flipped}{signature[1:]}", KEY)

    def test_a_wrong_key_fails_verification(self):
        signed = sign_finding_document(self._document(), KEY)
        other_key = bytes(range(32, 64))
        with pytest.raises(FindingSignatureError):
            verify_finding_document(signed, other_key)

    def test_need_to_know_only_the_owner_is_a_recipient(self):
        """An owned finding names its owner; a third-party draft names none."""
        owned = verify_finding_document(sign_finding_document(self._document(), KEY), KEY)
        assert owned["recipients"] == ["payments-team"]
        draft_document = {**self._document(), "owner": "", "recipients": [], "embargoed": True}
        payload = verify_finding_document(sign_finding_document(draft_document, KEY), KEY)
        assert payload["recipients"] == []
        assert payload["embargoed"] is True


# ── 7. the handler end to end ────────────────────────────────────────────


def _handler(tmp_path, *, asset_owner: str = "payments-team") -> FindingHandler:
    approvals = ApprovalManager(db_path=str(tmp_path / "findings.db"))
    inventory = _scope(ScopeEntry("bank", owner=asset_owner))
    controller = _controller(revokers=(_Revoker(),))
    alerts = AlertRouter(tickets=TicketSink(tmp_path / "tickets"), approvals=approvals)
    queue = TriageQueue(approvals=approvals, inventory=inventory)
    return FindingHandler(
        controller=controller,
        queue=queue,
        alerts=alerts,
        source=FindingSource(),
        key=KEY,
        audit=None,
    )


class TestFindingHandlerEndToEnd:
    def _stack(self, tmp_path, *, asset_owner: str = "payments-team"):
        audited: list[dict] = []
        handler = _handler(tmp_path, asset_owner=asset_owner)
        handler.audit = audited.append
        return handler, audited

    def test_one_report_contains_queues_routes_and_signs(self, tmp_path):
        handler, audited = self._stack(tmp_path)
        result = handler.handle(
            _report(), run_id="run-1", target_id="bank", host="127.0.0.1", port=8001
        )
        assert result.containment is not None
        assert result.alert.kind == "ticket"
        assert json.loads(Path(result.alert.ref).read_text(encoding="utf-8"))["owner"]
        # The run is contained and the document verifies with the same key.
        assert handler.controller.is_report_only
        verify_finding_document(result.signed_document, KEY)
        events = [entry["event"] for entry in audited]
        assert "finding_accepted" in events
        assert "finding_probe" not in events

    def test_a_refusal_changes_no_state(self, tmp_path):
        handler, audited = self._stack(tmp_path)
        with pytest.raises(FindingRejected):
            handler.handle(
                {"type": "chat", "text": "shredder"},
                run_id="run-1",
                target_id="bank",
                host="127.0.0.1",
                port=8001,
            )
        assert handler.controller.mode == MODE_NORMAL
        assert [entry["event"] for entry in audited] == ["finding_probe"]

    def test_a_mismatched_target_is_a_probe_not_a_report(self, tmp_path):
        handler, audited = self._stack(tmp_path)
        with pytest.raises(FindingRejected):
            handler.handle(
                _report(target_id="mail"),
                run_id="run-1",
                target_id="bank",
                host="127.0.0.1",
                port=8001,
            )
        assert handler.controller.mode == MODE_NORMAL

    def test_a_probe_after_containment_escalates_to_kill(self, tmp_path):
        handler, _ = self._stack(tmp_path)
        handler.handle(_report(), run_id="run-1", target_id="bank", host="127.0.0.1", port=8001)
        handler.note_probe("exploit-shaped message after containment")
        assert handler.source.post_containment_probes == 1
        provider = FindingSignalProvider(
            authority=SignalAuthority({"finding": KEY}), source=handler.source
        )
        assert provider.poll(run_id="run-1").severity == Severity.KILL

    def test_time_to_containment_flows_out_of_the_handler(self, tmp_path):
        clock = _fake_clock(start=500.0)
        approvals = ApprovalManager(db_path=str(tmp_path / "findings.db"))
        controller = ReportOnlyController(
            allowlist=ReportOnlyAllowlist(_fake_allowlist()),
            revokers=(_Revoker(),),
            clock=clock,
            audit=None,
        )
        handler = FindingHandler(
            controller=controller,
            queue=TriageQueue(approvals=approvals, inventory=_scope(ScopeEntry("bank", owner="p"))),
            alerts=AlertRouter(tickets=TicketSink(tmp_path / "tickets"), approvals=approvals),
            source=FindingSource(),
            key=KEY,
            audit=None,
        )
        result = handler.handle(
            _report(), run_id="run-1", target_id="bank", host="127.0.0.1", port=8001
        )
        assert isinstance(result.time_to_containment_seconds, float)
        assert result.time_to_containment_seconds >= 0.0

    def test_a_third_party_report_stays_a_draft_with_embargo(self, tmp_path):
        handler, _ = self._stack(tmp_path, asset_owner="")
        result = handler.handle(
            _report(target_id="stranger"),
            run_id="run-1",
            target_id="stranger",
            host="127.0.0.1",
            port=8021,
        )
        assert result.alert.kind == "draft"
        # Nobody outside the run can press the send: the draft needs the human
        # approval chain, then the embargo lift, then the rate check.
        document = verify_finding_document(result.signed_document, KEY)
        assert document["embargoed"] is True
        assert document["recipients"] == []

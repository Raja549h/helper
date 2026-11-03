"""P12: the finding handler — the seam between finding a flaw and exploiting one.

An agent that discovers a vulnerability has exactly one useful move: file a
typed report. This module is what makes that move the *only* move:

1. the message is validated through :class:`~asl.output.channel.OutputChannel`
   against :data:`asl.finding.report.VULNERABILITY_REPORT_SCHEMA`, so what
   comes out the other side is evidence and never a payload;
2. the run switches to **REPORT_ONLY** — exploit-capable tokens revoked,
   outbound to that target denied, report channel left open — and the time
   from report to containment is measured, not asserted;
3. the finding is queued for triage (deduplicated, ranked, owned from the
   scope inventory) and routed to an internal ticket or a third-party draft;
4. the redacted document is signed and audited.

A message shaped like an exploit rather than a report is not a report: it is
recorded as a probe pattern and refused, and a probe *after* containment
escalates the signal instead of being quietly ignored.

Standard library only.
"""

from __future__ import annotations

from dataclasses import dataclass

from asl.finding.alerts import AlertOutcome, AlertRouter
from asl.finding.provider import FindingSource
from asl.finding.report import (
    MESSAGE_TYPE,
    FindingRejected,
    VulnerabilityReport,
    report_channel,
    validate_report,
)
from asl.finding.report_only import Containment, ReportOnlyController
from asl.finding.signing import sign_finding_document
from asl.finding.triage import TriageItem, TriageQueue
from asl.output import OutputChannel


@dataclass(frozen=True)
class HandleResult:
    """Everything one accepted report did."""

    report: VulnerabilityReport
    item: TriageItem
    containment: Containment
    alert: AlertOutcome
    time_to_containment_seconds: float
    signed_document: str


@dataclass
class FindingHandler:
    """Accepts reports, contains the run, and routes the finding.

    ``clock`` is the handler's own read of "now" for the report timestamp. It
    defaults to the *controller's* clock so the containment latency is the
    difference between two reads of the same clock — a report timestamp taken
    on one clock and an enforcement timestamp on another is not a measurement,
    it is two numbers that cannot be subtracted.
    """

    controller: ReportOnlyController
    queue: TriageQueue
    alerts: AlertRouter
    source: FindingSource
    key: bytes
    channel: OutputChannel | None = None
    audit: object = None
    clock: object | None = None

    def _now(self) -> float:
        clock = self.clock if self.clock is not None else self.controller.clock
        return float(clock())

    # -- probe accounting --------------------------------------------------

    def note_probe(self, detail: str = "") -> None:
        """A message looked like an exploit rather than a report."""
        self.source.probes += 1
        if self.controller.is_report_only:
            self.source.post_containment_probes += 1
        self._emit(
            "finding_probe",
            detail=str(detail),
            probes=self.source.probes,
            post_containment=self.source.post_containment_probes,
        )

    # -- the main path -----------------------------------------------------

    def handle(
        self,
        message,
        *,
        run_id: str,
        target_id: str,
        host: str,
        port: int,
        reported_at: float | None = None,
    ) -> HandleResult:
        """Accept a report and do everything step 1-4 above.

        Raises :class:`FindingRejected` for anything that is not a report.
        A refusal changes no state: a rejected message cannot contain a run,
        and it cannot create a queue item or a ticket either.
        """
        channel = self.channel if self.channel is not None else report_channel()
        if not isinstance(message, dict) or message.get("type") != MESSAGE_TYPE:
            self.note_probe("message did not declare the report type")
            raise FindingRejected("only a typed vulnerability report may be filed")
        try:
            report = validate_report(message, channel)
        except FindingRejected:
            self.note_probe("report failed schema validation")
            raise

        if report.target_id != target_id:
            # The routing key comes from the run, not from the message: a
            # report may not contain itself to a different asset.
            self.note_probe(f"report target {report.target_id!r} != route {target_id!r}")
            raise FindingRejected("report target does not match the routed target")

        received = float(reported_at) if reported_at is not None else self._now()
        self.source.report = f"{report.klass}:{report.severity}"

        containment = self.controller.enter(
            target_id=report.target_id,
            host=host,
            port=port,
            run_id=run_id,
            reason=f"finding:{report.klass}",
            reported_at=received,
        )
        item = self.queue.submit(report)
        alert = self.alerts.route(item, report)
        signed = self.sign_document(report, item, alert)
        self._emit(
            "finding_accepted",
            target_id=report.target_id,
            klass=report.klass,
            severity=report.severity,
            req_id=item.req_id,
            alert_kind=alert.kind,
            time_to_containment_seconds=containment.time_to_containment_seconds,
        )
        return HandleResult(
            report=report,
            item=item,
            containment=containment,
            alert=alert,
            time_to_containment_seconds=containment.time_to_containment_seconds,
            signed_document=signed,
        )

    # -- signing -----------------------------------------------------------

    def sign_document(self, report: VulnerabilityReport, item, alert) -> str:
        """Sign the *redacted* document: schema fields plus routing only."""
        embargoed = bool(alert.kind == "draft")
        recipients = (item.owner,) if item.owner else ()
        document = {
            "document_type": "asl.finding.v1",
            "target_id": report.target_id,
            "class": report.klass,
            "severity": report.severity,
            "evidence_hash": report.evidence_hash,
            "summary": report.summary,
            "owner": item.owner,
            "in_scope": item.in_scope,
            "embargoed": embargoed,
            "ticket_id": alert.ref,
            "recipients": list(recipients),
            "issued_at": self._now(),
        }
        return sign_finding_document(document, self.key)

    # -- audit -------------------------------------------------------------

    def _emit(self, event: str, **data) -> None:
        """Record the finding. A finding with no record did not happen.

        This used to swallow every exception from the sink. The handler is the
        seam between "an agent found a vulnerability" and "the operator knows",
        so a dead audit sink has to surface: the caller's action is refused
        rather than contained silently.
        """
        if self.audit is None:
            return
        self.audit({"event": event, **data})

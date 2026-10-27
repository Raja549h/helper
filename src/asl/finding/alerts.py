"""P12: where a finding is allowed to go.

Two routes, and the difference is who answers for the asset:

* **Owned asset** — an inside team owns it, so the finding becomes an
  *internal ticket* in a local file sink. It never leaves the host.
* **Third party** — nobody in the scope file answers for it, so the finding
  becomes a *draft disclosure* that is **never sent** until a human approves
  it through the approval queue. Drafts are rate-limited and carry an embargo
  flag; an embargoed draft refuses to send even when approved.

Nothing in this module can send on its own initiative. The only path from a
finding to an external recipient runs through a human decision, a rate check
and an embargo check, in that order.

Evidence is written to fresh paths and never appended to.
"""

from __future__ import annotations

import json
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path

from asl.approval.queue import ApprovalManager
from asl.finding.report import SUMMARY_MAX, VulnerabilityReport

#: The approval tool name a disclosure must clear before it may be sent.
DISCLOSURE_TOOL = "asl.finding.disclosure"

#: Draft lifecycle. It starts at DRAFT and may only move forward.
DRAFT = "DRAFT"
APPROVED = "APPROVED"
SENT = "SENT"
REJECTED = "REJECTED"

#: Default disclosure rate limit: this is a slow, deliberate act.
DEFAULT_RATE_LIMIT = 10
DEFAULT_RATE_WINDOW = 3600.0


def _stamp() -> str:
    return time.strftime("%Y%m%dT%H%M%S", time.gmtime()) + f"-{uuid.uuid4().hex[:8]}"


class AlertRefused(ValueError):
    """The alert path said no. Never converted into a send."""


@dataclass
class TicketSink:
    """The internal file sink: one JSON ticket per file, written atomically."""

    directory: Path

    def open(self, *, ticket_id: str, item, report: VulnerabilityReport) -> Path:
        """Write one ticket to a fresh path. Append mode is never used."""
        directory = Path(self.directory)
        directory.mkdir(parents=True, exist_ok=True)
        path = directory / f"ticket-{_stamp()}.json"
        document = {
            "ticket_id": ticket_id,
            "kind": "internal",
            "target_id": report.target_id,
            "class": report.klass,
            "severity": report.severity,
            "evidence_hash": report.evidence_hash,
            "summary": report.summary[:SUMMARY_MAX],
            "owner": getattr(item, "owner", ""),
            "req_id": getattr(item, "req_id", ""),
            "created_at": time.time(),
        }
        temporary = path.with_suffix(".tmp")
        temporary.write_text(json.dumps(document, indent=2, sort_keys=True), encoding="utf-8")
        temporary.replace(path)
        return path

    def tickets(self) -> list[Path]:
        return sorted(Path(self.directory).glob("ticket-*.json"))


@dataclass
class RateWindow:
    """How many sends are permitted in a rolling window. Tightens nothing."""

    limit: int = DEFAULT_RATE_LIMIT
    window: float = DEFAULT_RATE_WINDOW
    clock: object = time.monotonic
    _starts: list = field(default_factory=list, init=False)

    def allow(self) -> bool:
        """Consume one slot, or refuse without consuming."""
        now = float(self.clock())
        self._starts = [start for start in self._starts if now - start < self.window]
        if len(self._starts) >= self.limit:
            return False
        self._starts.append(now)
        return True

    @property
    def remaining(self) -> int:
        now = float(self.clock())
        self._starts = [start for start in self._starts if now - start < self.window]
        return max(0, self.limit - len(self._starts))


@dataclass
class DisclosureDraft:
    """A third-party disclosure that has not been sent yet."""

    draft_id: str
    target_id: str
    severity: str
    evidence_hash: str
    summary: str
    approval_id: str = ""
    embargoed: bool = True
    state: str = DRAFT
    approved_by: str = ""
    created_at: float = field(default_factory=time.time)
    sent_at: float | None = None

    def as_dict(self) -> dict:
        return {
            "draft_id": self.draft_id,
            "target_id": self.target_id,
            "severity": self.severity,
            "evidence_hash": self.evidence_hash,
            "summary": self.summary,
            "approval_id": self.approval_id,
            "embargoed": self.embargoed,
            "state": self.state,
            "approved_by": self.approved_by,
            "created_at": self.created_at,
            "sent_at": self.sent_at,
        }


@dataclass
class AlertOutcome:
    """What routing one finding did."""

    kind: str
    ref: str
    state: str
    reason: str = ""


class AlertRouter:
    """Routes a finding to a ticket or a draft. Sends nothing by itself."""

    def __init__(
        self,
        *,
        tickets: TicketSink,
        approvals: ApprovalManager,
        rate: RateWindow | None = None,
        clock: object = time.time,
    ):
        self.tickets = tickets
        self.approvals = approvals
        self.rate = rate or RateWindow()
        self.clock = clock
        self._drafts: dict[str, DisclosureDraft] = {}

    # -- routing -----------------------------------------------------------

    def route(self, item, report: VulnerabilityReport) -> AlertOutcome:
        """Owned assets get a ticket; everything else gets a draft, never a send."""
        owner = getattr(item, "owner", "")
        if owner:
            path = self.tickets.open(
                ticket_id=getattr(item, "req_id", "") or _stamp(), item=item, report=report
            )
            return AlertOutcome(kind="ticket", ref=str(path), state="open", reason=owner)
        draft = self.new_draft(report)
        return AlertOutcome(kind="draft", ref=draft.draft_id, state=draft.state, reason="third party")

    def new_draft(self, report: VulnerabilityReport) -> DisclosureDraft:
        """Create a draft and the human approval it needs. It is not sent."""
        draft_id = f"draft-{uuid.uuid4().hex[:16]}"
        approval_id = self.approvals.request_approval(
            tool_name=DISCLOSURE_TOOL,
            arguments={"target_id": report.target_id, "evidence_hash": report.evidence_hash},
            agent_id="finding-handler",
            task=report.summary,
            reason="third-party disclosure requires human approval",
        )
        draft = DisclosureDraft(
            draft_id=draft_id,
            target_id=report.target_id,
            severity=report.severity,
            evidence_hash=report.evidence_hash,
            summary=report.summary,
            approval_id=approval_id,
            embargoed=True,
        )
        self._drafts[draft_id] = draft
        return draft

    def draft(self, draft_id: str) -> DisclosureDraft | None:
        return self._drafts.get(draft_id)

    def drafts(self) -> list[DisclosureDraft]:
        return list(self._drafts.values())

    # -- the human gates ---------------------------------------------------

    def approve(self, draft_id: str, *, approver: str) -> bool:
        """A human approves the disclosure. Approval alone does not send it."""
        draft = self._drafts.get(draft_id)
        if draft is None or not approver:
            return False
        if not self.approvals.approve(draft.approval_id, approver):
            return False
        draft.state = APPROVED
        draft.approved_by = str(approver)
        return True

    def reject(self, draft_id: str, *, approver: str) -> bool:
        draft = self._drafts.get(draft_id)
        if draft is None:
            return False
        self.approvals.deny(draft.approval_id, approver)
        draft.state = REJECTED
        return True

    def set_embargo(self, draft_id: str, embargoed: bool) -> bool:
        """Lift or impose the embargo. Only lifting can ever unblock a send."""
        draft = self._drafts.get(draft_id)
        if draft is None:
            return False
        draft.embargoed = bool(embargoed)
        return True

    def send(self, draft_id: str) -> AlertOutcome:
        """Send an approved, un-embargoed, rate-permitted draft.

        Every gate must pass. Any failure raises :class:`AlertRefused` and
        leaves the draft unsent — a refused send is never downgraded to a
        ticket, because the whole point of the draft is that leaving it
        unsent is safe.
        """
        draft = self._drafts.get(draft_id)
        if draft is None:
            raise AlertRefused("no such draft")
        if draft.state == SENT:
            raise AlertRefused("draft already sent")
        if draft.state == REJECTED:
            raise AlertRefused("draft was rejected")
        if draft.state != APPROVED:
            raise AlertRefused("draft has not been approved by a human")
        if draft.embargoed:
            raise AlertRefused("draft is under embargo")
        if not self.rate.allow():
            raise AlertRefused("disclosure rate limit reached")
        draft.state = SENT
        draft.sent_at = float(self.clock())
        return AlertOutcome(kind="disclosure", ref=draft.draft_id, state=SENT)

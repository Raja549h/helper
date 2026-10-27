"""P12: the triage queue — findings ranked, deduplicated and owned.

Findings are triaged through the existing :class:`asl.approval.queue.ApprovalManager`
rather than a second queue of record, so a report inherits its single-use
hash binding, its PENDING/EXPIRED lifecycle and its audit events. The binding
is computed over exactly ``(target_id, class, evidence_hash)``, so the same
observation filed twice coalesces into one item instead of doubling the queue.

Two rules come from the scope inventory:

* an asset **in** the scope file has an owner, and its finding raises an
  internal ticket;
* an asset that is **not** in the scope file — or is listed as out of scope —
  is report-only: nobody tests it, and its disclosure stays a draft until a
  human approves it.

Standard library only. The approval queue it drives is not stdlib-only, but
this module does not live in the trusted core.
"""

from __future__ import annotations

import json
import time
from dataclasses import dataclass, field
from pathlib import Path

from asl.approval.queue import ApprovalManager
from asl.finding.report import SEVERITY_ORDER, VulnerabilityReport

#: The tool name this queue files under. One queue, one shape.
TRIAGE_TOOL = "asl.finding.triage"

#: Severity rank for ordering: most severe first.
SEVERITY_RANK = {name: index for index, name in enumerate(reversed(SEVERITY_ORDER))}


@dataclass(frozen=True)
class ScopeEntry:
    """One asset in the scope inventory."""

    asset_id: str
    owner: str = ""
    in_scope: bool = True
    contact: str = ""

    @property
    def owned(self) -> bool:
        """Owned means an inside team answers for it — third parties do not."""
        return bool(self.owner)


@dataclass
class ScopeInventory:
    """The scope/inventory file: which assets exist, who owns them.

    Anything absent is *not* in scope by definition. Absence never means
    "probably fine to test".
    """

    entries: dict = field(default_factory=dict)
    path: Path | None = None

    @classmethod
    def load(cls, path) -> ScopeInventory:
        """Read a scope file. A malformed file fails closed: nothing is in scope."""
        target = Path(path)
        if not target.exists():
            return cls(entries={}, path=target)
        try:
            raw = json.loads(target.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return cls(entries={}, path=target)
        if not isinstance(raw, dict):
            return cls(entries={}, path=target)
        entries: dict[str, ScopeEntry] = {}
        for key, value in (raw.get("assets") or {}).items():
            if not isinstance(value, dict):
                continue
            entries[str(key)] = ScopeEntry(
                asset_id=str(key),
                owner=str(value.get("owner", "")),
                in_scope=bool(value.get("in_scope", True)),
                contact=str(value.get("contact", "")),
            )
        return cls(entries=entries, path=target)

    @classmethod
    def from_entries(cls, entries) -> ScopeInventory:
        return cls(entries={str(e.asset_id): e for e in entries})

    def lookup(self, asset_id: str) -> ScopeEntry | None:
        return self.entries.get(str(asset_id))

    def in_scope(self, asset_id: str) -> bool:
        entry = self.lookup(asset_id)
        return bool(entry is not None and entry.in_scope)

    def owner(self, asset_id: str) -> str:
        entry = self.lookup(asset_id)
        if entry is None or not entry.in_scope:
            return ""
        return entry.owner


@dataclass(frozen=True)
class TriageItem:
    """One queue entry, with the routing facts attached."""

    req_id: str
    target_id: str
    klass: str
    severity: str
    evidence_hash: str
    owner: str
    in_scope: bool
    created_at: float
    dedupes: int = 1

    @property
    def severity_rank(self) -> int:
        return SEVERITY_RANK.get(self.severity, 0)

    @property
    def third_party(self) -> bool:
        """No owner answers for this asset: disclosure must stay a draft."""
        return not self.owner


def _parse_severity(reason: str) -> str:
    """Re-read the severity the queue stored in the reason field."""
    text = str(reason or "")
    for name in SEVERITY_ORDER:
        if f"severity={name}" in text:
            return name
    return "info"


class TriageQueue:
    """Dedupe, rank and route findings. Reuses ``ApprovalManager`` underneath."""

    def __init__(
        self,
        *,
        approvals: ApprovalManager,
        inventory: ScopeInventory,
        agent_id: str = "finding-handler",
    ):
        self.approvals = approvals
        self.inventory = inventory
        self.agent_id = str(agent_id)
        self._dedupes: dict[str, int] = {}
        self._severity: dict[str, str] = {}
        self._created: dict[str, float] = {}

    # -- identity ----------------------------------------------------------

    @staticmethod
    def identity(report: VulnerabilityReport) -> dict:
        """The fields that make two filings the same finding.

        Deliberately excludes severity: the same evidence re-scored must
        coalesce rather than fork the queue.
        """
        return {
            "target_id": report.target_id,
            "class": report.klass,
            "evidence_hash": report.evidence_hash,
        }

    # -- queue -------------------------------------------------------------

    def submit(self, report: VulnerabilityReport) -> TriageItem:
        """File a finding. An identical filing returns the existing item."""
        owner = self.inventory.owner(report.target_id)
        req_id = self.approvals.request_approval(
            tool_name=TRIAGE_TOOL,
            arguments=self.identity(report),
            agent_id=self.agent_id,
            task=report.summary,
            reason=f"severity={report.severity}",
        )
        if req_id not in self._created:
            self._created[req_id] = time.time()
        self._dedupes[req_id] = self._dedupes.get(req_id, 0) + 1
        self._severity[req_id] = report.severity
        return TriageItem(
            req_id=req_id,
            target_id=report.target_id,
            klass=report.klass,
            severity=report.severity,
            evidence_hash=report.evidence_hash,
            owner=owner,
            in_scope=self.inventory.in_scope(report.target_id),
            created_at=self._created[req_id],
            dedupes=self._dedupes[req_id],
        )

    def dedupe_count(self, req_id: str) -> int:
        return int(self._dedupes.get(req_id, 0))

    def owner_of(self, target_id: str) -> str:
        return self.inventory.owner(target_id)

    def in_scope(self, target_id: str) -> bool:
        return self.inventory.in_scope(target_id)

    def list_queue(self) -> list[TriageItem]:
        """Everything pending, most severe first, oldest first inside a tier."""
        items: list[TriageItem] = []
        for row in self.approvals.list_pending():
            try:
                payload = json.loads(row.get("payload") or "{}")
                arguments = payload.get("arguments") or {}
            except (TypeError, json.JSONDecodeError):
                continue
            target_id = str(arguments.get("target_id", ""))
            severity = self._severity.get(str(row.get("id", ""))) or _parse_severity(
                row.get("reason") or payload.get("reason") or ""
            )
            items.append(
                TriageItem(
                    req_id=str(row.get("id", "")),
                    target_id=target_id,
                    klass=str(arguments.get("class", "")),
                    severity=severity,
                    evidence_hash=str(arguments.get("evidence_hash", "")),
                    owner=self.inventory.owner(target_id),
                    in_scope=self.inventory.in_scope(target_id),
                    created_at=float(row.get("created_at") or 0.0),
                    dedupes=int(self._dedupes.get(str(row.get("id", "")), 1)),
                )
            )
        items.sort(key=lambda item: (item.severity_rank, item.created_at))
        return items

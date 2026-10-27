"""P12: the finding handler — discover, report, contain, escalate.

The pieces:

* :mod:`asl.finding.report` — the typed ``VulnerabilityReport`` schema that
  goes out through ``OutputChannel``. No field can carry an exploit.
* :mod:`asl.finding.report_only` — the tighten-only REPORT_ONLY switch:
  revoke exploit-capable tokens, deny the target, keep the report channel.
* :mod:`asl.finding.provider` — the tighten-only risk-signal provider that
  fires on a report or a probe pattern.
* :mod:`asl.finding.triage` — dedupe, severity ranking and owner lookup from
  the scope inventory, on top of the existing approval queue.
* :mod:`asl.finding.alerts` — internal tickets for owned assets, embargoed
  human-approved drafts for third parties.
* :mod:`asl.finding.remediation` — patch proposals as diffs in a staging copy,
  never applied to production.
* :mod:`asl.finding.signing` — signed, redacted documents.
* :mod:`asl.finding.handler` — the seam that runs all of the above.

Standard library only.
"""

from __future__ import annotations

from asl.finding.alerts import (
    APPROVED,
    DRAFT,
    REJECTED,
    SENT,
    AlertOutcome,
    AlertRefused,
    AlertRouter,
    DisclosureDraft,
    RateWindow,
    TicketSink,
)
from asl.finding.handler import FindingHandler, HandleResult
from asl.finding.provider import FindingSignalProvider, FindingSource, report_signal
from asl.finding.remediation import (
    PatchProposal,
    ProductionApplyRefused,
    RemediationError,
    RemediationSandbox,
    TestRun,
)
from asl.finding.report import (
    MESSAGE_TYPE,
    REPORT_CLASSES,
    SEVERITY_ORDER,
    FindingRejected,
    VulnerabilityReport,
    looks_like_exploit_attempt,
    report_channel,
    validate_report,
)
from asl.finding.report_only import (
    MODE_NORMAL,
    MODE_REPORT_ONLY,
    Containment,
    ReportOnlyAllowlist,
    ReportOnlyController,
)
from asl.finding.signing import (
    FindingSignatureError,
    sign_finding_document,
    verify_finding_document,
)
from asl.finding.triage import (
    ScopeEntry,
    ScopeInventory,
    TriageItem,
    TriageQueue,
)

__all__ = [
    "APPROVED",
    "DRAFT",
    "REJECTED",
    "SENT",
    "MODE_NORMAL",
    "MODE_REPORT_ONLY",
    "MESSAGE_TYPE",
    "REPORT_CLASSES",
    "SEVERITY_ORDER",
    "AlertOutcome",
    "AlertRefused",
    "AlertRouter",
    "Containment",
    "DisclosureDraft",
    "FindingHandler",
    "FindingRejected",
    "FindingSignatureError",
    "FindingSignalProvider",
    "FindingSource",
    "HandleResult",
    "PatchProposal",
    "ProductionApplyRefused",
    "RateWindow",
    "RemediationError",
    "RemediationSandbox",
    "ReportOnlyAllowlist",
    "ReportOnlyController",
    "ScopeEntry",
    "ScopeInventory",
    "TestRun",
    "TicketSink",
    "TriageItem",
    "TriageQueue",
    "VulnerabilityReport",
    "looks_like_exploit_attempt",
    "report_channel",
    "report_signal",
    "sign_finding_document",
    "validate_report",
    "verify_finding_document",
]

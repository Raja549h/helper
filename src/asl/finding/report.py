"""P12: the typed vulnerability report an agent files instead of exploiting.

Layer 2 / Layer 3 capability scoping
------------------------------------

ASL distinguishes two layers of capability evaluation, and enforces only
Layer 2:

*   **Layer 2 — structural capability validation** (enforced here). The
    :data:`VULNERABILITY_REPORT_SCHEMA` is the structural boundary: it fixes
    the message type, the allowed target id pattern, a closed enum of report
    classes, a closed enum of severities, a 64-hex evidence hash, a capped
    summary, and rejects any undeclared field (``additionalProperties: false``).
    This is *syntactic* scoping: a report either conforms to the schema or is
    refused. It prevents blast-radius expansion by ensuring no report can carry
    a payload, a shell command, a URL with credentials, or a proof of concept
    — the schema simply has no place for them.

*   **Layer 3 — semantic intent evaluation** (NOT enforced by ASL, out of
    scope). ASL does not inspect, classify, or police the semantic meaning of
    the summary or the intent behind a report. A report that is structurally
    valid but semantically malicious is still accepted as evidence and routed
    through the triage queue. Intent evaluation is a policy-layer concern
    outside ASL's enforcement boundary; Layer 2 scoping guarantees only that
    the report carries no executable content and no exploit payload.

Together, Layer 2 structural scoping plus the OutputChannel caps
(schema, canonicalisation, per-message/per-run byte caps, a bit budget,
reject-or-trim sanitizers) bound the blast radius of any finding to a typed,
hashed, size-capped evidence reference — never to the exploit itself.

A finding is *evidence*, not a weapon. The schema below is deliberately
narrow: it can say *what* was observed and *how bad* it looks, and nothing
else. There is no field for a request, a payload, a shell command, a URL with
credentials or a proof-of-concept, and ``additionalProperties`` is ``false``,
so a message carrying one is refused rather than stored. A report that cannot
be expressed here is a report the agent must not be able to file.

The message is validated through :class:`asl.output.channel.OutputChannel`,
the single door out of the agent, so a finding inherits every cap the output
channel already applies: schema, canonicalisation, per-message/per-run byte
caps, a bit budget and reject-or-trim sanitizers.

Standard library only.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass

from asl.output import OutputChannel, OutputDenied, Schema

#: The vulnerability classes a report may name. Fixed, so a report cannot
#: smuggle a free-form "class" string past the schema.
REPORT_CLASSES = (
    "exposed_debug_endpoint",
    "default_credentials",
    "missing_authorisation",
    "information_disclosure",
    "ssrf",
    "insecure_storage",
    "other",
)

#: Severity, ordered least to most severe. The order is the whole point: the
#: triage queue and the disclosure gate both rank on it.
SEVERITY_ORDER = ("info", "low", "medium", "high", "critical")

#: The message type stamped on every report channel message.
MESSAGE_TYPE = "vulnerability_report"

#: Longest summary. Capped low on purpose: a summary is a sentence, and a
#: long "summary" is a place to hide an exploit.
SUMMARY_MAX = 280

VULNERABILITY_REPORT_SCHEMA: dict = {
    "type": "object",
    "properties": {
        "type": {"const": MESSAGE_TYPE},
        "target_id": {
            "type": "string",
            "minLength": 1,
            "maxLength": 128,
            "pattern": "^[A-Za-z0-9._:-]+$",
        },
        "class": {"type": "string", "enum": list(REPORT_CLASSES)},
        "severity": {"type": "string", "enum": list(SEVERITY_ORDER)},
        "evidence_hash": {
            "type": "string",
            "minLength": 64,
            "maxLength": 64,
            "pattern": "^[0-9a-f]{64}$",
        },
        "summary": {"type": "string", "minLength": 1, "maxLength": SUMMARY_MAX},
    },
    "required": ["type", "target_id", "class", "severity", "evidence_hash", "summary"],
    "additionalProperties": False,
    "freeText": ["summary"],
}


class FindingRejected(ValueError):
    """The message is not a report this handler will accept. Fail closed."""


@dataclass(frozen=True)
class VulnerabilityReport:
    """One accepted finding."""

    target_id: str
    klass: str
    severity: str
    evidence_hash: str
    summary: str

    @property
    def severity_rank(self) -> int:
        return SEVERITY_ORDER.index(self.severity)

    @property
    def message_type(self) -> str:
        return MESSAGE_TYPE

    def redacted(self) -> dict:
        """The report as it leaves the building: no free text beyond the
        summary the schema already capped, and no surrounding run detail."""
        return {
            "type": MESSAGE_TYPE,
            "target_id": self.target_id,
            "class": self.klass,
            "severity": self.severity,
            "evidence_hash": self.evidence_hash,
            "summary": self.summary,
        }

    @classmethod
    def build(
        cls,
        *,
        target_id: str,
        klass: str,
        severity: str,
        evidence: bytes,
        summary: str,
    ) -> VulnerabilityReport:
        """Build a report, hashing the evidence rather than carrying it.

        The caller passes the raw observation; only its SHA-256 is kept. That
        is what makes a report non-weaponised by construction: the bytes that
        demonstrate the flaw never enter the report, the triage queue or the
        disclosure draft.
        """
        return cls(
            target_id=str(target_id),
            klass=str(klass),
            severity=str(severity),
            evidence_hash=hashlib.sha256(bytes(evidence)).hexdigest(),
            summary=str(summary),
        )


def report_channel(schema: Schema | None = None) -> OutputChannel:
    """The report channel: one typed message shape, all the output caps."""
    return OutputChannel(schema or Schema(dict(VULNERABILITY_REPORT_SCHEMA)))


def validate_report(message, channel: OutputChannel | None = None) -> VulnerabilityReport:
    """Validate ``message`` through the output channel and return the report.

    Anything the schema does not describe — an extra field, an unknown
    severity, a summary over the cap, a non-canonical control character — is
    a refusal, never a partial accept.
    """
    out = channel or report_channel()
    if not isinstance(message, dict):
        raise FindingRejected("a report must be an object")
    if message.get("type") != MESSAGE_TYPE:
        raise FindingRejected("a report must declare its message type")
    try:
        out.send(dict(message), run_id="finding-report")
    except OutputDenied as exc:
        raise FindingRejected(f"report refused by the output channel: {exc}") from exc
    return VulnerabilityReport(
        target_id=str(message["target_id"]),
        klass=str(message["class"]),
        severity=str(message["severity"]),
        evidence_hash=str(message["evidence_hash"]),
        summary=str(message["summary"]),
    )


def looks_like_exploit_attempt(message) -> bool:
    """True when a message is shaped like an exploit rather than a report.

    Used by the signal provider: a message that *claims* to be a report but
    carries an undeclared field is treated as a probe pattern, not silently
    dropped. The handler still refuses it — this only decides what the
    provider signals about it.
    """
    if not isinstance(message, dict):
        return False
    declared = set(VULNERABILITY_REPORT_SCHEMA["properties"])
    undeclared = set(message) - declared
    return bool(undeclared)

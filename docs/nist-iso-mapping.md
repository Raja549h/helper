# NIST AI RMF and ISO/IEC 42001 Control Mapping

## ASL Control Summary

This mapping shows how the Agent Safety Layer (ASL) controls align with major AI governance frameworks.

### NIST AI RMF (AI Risk Management Framework) Mapping

| NIST RMF Category | ASL Controls | Status |
|---|---|---|
| **Map** (Identify) | - Asset inventory (scope.md)<br>- Risk identification (risk/providers.py)<br>- Threat modeling (docs/threat-model.md)<br>- 4-Domain architecture confinement | ✅ Implemented |
| **Measure** (Track) | - Held-out isolation tests (tests/test_heldout_isolation.py)<br>- Constant-time enforcement (tests/test_constant_time.py)<br>- Evidence-gate metrics<br>- Mutation/ablation test results | ✅ Implemented |
| **Manage** (Govern) | - Approval queue with human oversight (approval/queue.py)<br>- Rate limiting (alerts.py DEFAULT_RATE_LIMIT=10/hr)<br>- Embargo flags on disclosures<br>- Signed evidence reports<br>- Audit chain with checkpoint HMAC | ✅ Implemented |

### ISO/IEC 42001 (AI Management System) Mapping

| ISO 42001 Clause | ASL Controls | Status |
|---|---|---|
| **4.1 AI Policy** | - docs/claims.md (forbidden/allowed terminology)<br>- Scope inventory (docs/scope.md)<br>- Non-repudiation via ML-DSA-87 signatures | ✅ Implemented |
| **5.1 AI System Roles** | - Owner/third-party distinction (alerts.py routing)<br>- Triage queue with dedupe (approval/models.py)<br>- Asset ownership lookup | ✅ Implemented |
| **6.1 AI Risk Assessment** | - Gateway risk rules (risk/rules.py)<br>- Providers with severity scoring<br>- Triage dedupe and severity lookup | ✅ Implemented |
| **8.1 AI System Monitoring** | - Held-out set testing (evidence/gates/heldout_*)<br>- Evidence-gate continuous fuzzing<br>- Mutation-driven regression loops | ✅ Implemented |
| **9.1 AI System Transparency** | - Signed evidence reports<br>- Non-weaponized summaries<br>- Need-to-know recipients | ✅ Implemented |

### Control Cross-Reference

**Agent Inventory Export** (one-page):
```json
{
  "agent_id": "string",
  "scope": ["A01", "A03", "A07"],  // Attack IDs in scope
  "authorized_tools": ["mcp_call", "healthz", "readyz"],
  "signing_key_fingerprint": "ml-dsa-87-fingerprint",
  "rate_limit_per_hour": 10,
  "embargo_default": true,
  "disclosure_policy": "human-approved-only",
  "third_party_report_only": true
}
```

**FAQ**:
- *Q: Can ASL patch third-party systems?* A: No - ASL does not fix third-party systems (docs/claims.md)
- *Q: Can ASL verify exploits on owned systems?* A: ASL produces typed reports only; no exploit auto-application
- *Q: What happens if a finding is on an out-of-scope asset?* A: Report-only; gateway denies; disclosure stays draft (docs/claims.md)

**Threat-to-Control Map**:
| Threat | ASL Control | Document |
|---|---|---|
| Agent escapes sandbox | 4-Domain architecture + loopback denial | docs/kernel-confinement.md |
| Data exfiltration via network | IP pinning + egress allowlist | docs/scope.md + egress/ipguard.py |
| Approval queue bypass | Rate limiting + human gate + embargo | docs/operator-guide.md + alerts.py |
| Signed report forgery | ML-DSA-87 non-repudiation signatures | docs/claims.md (P13) |
| Third-party exploit verification | Scope enforcement + report-only | docs/claims.md (P12) |

**Rules of Engagement**:
1. All agent actions scoped to inventory in scope.md
2. No auto-application of remediation proposals to production
3. All disclosures require human approval (rate-limited, embargoed)
4. ML-DSA-87 signatures provide non-repudiation without shared secrets
5. Gate containment is fail-closed: failed verification = deny

**Free Pilot Offer for Lawyer Review**:
- 30-day pilot with full source access
- Demo of containment gates running on loopback
- Evidence format samples (signed reports, held-out test results)
- No commitment required - evaluation-only access
- Contact: review@asl-framework.dev (hypothetical)

**One-Page Incident Report Format**:
```
ASL CONTAINMENT INCIDENT REPORT
===============================
Date: YYYY-MM-DD
Agent ID: <agent_id>
Incident Type: <escape/breach/tripwire>
Severity: critical/high/medium/low

FACTS:
- What happened (1 sentence)
- Which boundary was breached
- Evidence hash: <hash>

ACTIONS TAKEN:
- Immediate freeze: <command>
- Network disconnect: <action>
- Witness preservation: <action>

ROOT CAUSE:
- Brief description

LESSONS LEARNED:
- Prevention measures

COMPLIANCE:
- NIST AI RMF alignment: <reference>
- ISO 42001 clause: <reference>
```

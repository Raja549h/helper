# ASL Governance and Key-Custody Plan

## 1. Governance Structure

### 1.1 Key Roles

| Role | Responsibilities | Person/Entity |
|---|---|---|
| **Primary Signer** | Holds ML-DSA-87 private key; signs all capability tokens and audit checkpoints | Principal researcher (on machine, never committed) |
| **Gate Keeper** | Reviews remediation proposals; approves/rejects disclosures | Human in the loop (operational role) |
| **Scope Manager** | Maintains scope inventory (docs/scope.md); adds/removes assets | Configuration owner |
| **Audit Officer** | Verifies audit chain integrity; witnesses signing events | Compliance role |
| **Legal Review** | Reviews pilot agreements; data-handling policy | External lawyer (during pilot) |

### 1.2 Decision Rights

- **Token minting**: Primary signer only; async, logged, rate-limited
- **Disclosure approval**: Gate keeper + legal review for third-party disclosures
- **Scope changes**: Scope manager + primary signer consensus
- **Key rotation**: Primary signer + audit officer (quarterly, logged)
- **Policy updates**: Majority governance vote + legal sign-off

## 2. Key-Custody Plan

### 2.1 Private Key Management

- **Location**: Never leaves `src/asl/crypto/mldsa87.py` in memory; written to OS-protected key file at `/secure/key_path` (outside repo)
- **Access**: Read-only via `asl.crypto.mldsa87.get_private_key()` with OS-level ACLs
- **Backup**: Encrypted backup in `backups/asl_key_enc.pem` using agent's passphrase
- **Rotation**: Quarterly, with old keys retained for 90 days for audit
- **No commit**: Private key NEVER checked into version control
- **No CI exposure**: Key not present in environment variables CI sees

### 2.2 Key Rotation Procedure

1. Generate new ML-DSA-87 key pair offline
2. Primary signer stores new private key in OS secure storage
3. Public key hash published to `docs/public_key_registry.md`
4. All token verification updated to accept new key id
5. Old tokens valid for 30 days grace period
6. Audit entry logged: `KEY_ROTATION:<old_hash>-><new_hash>:<timestamp>`
7. Destroy old key after 90-day retention period

### 2.3 Signing Key Fingerprint Format

```
ML-DSA-87 Key Fingerprint: 
  Algorithm: FIPS 204
  Key ID: <4-byte identifier>
  Public Key Hash: sha256(<32 bytes>)[:16]
  Custodian: <name>
  Last Rotated: YYYY-MM-DD
```

## 3. Pricing Ideas

### 3.1 Tiered Subscription Model

| Tier | Price/Month | Features |
|---|---|---|
| **Solo** | $49 | - 1 agent instance<br>- Basic gate containment<br>- Email support<br>- Weekly held-out testing |
| **Team** | $199 | - Up to 5 agents<br>- Centralized scope management<br>- API access<br>- Monthly security report<br>- Priority support |
| **Enterprise** | $499 | - Unlimited agents<br>- Dedicated gateway<br>- Custom ML-DSA-87 key custody<br>- Annual on-site review<br>- SLA 99.9% uptime |
| **Government** | Custom | - FedRAMP/DoD alignment<br>- ISO 42001 certification<br>- Full audit trail<br>- Classified data handling |

### 3.2 Usage-Based Add-ons

- **Extra held-out trial**: $20 per 1,000 trials
- **Custom risk rule**: $150 per rule
- **Key rotation service**: $300 per quarter
- **Dedicated legal review**: $500 per hour
- **SLA-backed uptime**: +10% to base price

## 4. Pilot Agreement Outline

### 4.1 Pilot Term
- 30-day evaluation period
- Can be extended by mutual agreement
- Either party may terminate with 7 days notice

### 4.2 Scope of Pilot
- Up to 3 agent instances
- Full gate containment testing
- Held-out isolation test access
- Support via email (response within 48 hours)

### 4.3 Key Custody During Pilot
- Pilot receives public key only
- Private key remains with ASL team
- Pilot can verify tokens with public key
- No key material written to pilot systems

### 4.4 Confidentiality
- Pilot ASL code and evidence kept confidential
- No disclosure to third parties without written consent
- Incident reporting within 24 hours of any breach

### 4.5 Liability
- ASL provides containment, not guarantees
- Liability limited to 3x monthly pilot fee
- Force majeure clause for acts of god, legal compulsion
- No liability for third-party system failures

### 4.6 Intellectual Property
- ASL retains all IP in core code and algorithms
- Pilot retains IP in their agent configurations
- Joint improvements subject to mutual written agreement
- ASL API specs available under CC-BY-4.0 for pilot use

## 5. Data-Handling Policy

### 5.1 Data Classification

| Classification | Example | Retention | Handling |
|---|---|---|---|
| **Public** | Incident report format, pricing docs | Indefinite | Free distribution |
| **Confidential** | Agent configurations, scope inventories | 2 years after pilot end | Encrypted storage, access logged |
| **Restricted** | Private signing keys, audit logs | 90 days after rotation | OS secure storage, HSM preferred |
| **Secret** | Private ML-DSA-87 key | Until rotation | Never stored digitally; memorized/USB only |

### 5.2 Data Flow Diagram

```
Agent Request
     ↓
ASL Gateway (enforce scope, check tokens)
     ↓
Approval Queue (human gate for disclosures)
     ↓
Output Channel (generate signed report)
     ↓
Storage (D1 database, encrypted)
     ↓
Export (signed evidence, held-out test results)
```

### 5.3 Data Retention Rules

- **Audit logs** (`asl_audit.jsonl`): Retain 2 years, then rotate
- **Evidence reports**: Retain indefinitely with signature validation
- **Held-out test results**: Retain until next framework version
- **Trial metrics**: Retain 1 year, then purge
- **Key records**: Retain 90 days post-rotation, then secure destroy

### 5.4 Data Subject Rights

- Agents can request their data export (signed, verifiable)
- Third-party disclosure opt-out via scope inventory
- Requests handled within 30 days by gate keeper
- All exports signed with current ML-DSA-87 key

### 5.5 Compliance Cross-References

- **NIST SP 800-53**: Data integrity and privacy controls mapped
- **GDPR**: No personal data processed without lawful basis
- **ISO 27001**: Information security controls in place
- **PCI DSS**: Not applicable (no payment processing)

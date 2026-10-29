# ASL Pilot Agreement Outline (Draft)

This is an outline for discussion with legal. It is not a contract and has not been reviewed by counsel.

## 1. Parties

- **Provider**: ASL project maintainer (this repository)
- **Customer**: [legal entity]
- **Pilot term**: [30–90 days]

## 2. Scope

- ASL gateway deployed on customer-provided infrastructure (customer host)
- L3 evidence gate run (dev classes × 1,000 trials, blind held-out)
- Boundary ceiling report (9 solo gates)
- Signed evidence reports (ML-DSA-87 + Ed25519)
- Audit chain access

## 3. What Is Not Included

- Hardware kill relay, off-box witness, bare-metal kernel, frontier model cluster (customer-provided physical infrastructure)
- Real-model adversarial testing (customer runs their own red team)
- Custom integrations, on-site deployment, 24/7 support
- Legal review of customer-specific terms

## 4. Customer Obligations

- Provide a host meeting the solo-ceiling requirements (WSL2/Linux with namespaces preferred)
- Run the gate themselves and retain their own evidence copies
- Designate a human gate keeper for disclosure approvals
- Maintain scope inventory (which assets are in scope for testing)

## 5. Provider Obligations

- Provide ASL source code under the repository license
- Provide signed evidence reports and public keys
- Provide `scripts/verify_report.py` for independent verification
- Document gate procedure and failure modes

## 6. Warranty Disclaimer

ASL is provided "as is." The provider makes no warranties, express or implied, including merchantability, fitness for a particular purpose, or non-infringement. ASL reduces risk in tested scenarios; it does not guarantee survival against any threat.

## 7. Liability

The provider's liability is limited to the amount paid by the customer under the pilot, if any. The provider is not liable for indirect, consequential, or punitive damages.

## 8. Data Handling

ASL sends nothing by default. All processing is local to the customer host. Audit logs are stored in the customer's user application directory. The customer owns and controls all audit data. See `docs/privacy.md`.

## 9. Termination

Either party may terminate the pilot with [7] days' written notice. Upon termination, the customer ceases use of ASL and destroys any copies of signed reports they do not need for audit retention.

## 10. Governing Law

[TBD by legal]

## 11. Next Steps

1. Legal review of this outline
2. Customer signs pilot agreement
3. Provider deploys ASL on customer host
4. Customer runs L3 gate and boundary ceiling
5. Review results and decide on standard-tier engagement

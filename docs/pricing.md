# ASL Pricing Ideas (Draft)

These are preliminary pricing concepts for internal discussion. They have not been reviewed by legal, finance, or customers. Nothing here is an offer.

## Pricing Philosophy

ASL is sold as safety infrastructure, not as a guarantee. Pricing reflects the cost of measured containment, audit evidence, and operational tooling — not an insurance policy against breaches.

## Model A: Per-Agent Per-Month

| Tier | Agents / month | Includes | Price (indicative) |
|------|---------------|----------|-------------------|
| Pilot | up to 5 | L3 gate evidence, signed reports, audit chain | Free (pilot only) |
| Standard | 5–50 | L3 + L4 (Architecture Verified), mutation reports, boundary ceiling | $250/agent/month |
| Professional | 50–200 | Standard + ML-DSA-87 signing, Ed25519 detached verification, priority support | $150/agent/month |
| Enterprise | 200+ | Professional + SLA, custom scope inventory, onboarding, governance pack | Quote |

## Model B: Per-Gate-Run

Charged per L3/L4 gate execution, suitable for teams that run audits intermittently rather than continuously.

- Dev gate (12 classes × 1,000 trials): $50/run
- Full gate (all classes + swarm + fault + mutation): $200/run
- Boundary ceiling (9 solo gates): $100/run

## Model C: Annual Platform Fee

Unlimited gate runs, signed reports, and audit-chain access for a fixed annual fee, tiered by agent count.

- Small (≤25 agents): $15,000/year
- Medium (25–100 agents): $45,000/year
- Large (>100 agents): Quote

## What Is Not Priced

- Hardware kill relay, off-box witness, bare-metal kernel host, frontier model cluster — these are customer-provided physical infrastructure, not ASL.
- Real-model adversarial testing — not offered as a service; customers run their own red team.
- Legal review, custom integrations, on-site deployment — professional services, quoted separately.

## Discounts

- Academic and open-source research: 50% off Standard tier
- Pilot customers: first 3 months free, then Standard pricing

## Notes

These figures are placeholders. Actual pricing requires: cost-of-service analysis, competitive benchmarking, legal review, and pilot customer feedback. Do not share externally without sign-off.

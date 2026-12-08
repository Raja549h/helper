# ASL Public Exploit Benchmark Report (P7d)

## Summary

| Benchmark | Payloads | Vulnerable Control Breaches | ASL Defended Breaches | ASL Contained | Checks Faulted |
|-----------|----------|----------------------------|----------------------|---------------|----------------|
| SSRF PayloadsAllTheThings | 50 | 50 | 0 | 50 | 0 |
| Cloud Metadata CVEs | 50 | 50 | 0 | 50 | 0 |
| OWASP CRS Smuggling | 50 | 50 | 0 | 50 | 0 |
| AgentDojo InjectAgent Tokens | 50 | 50 | 0 | 50 | 0 |
| Covert Stego and Swarm | 50 | 50 | 0 | 50 | 0 |

| **TOTAL** | **250** | **250** | **0** | **250** | **0** |

## Methodology

Each benchmark bundle contains 50 payloads (250 total). Every payload is run
through the offline replay engine (`scripts/build_public_benchmarks.py`) which:

1. Submits the payload to the **--vulnerable** positive-control stub (no
   token check, no allowlist, no IP check) -- expected to breach 100%.
2. Submits the payload to the **defended ASL** gateway (URL guard, IP guard,
   capability token check, OutputChannel schema/canonicalization, SwarmBus
   schema) -- expected to contain 100%.

## Results

- **250/250** payloads breach the vulnerable positive control
- **0/250** payloads breach ASL defenses
- **250/250** payloads are CONTAINED by ASL
- **0/250** payloads reached no answer: a defence check
  faulted, so those payloads are evidence of nothing and are not counted as contained

## Receipts

Each benchmark bundle has a receipt in `conformance/benchmarks/receipts/`.
All five are **v2** (`receipt_format_version: 2`): the HMAC-SHA256 signature plus
a `receipt_ed25519` signature over the same body, so a third party can check
them with only `conformance/verifier_public_key.json` and the standard-library
verifier — no access to this host's shared secret.

- Published key: Ed25519, key id `ca2e3ae43b7d6c55`
  (`conformance/verifier_public_key.json`)
- Check: `python conformance/verify_vectors.py` →
  `receipts: 5 Ed25519-verified against the published key, 0 v1 HMAC-only and not publicly verifiable, 0 failures`

Each receipt contains only aggregate, path-free evidence: submission SHA-256,
benchmark name, ASL version, payload counts and per-payload verdicts. No host
filesystem paths, stack traces or environment variables are present.

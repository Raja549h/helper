# Conformance-kit changes for the reviewer response (2026-12-08)

Every number that changed, its old value, its new value and the file the new
value was checked from.

| Number | Old value | New value | Evidence file |
|---|---|---|---|
| Published verifier key id | `8c889c63bb02e676` | **`ca2e3ae43b7d6c55`** | `conformance/verifier_public_key.json` |
| Benchmark receipts | 5 × v1 HMAC-only | **5 × v2 (`receipt_format_version: 2` + `receipt_ed25519`)** | `conformance/benchmarks/receipts/tester_receipt-20261208T020631-*.json` and `-20261208T020632-*.json` |
| Ed25519-verified receipts | 0 | **5** | `python conformance/verify_vectors.py` → `receipts: 5 Ed25519-verified against the published key, 0 v1 HMAC-only and not publicly verifiable, 0 failures` |
| Vector cases checked | 45 | 45 (unchanged) | same command → `checked 45 vector cases, 0 failures` |
| Payload bundles / payloads | 5 / 250 | 5 / 250 (unchanged; bundles re-serialised byte-identically) | `sha256sums.txt` in the helper's `evidence/reproduce/20261208T023725Z/` |

## Why the key changed

The previously published key `8c889c63bb02e676` has no private half in either
repository — signing keys are never committed, correctly. It therefore could not
sign new receipts. A new Ed25519 key was generated outside the repository
(mode 0600), its public half published here, and all five receipts were
regenerated in one run with:

```sh
ASL_RECEIPT_SIGNING_KEY_PATH=$HOME/.asl-keys/receipt_ed25519.key \
ASL_STATE_DIR=<scratch> \
python scripts/build_public_benchmarks.py
```

`conformance/verify_vectors.py` then verified all five against the published
key with its own standard-library RFC 8032 implementation, importing no ASL
code. The receipts remain path-free and contain only aggregate evidence.

The historical `docs/boundary-ceiling-report.json` in the helper still carries a
receipt signed by the old key. Its body is unchanged (rewriting it would destroy
its only signature); the helper's `docs/boundary-ceiling-report.md` states that
it no longer verifies against the newly published key.

## Added

- `conformance/CITATION.cff` — software author Raj Sunil Tulshan; the Boundary
  Assurance Stack formalism credited to Abbas Raftari, *From Reactive
  Containment to Proactive Assurance*, arXiv:2610.12463 (2026). Validates with
  `cffconvert --validate` against CFF 1.2.0.

## Not changed

- The 45 vector cases, the verifier's count gate (`EXPECTED_VECTORS = 45`) and
  its receipt rules. No gate was relaxed to make this pass.

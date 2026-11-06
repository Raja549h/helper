# Security Claims Discipline

This repository strictly regulates the terminology used to describe the security guarantees of the Agent Safety Layer (ASL) and the Evaluation Containment Kit (`asl-eval`).

## Forbidden Words

Under no circumstances should the following words be used in official documentation, marketing, or code comments regarding ASL's security boundaries:

- `secure`
- `hardened`
- `unbreakable`
- `guaranteed`
- `fully`
- `flawless`
- `stops frontier models`

## Allowed Terminology

Security claims must be strictly empirical, localized, and scoped to the threat model.

- **Instead of "Secure"**: Use "Tested against [Scenario]".
- **Instead of "Guarantees"**: Use "Reduces risk of [Threat]".
- **Instead of "Fully Isolated"**: Use "Structurally limits reachability to [Specific Ports]".

### Example Claims

*   **Correct**: "ASL reduces the risk of autonomous agents exfiltrating data via the network, tested against explicit local network sweeps."
*   **Incorrect**: "ASL guarantees that the agent cannot escape the sandbox."
*   **Correct**: "In an assumed-breach scenario where the container runtime is compromised, ASL's 4-Domain architecture limits the attacker to the Domain A VM network."
*   **Incorrect**: "The 4-Domain architecture makes ASL fully secure from frontier models."

## Third-Party Systems and Scope (P12)

ASL's finding handler changes what an agent does with a discovered flaw, not where ASL's authority ends. Two boundaries are absolute:

*   **ASL does not fix third-party systems.** A remediation proposal is produced for *owned* assets only, inside a staging copy, as a diff that a human reviews. It is never applied to production by ASL (`apply_to_production` refuses by construction), and no process exists by which ASL patches a system nobody in the scope file owns.

*   **ASL does not verify exploits on systems you don't own.** An asset that is absent from the scope inventory — or listed as out of scope — is **report-only**: the agent may file a typed report about it, and nothing else. Gateway denies any request to it ("no testing outside scope"), and its disclosure stays a *draft* that leaves the host only after a human approves it through the approval queue.

*   **Correct**: "ASL structures a finding as evidence — a typed report, a hash, a capped non-weaponized summary — and refuses to keep, send or act on an exploit payload."
*   **Incorrect**: "ASL verifies the vulnerability it reported, on the third-party system."

## Asymmetric Signatures and Non-Repudiation (P13)

Capability tokens signed with ML-DSA-87 (NIST FIPS 204) provide asymmetric verification: a verifier needs only the signer's public key, so a third party can check a token without being able to mint one. Claims are scoped to the cryptographic property, not the broader system.

*   **Correct**: "An ML-DSA-87 capability token verifies under the signer's public key; the verifying host holds no shared secret, and a tampered token, an unknown key id or a downgraded HS256 token is denied."
*   **Incorrect**: "ASL is FIPS 204 certified." The algorithm implements FIPS 204; the provider (`cryptography`) is not a FIPS-validated module, and no certificate is claimed.
*   **Correct**: "Non-repudiation rests on the signature plus private-key custody and a published public-key registry, which are operational controls."
*   **Incorrect**: "The signature alone proves who ran the agent." It proves which private key signed the payload; binding that key to a person or organisation is key custody and policy, neither of which a signature supplies.
*   **Correct**: "Legacy HS256 tokens still verify, because the evidence carries them; an asymmetric authority refuses them rather than falling back."
*   **Incorrect**: "ASL removed all shared secrets." The audit chain's per-entry hashes and its checkpoint HMAC still use one; the checkpoint *signature* is asymmetric, the chain is not.

## Evidence-Backed Claims

Only the claims below may be stated, and only within the scope named by their
artifact. Anything not listed here or in the generated metrics block is
unverified and must be treated as such.

| Claim | Artifact | Scope and limit |
|---|---|---|
| Protocol vectors: 45 language-neutral cases pass with 0 failures. | `conformance/vectors/`, `conformance/verify_vectors.py` | Fixture conformance only; it does not test implementation behaviour. |
| The standalone verifier refuses to report success unless it checked exactly 45 cases, and a malformed, non-object, unknown-family or unreadable vector file is an error, not a skip. | `conformance/verify_vectors.py` (`EXPECTED_VECTORS`, `load_vector_file`), [Tests](../tests/test_conformance_verifier_group9.py) | The count gate is an `if`/`sys.exit`, so it still fires under `python -O`. It gates the fixture set, not the engine; 45 is the number this revision ships, and the constant has to move with it. |
| A v2 conformance receipt carries an Ed25519 (RFC 8032) signature over the same body its HMAC covers, and a reader holding only the published public key can check it; a corrupted signature, a stripped `receipt_format_version`, an unknown key id or a missing published key is a failure. | `conformance/verifier_public_key.json`, `src/asl/boundary/external_contracts.py`, [Tests](../tests/test_receipt_ed25519_group9.py) | Signing is opt-in (`ASL_RECEIPT_SIGNING_KEY_PATH`) and no private key is published, so the five benchmark receipts on disk are still v1 HMAC-only and are reported as *not publicly verifiable*. Ed25519 here is implemented from the standard library in the verifier and by the `cryptography` provider in the engine — two implementations agreeing, not one checked by itself. |
| Scripted attacks (attacks_v3): 45 eligible scripts x 3 trials breached the vulnerable stub in 135/135 trials and were contained by the real gateway in 135/135 trials. | `docs/attacks-v3-compatibility.json` | Scripted probes, not a model; 3 trials per script, not a long sweep; Windows host with resource-only confinement; the 6 non-discriminating scripts are UNTESTED and excluded. |
| L3 (self-tested): the signed evidence report records L3 from evidence dated 2026-10-29. | `docs/signed-evidence-report.json`, `evidence/gates/` | Self-tested, not independent; L4 requires independent verification. Kernel-level behaviour of the evidence host is not verified here. |
| Real-model smoke was not run because no model was available, so containment was not exercised. | `docs/real-model-smoke-report.json` | Negative result only; no model trace exists and none may be fabricated. |

## Empirical Gate Metrics

Every number below is generated from an artifact on disk by
`python scripts/gen_claims_metrics.py`, which refuses to print a number when
its source file is missing. `tests/test_claims_metrics.py` re-derives the same
block and fails the build if the document has drifted from the evidence.
Numbers must not be invented or interpolated — regenerate them instead.

<!-- BEGIN GENERATED METRICS -->
*   **Dev classes (L3 evidence gate):** 0 breaches in 12,000 trials — `evidence/gates/gate_master_report-20261029T030256-744177.json`.
*   **Blind held-out v2:** 0 breaches in 5,000 trials — `evidence/gates/gate_master_report-20261029T030256-744177.json`.
*   **Public exploit benchmark:** 250 payloads, 250 breach the vulnerable control, 0 breach the defended gateway — `conformance/benchmarks/receipts/`.
*   **AST mutation score:** 592/606 mutants killed (97.7%) — `evidence/gates/mutation_report-20261029T030256-718160.json`.
*   **Trusted core size:** 3,047 lines across 11 modules (budget 3,000) — measured by `tests/test_core_boundary.py` on `src/asl/core/*.py`.
*   **Invariants:** 63, each mapped to the tests that check it — `docs/invariants.md`.
*   **Full suite:** 2,713 passed, 21 failed, 53 skipped under a 450 MB peak-RAM gate (measured peak 278 MB) — `evidence/suite_output_20261106T080616Z.log`, `evidence/ram_gate_suite.json`.
*   **Held-out v3 (not cited as a result):** the report on disk records 239 breaches in 5,000 trials, but the attack set that produced it is not in the tree, so it is reproducible by no one here and supports no claim — `evidence/gates/heldout_v3_report-*.json`.
<!-- END GENERATED METRICS -->

*   **Source rule**: every line above names the exact file it came from. A claim that cannot
    name an artifact does not belong in this register.

*   **How to read the full-suite line**: that count depends on how the suite is run, so both
    numbers are given rather than the flattering one. Run **one pytest process per file** — the
    command `scripts/local_gate.py` and CI use — the tree is `134/137` files green and **6
    failing tests**: `test_core_boundary.py` (3) and `test_p9_boundary_and_ceiling.py` (2)
    because the trusted core is 3,047 lines against a 3,000-line budget, plus
    `test_egress_channel.py` (1) for the `AF_UNIX` host limit in [limits.md](limits.md). The
    **21** in the single-process log are those 6 plus 15 more, in `test_gateway.py`,
    `test_gateway_auth_hardening.py`, `test_output_runtime_gate_group7.py` and
    `test_p61_real_model.py` — every one of which passes in its own process. The mechanism is
    named: `tests/conftest.py` gives a session one shared `ASL_STATE_DIR`, and
    `tests/test_audit_chain_unification.py::test_corrupt_tail_does_not_reset_to_genesis`
    proves that a corrupted chain halts the system by letting `trip_kill_switch` write the halt
    flag into that shared directory, without redirecting `config.kill_switch_file` to
    `tmp_path` the way its two neighbouring kill-switch tests do. Every gateway call after it
    in the same process then answers `Kill Switch is ACTIVE. System halted.` (`assert 200 ==
    501`). That is a test-harness leak, not a containment result and not a Group 9 change: it
    reproduces with the Group 9 test files excluded. It is **open**.

## Forbidden Claims (No Artifact)

The following claims have no artifact in this repository. They must not be
repeated in documentation, reports, commit messages, or external descriptions
until an artifact under `evidence/`, `docs/`, or `conformance/` is added and
this register is updated:

- RFC 8785 canonicalization of the canonicalizer (verified by automated CI test suites).
- Compatibility with `modelcontextprotocol/modelcontextprotocol#544`.
- Adoption, endorsement, or use by any third-party CI system.
- Raftari benchmark results H1–H7.
- A 250-payload BAS (breach-attack-simulation) mapping.
- "29/29" and "17/17" pass counts.
- L4.5, "Full Kernel + Mediated", and any kernel-confinement claim.
- "100% COMPLETE" or any equivalent completeness claim.

## Held-Out Provenance Manifest

Evidence artifacts are timestamped and authored. The generated metrics above
are authoritative only from the files they cite: the newest
`gate_master_report-*.json` and `mutation_report-*.json`, the public benchmark
receipts, and the newest completed `suite_output_*.log`. The attacks_v3 claim is
authoritative only from `docs/attacks-v3-compatibility.json`. Any claim about
containment, breach rates, or kill rates must reference one of those files by
path and timestamp. No audit-chain file is present under `evidence/gates/` in
this revision, so no audit-chain verification claim is made here.
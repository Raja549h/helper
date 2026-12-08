# ASL Reviewer FAQ

Questions reviewers commonly ask, with honest answers scoped to what this repository can and cannot demonstrate.

## What does ASL actually do?

ASL is an Agent Safety Layer: a mediated gateway that intercepts tool calls from agents, verifies capability tokens, enforces egress allowlists and IP pinning, scans outputs for prompt injection, and scores risk. Every action an agent takes is bound to a signed, single-use capability token. Nothing leaves the mediated channel without a valid token.

## What is the "solo ceiling"?

The solo ceiling is what one host can measure by itself. `asl boundary` measures 9 solo gates (TCB size, mutation kill rate, public benchmarks, dev/held-out trials, swarm, covert channel, fuzzer, wire contracts) and separately enumerates four physical dependencies that no single host can close: out-of-band power relay, off-box witness, bare-metal Linux kernel, and frontier model cluster. The verdict on this checkout is **NOT REACHED**: `asl boundary` reports 8/9 gates and exits 1 because `tcb_stdlib_loc` fails — the trusted core is 3,071 lines against a 3,000-line budget. A ceiling with a gap in it is not a ceiling; advancing beyond it still requires external physical infrastructure.

## Are the numbers real or asserted?

Every number in `docs/claims.md` is generated from an evidence artifact on disk by `scripts/gen_claims_metrics.py`, which refuses to print a number when its source file is missing. But the evidence artifacts are not all included in this snapshot: `evidence/gates/` is absent, so the generated block cannot be re-derived here and the script exits non-zero by design. Where the artifact is present in the tree, the number is measured; where it is not, the figure is a record of the host that produced it, not something a reader can check.

## Are the reports signed?

`docs/signed-evidence-report.json` carries two signatures:
- **ML-DSA-87** (embedded, 6170-char signature, public key in the report)
- **Ed25519** (detached: `docs/signed-evidence-report.ed25519` + `docs/signed-evidence-report.pub.json`)

That is the design, but it does not hold on this snapshot. The detached signature
names a document digest that matches no file in the tree, so
`scripts/verify_report.py` prints `NOT VERIFIED: report does not match the
signature digest` and `asl level` reports **L0**. Public-key-only verification
cannot be demonstrated from this checkout; it needs a report whose bytes match
the digest the signature names.

## Is ASL "unbreakable" / "bulletproof" / "guaranteed"?

No. Those words are forbidden in this repository (see `docs/claims.md`). ASL reduces risk in specific, tested scenarios. It does not guarantee survival against every threat. Uncontested claims are labeled "UNTESTED" or "interface only."

## What has NOT been tested?

- Real-model (frontier LLM) adversarial traffic — every attacker is a scripted grammar
- Native-Windows kernel confinement — proven under WSL2, untested on native Windows
- Hardware kill actuator and off-box witness — contracts only, interface only
- Honeytoken native file reads — needs eBPF/Falco, not built
- 8 red-team categories (egress proxy abuse, wipe, restart, races, spoofing, CSRF, consent, credentials) — interface only, not expanded

## Who wrote the held-out attacks?

See `docs/provenance-manifest.json`. heldout_v2 is authored by the ASL project (not independent). heldout_v3 exists on disk but its author and generator are unknown — it supports no claim.

## Can I reproduce the gate results?

Only in part. The evidence corpus the gate results were drawn from is not in this snapshot. `python scripts/run_l3_evidence_gates.py` (about 10–20 minutes under WSL2) regenerates `evidence/gates/*` on your own host, and `python -m asl.cli level` then re-signs from that corpus — but the numbers in `docs/claims.md` cannot be re-derived from the files shipped here. The full suite (`python run_tests.py --all`) takes about 13–14 minutes.

## What is not in the public kit?

`scripts/build_public_kit.py` scans for keys, host paths, and secrets before publishing. `docs/public-kit-allow.txt` and `docs/public-kit-deny.txt` record what is waived or excluded. Tests and evidence are deliberately excluded from the kit.

## Where is the legal review?

Not done. Governance, key custody, pricing, pilot agreements, and data-handling policies are drafted in `docs/governance-key-custody.md`, `docs/privacy.md`, `docs/limits.md`, and `docs/limitations.md`, but they need external legal review before any pilot.

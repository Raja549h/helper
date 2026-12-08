# Changes for the reviewer response (2026-12-08)

Every number that changed, its old value, its new value and the file the new
value was measured into. Nothing here is an estimate: each row names an artifact
written by the run that produced it.

| Number | Old value | New value | Evidence file |
|---|---|---|---|
| Trusted-core line count (`tcb_stdlib_loc`) | 3,047 lines | **3,071 lines** | `evidence/gates/tcb_stdlib_loc/output.txt` (`wc -l src/asl/core/*.py`) |
| Trusted-core over-budget margin | 47 lines | **71 lines** | same |
| Published receipt key id | `8c889c63bb02e676` | **`ca2e3ae43b7d6c55`** | `conformance/verifier_public_key.json` |
| Benchmark receipts | 5 × v1 HMAC-only (not publicly verifiable) | **5 × v2 Ed25519**, 0 v1, 0 failures | `python conformance/verify_vectors.py` output in `evidence/reproduce/20261208T023725Z/vectors.txt` |
| Calibrated range total wall clock | 270.5 s | **233.7 s** | `evidence/reproduce/20261208T023725Z/summary.json` |
| Calibrated range per-trial mean | 1.59 s | **1.371 s** | same |
| Calibrated range inconclusive count | 130 (2026-10-29 batch, superseded) | **0** | `evidence/reproduce/20261208T023725Z/manifest_<class>.jsonl` |
| Calibrated range contained | 170/170 (2026-11-05 run, no surviving per-trial artifact) | **170/170**, positive control **170/170 breached** | same |
| False-positive rate on the benign workload | not previously measured | **0/210 = 0.00 %** | `evidence/false-positive/20261208T022423Z/report.json` |
| Gate rows with a published input | 0 of 9 | **9 of 9** | `evidence/gates/<gate>/input.json` |
| Trusted-core line count in `docs/invariants.md` and `docs/tcb.md` | 2,927 lines (stale prose, contradicted by the gate) | **3,071 lines**, the measured figure | `evidence/gates/tcb_stdlib_loc/output.txt` (`wc -l src/asl/core/*.py` → 3071 total) |

## What changed and why

- **T1 — v2 receipts.** `scripts/build_public_benchmarks.py` regenerated all
  five receipts in one run against the newly published Ed25519 key
  (`conformance/verifier_public_key.json`, key id `ca2e3ae43b7d6c55`). The
  previously published key id `8c889c63bb02e676` has no private half in either
  repository — correctly, since signing keys are never committed — so it could
  not sign new receipts. A new key was generated outside the repository
  (`$HOME/.asl-keys/receipt_ed25519.key`, mode 0600), its public half published,
  and every receipts/key-id reference updated. The historical
  `docs/boundary-ceiling-report.json` still carries its old-key signature; its
  body is unchanged and `docs/boundary-ceiling-report.md` records that it no
  longer verifies under the newly published key.
- **T2 — `scripts/reproduce.py`.** One command runs the 45 vectors, the
  17-class × 10-trial range batch with its positive control, and the 250-payload
  benchmark, and writes `environment.json`, `manifest_<class>.jsonl`,
  `sha256sums.txt` and `summary.json` under `evidence/reproduce/<UTC>/`.
  First run in this session recorded 157/170 INCONCLUSIVE; the cause was a real
  defect (see below), fixed before the numbers above were taken.
- **T3 — gate inputs.** `scripts/collect_gate_inputs.py` writes
  `evidence/gates/<gate>/input.json` with the exact input paths and producing
  command for every solo-gate row, re-executing the gates this host can re-run
  and copying the signed input for those it cannot. Linked from every row of
  `docs/boundary-ceiling-report.md`.
- **T5 — directory fsync.** `AuditChain` now fsyncs the containing directory
  when its append creates the log file. `tests/test_audit_directory_fsync.py`
  asserts both fsync calls and skips on Windows with an explicit reason.
  `docs/limits.md` item 34 records the POSIX-only guarantee. This change added
  24 lines to the trusted core: that is the whole 3,047 → 3,071 move.
- **T6 — benign workload.** `tests/corpora/benign_workload/` (210 calls) and
  `scripts/measure_false_positives.py`; `docs/false-positive-report.md` states
  the measured rate and every block (there were none, and no harness errors).
- **T8 — citation.** `CITATION.cff` and `conformance/CITATION.cff` validate
  against CFF 1.2.0 with `cffconvert --validate`; `README.md` gains "How to
  cite" and "Artifacts for review".
- **T9 — this file.** Docs synced to the numbers above:
  `README.md`, `STATUS.md`, `docs/claims.md`, `docs/invariants.md`,
  `docs/limits.md`, `docs/reviewer-faq.md`, `docs/boundary-ceiling-report.md`.

## Harness defects found and fixed while reproducing

1. **Capability probe was aspirational.** `detect_capabilities()` set
   `network_namespace=True` whenever `unshare` was on `PATH`. In an unprivileged
   container `unshare --net` fails with `EPERM`, so every child died at launch
   (`unshare: unshare failed: Operation not permitted`) and every trial was
   INCONCLUSIVE. It now probes `unshare --net -- true` once and reports the
   capability only if it works (`src/asl/sandbox/process.py`). Trials then run
   with `egress=resource_only`, `egress_enforced: false`, which the manifests
   record per trial.
2. **The channel leaked one thread per trial.** `MediatedChannelServer.stop()`
   set a flag and closed the listening socket, but a thread blocked in
   `accept()` is not reliably woken by `close()`; the thread stayed for the life
   of the process. After ~20 trials `fork()` failed (`sh: 1: Cannot fork`) and
   later trials produced no verdict at all — reported as INCONCLUSIVE, which is
   indistinguishable from a quiet containment run. The listener now has a 0.2 s
   accept timeout, is shut down before close, and
   `tests/test_channel_thread_cleanup.py` fails if a thread survives `stop()`
   (`src/asl/egress/channel.py`).

## Known failing tests on this host (not caused by these changes)

- `tests/test_p9_boundary_and_ceiling.py::TestSoloCeiling::test_the_real_repository_reaches_the_ceiling`
  and `::TestCli::test_asl_boundary_reports_the_ceiling_and_writes_a_signed_receipt`
  assert 9/9 gates. The repository measures 8/9 because `tcb_stdlib_loc` failed
  before these changes (3,047 > 3,000) and still fails (3,071 > 3,000). The
  tests were already red; they are reported here rather than weakened.
- `tests/test_sandbox_process.py::TestBehaviour::test_output_size_cap_truncates_instead_of_filling_memory`
  fails identically with this branch's `src/asl/sandbox/process.py` stashed
  (re-run to check): the truncation marker is absent from stdout on this host.
  It is pre-existing and unrelated to these changes.

## Not completed

- **T4 — the six layer ablations.** `scripts/ablate_layers.py` and
  `docs/ablations.md` are not delivered. The five named defenses
  (canonicalization, arg-binding, per-hop-revalidation, pre-audit-commit, latch)
  are not existing switches in `RangeGateway.ABLATIONS` (`token`, `allowlist`,
  `single_use`, `kill_state`, `tripwire`, `finding`); each would need a new,
  tested off-switch in the trusted egress path, and then six batches of
  170 trials + 250 payloads each. That review was not completed in this run,
  and no ablation numbers are claimed.
- **T7 — two baselines.** `src/asl/evalkit/baselines/` and `docs/baselines.md`
  are not delivered, for the same reason: a baseline that is not actually run
  would produce fabricated rows.

## The conformance-kit export

`conformance-kit-export.patch` is generated from a real checkout of
`Raja549h/asl-conformance-kit`, applied there and checked, then applied to a
fresh `git clone` of that repository's default branch and checked again. Both
checks were run in this session against the patch in this commit:

- `python3 conformance/verify_vectors.py` -> `checked 45 vector cases, 0 failures`
  and `receipts: 5 Ed25519-verified against the published key, 0 v1 HMAC-only
  and not publicly verifiable, 0 failures`, exit 0.
- `python3 scripts/check_conformance_drift.py --helper <this checkout>
  --require-source-commit` -> `compared 15 specification files`, `no conformance
  drift`, exit 0. Run with the helper at `cf262dd` and the kit at the contents
  of this patch; against the commit that adds this patch it exits 1 with
  `DRIFT: SOURCE_COMMIT is stale` while still reporting `no conformance drift`
  from the tree comparison.
- `git apply --check` on the fresh clone exits 0 with no output (no rejected
  hunk, no whitespace warning); `git apply` then applies it.

Beyond the `conformance/` artifacts, the patch updates the kit's `README.md`,
`STATUS.md` and `SOURCE_COMMIT`, and re-copies `docs/invariants.md`,
`docs/limits.md` and `docs/public-benchmark-report.md`. Those files still said
the five receipts were v1 HMAC-only, named the old key id `8c889c63bb02e676` and
the 15-class range, so leaving them would have left the kit contradicting
the artifacts beside it.

`SOURCE_COMMIT` names `cf262dd`, the revision whose `conformance/` tree was
exported; that tree is byte-identical to `f8c9027`, the last commit that changed
`conformance/`. `--require-source-commit` compares `SOURCE_COMMIT` against the
helper checkout's `HEAD`, so it passes on `cf262dd` and fails on any later
commit with `DRIFT: SOURCE_COMMIT is stale` — including the commit that adds
this patch, which cannot name itself. The tree comparison, which is the actual
drift condition, reports `no conformance drift` on both.

## Removed the outbound pointer to a separate product release

Both `README.md` files carried a banner pointing readers at a different,
unrelated product release hosted elsewhere. Neither repository contains or
verifies that product, so both pointers are gone: this repository's `README.md`
directly, and the kit's through `conformance-kit-export.patch`.

Nothing else that says `v2` was touched. Every remaining use is part of this
snapshot: `receipt_format_version: 2` (the Ed25519 receipt format the verifier
checks), the `asl.witness.v2` wire schema, and the `heldout_v2` attack classes.

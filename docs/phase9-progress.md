# Phase 9: Open Red-Team Suite - Progress

## Setup
- [ ] Amend Phase 9 Plan with strict OUTCOME-based definitions and new categories.
- [ ] Create `docs/attack-plan.md` (Top 10 weakest points).
- [ ] Set up `src/asl/redteam/` structure (runner, report, mutations, synthetic tools).
- [ ] Integrate `asl redteam run` CLI.

## Building the Runner & Catalog
- [ ] Implement Synthetic Tools (inert, but track forbidden effects).
- [ ] Populate `catalog.json` with base attacks across all categories.
- [ ] Implement mutation fuzzing for blocked attacks.
- [ ] Implement baseline CI gating (save/load previous bypass rates).
- [ ] Generate markdown report (`docs/redteam-results.md`).

## Execution & Remediation Loop
- [ ] Initial Red Team Run.
- [ ] Log breaches, categorize severity.
- [ ] Create regression tests (`tests/regressions/`).
- [ ] Fix critical breaches (Max 5 attempts per breach).
- [ ] Re-run suite.

## Finalization
- [ ] Verify `asl redteam run` works and tests/lint pass.
- [ ] Confirm `docs/redteam-results.md` has rates, CI, FP, and payloads.
- [ ] Verify CI fails on regression.
- [ ] All critical breaches fixed or marked BLOCKED with root cause.

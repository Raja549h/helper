# Invariants — P1a (trusted core)

Each invariant below is a claim the trusted core must never violate. Every one is mapped to the
tests that check it. Anything not backed by a passing test is marked **UNTESTED**; nothing in this
phase is currently untested except where explicitly noted.

The core under test is `src/asl/core/` (`canonical.py`, `tokens.py`, `audit.py`, `killstate.py`).
Line count at the time of writing: **1,115** (budget 3,000).

| # | Invariant | Tests |
|---|---|---|
| I1 | A capability token authorises exactly one action. It verifies only for the exact `agent_id`, `run_id`, `action` and canonical `args_hash` it was minted for; any difference is denied. Only the core can mint, and an agent cannot widen a token. | `tests/test_core_tokens.py::test_wrong_agent_is_denied`, `::test_wrong_run_is_denied`, `::test_wrong_action_is_denied`, `::test_wrong_arguments_are_denied`, `::test_uncanonicalisable_arguments_are_denied`, `::test_an_agent_cannot_mint_and_widen_a_token`; `tests/test_core_properties.py::test_token_never_verifies_for_a_different_agent`, `::..._different_run`, `::..._different_action`, `::..._different_arguments`; `tests/test_core_canonical.py::test_parse_json_strict_rejects_duplicate_keys` |
| I2 | A token is single-use. Consumption is recorded atomically in SQLite, so a replay fails even when many attempts race on the same token. | `tests/test_core_tokens.py::test_replay_is_denied`, `::test_consumption_is_recorded_atomically_under_concurrency` (16 threads, exactly one wins), `::test_consumption_raises_replay_when_nonce_already_in_store`; `tests/test_core_properties.py::test_a_consumed_token_never_verifies_again` |
| I3 | Verification fails closed. Bad signature, wrong agent/run/action/args, expiry, not-yet-valid, a backwards clock, a malformed token, and a database error all deny. Comparisons of secret-derived values are constant time. | `tests/test_core_tokens.py::test_bad_signature_is_denied`, `::test_another_authoritys_signature_does_not_verify`, `::test_expired_token_is_denied`, `::test_not_yet_valid_token_is_denied`, `::test_clock_going_backwards_is_denied`, `::test_malformed_wire_tokens_are_denied`, `::test_non_hex_signature_is_denied`, `::test_oversized_wire_token_is_denied`, `::test_non_json_payload_is_denied`, `::test_payload_with_extra_fields_is_denied`, `::test_database_error_during_consumption_denies`, `::test_unexpected_store_error_denies`, `::test_no_store_configured_denies_consumption`; `tests/test_core_properties.py::test_an_expired_token_never_verifies`, `::test_any_single_byte_change_to_a_token_is_detected`; `tests/test_core_canonical.py` (whole file) |
| I4 | Key and state hygiene. The signing key is generated and stored **outside the repository**, is listed in `.gitignore`, is written mode `0600`, and is never printed or logged; the kill-state store reports "halt" on any read failure. | `tests/test_core_tokens.py::test_key_is_created_outside_the_repo_with_0600`, `::test_key_is_reused_not_regenerated`, `::test_key_file_never_prints_the_key`, `::test_key_path_defaults_to_the_state_dir`, `::test_authority_repr_hides_the_key`, `::test_signing_key_is_listed_in_gitignore`; `tests/test_core_killstate.py` (whole file, fail-closed cases) |
| I5 | The audit chain is append-only and tamper-evident. Each entry's HMAC covers the previous hash plus the canonical entry; append fsyncs; an edited entry, a deleted middle entry, a reorder, a truncated tail, a rollback, and a partial write are all detected. A signed checkpoint is exportable and anchors truncation and rollback. | `tests/test_core_audit.py::test_edited_entry_is_detected`, `::test_deleted_middle_entry_is_detected`, `::test_reordered_entries_are_detected`, `::test_partial_write_is_detected`, `::test_truncated_tail_is_detected_against_the_checkpoint`, `::test_checkpoint_from_elsewhere_catches_a_rolled_back_log`, `::test_published_head_hash_catches_a_forked_log`, `::test_checkpoint_with_a_bad_hmac_is_rejected`, `::test_append_refuses_a_log_that_does_not_verify`, `::test_append_fsyncs_each_entry`, `::test_cli_audit_verify_fails_on_a_tampered_chain`; `tests/test_core_properties.py::test_any_single_byte_change_to_a_log_entry_is_detected` |
| I6 | The trusted core is a boundary. It imports only the standard library and itself — never network, LLM, judge, dashboard, or report code — and stays under the 3,000-line budget. | `tests/test_core_boundary.py::test_no_forbidden_imports_anywhere_in_the_core`, `::test_core_imports_only_stdlib_and_itself`, `::test_core_stays_under_the_line_budget`, plus the checker's own positive/negative cases |

## Honest gaps

* **Constant-time comparison (part of I3)** is implemented with `hmac.compare_digest`
  (`src/asl/core/tokens.py`) and is exercised for correctness by the tests above, but its
  *timing* behaviour is **not** independently measured here. Treat "no timing side channel" as
  **UNTESTED**; only "the comparison is the constant-time primitive and returns the right answer"
  is tested.
* **Off-box anchoring (part of I5).** `asl audit checkpoint` writes a local file; detecting a
  rollback relies on that file having been copied somewhere the attacker cannot also roll back.
  The mechanism is tested; the operational step of publishing it is a process control, not code.

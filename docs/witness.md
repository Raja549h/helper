# Witness Workflow

The Audit Log uses a tamper-evident cryptographic hash chain. However, if an attacker gains host-level control and compromises *both* the audit log file (`asl_audit.jsonl`) and its HMAC-protected checkpoint (`.checkpoint`), they could theoretically truncate the log and roll it back to a valid earlier state undetected.

To prevent this rollback vulnerability, ASL provides a **Witness** mechanism.

## How it works

A "witness" is a snapshot of the audit log's head hash and total entry count that you record *externally* (e.g., in a secure off-site ledger, SIEM, or physical notebook). 

When you verify the log later, you provide this external witness. ASL will ensure that the current log's head hash perfectly matches your recorded witness, proving that no events were truncated or rolled back.

## Commands

1. **Record a Witness**
   ```bash
   asl witness
   ```
   **Output:**
   ```
   Witness Checkpoint:
   Entries: 6284
   Head Hash: c43bad74da5ee85becbb6966be3b94504e667166e117385463a56a95e01a1c3d
   ```
   Store this information externally.

2. **Verify against a Witness**
   ```bash
   asl verify --witness c43bad74da5ee85becbb6966be3b94504e667166e117385463a56a95e01a1c3d
   ```
   If the log was rolled back (even if the checkpoint is mathematically valid for the rolled-back state), the verification will fail loudly:
   `LOG INTEGRITY COMPROMISED! Witness mismatch!`

## Off-box anchors: `witness --auto` and `verify --witness-remote`

`asl witness --auto` appends the current anchor to a sink on another machine, and
`asl verify --witness-remote user@host:/path` reads it back. The sink holds lines
of the form `count,head_hash`, appended by `ssh … "cat >> path"` and read with
`ssh … "tail -n 1 path"`; the newest line is the claim.

What "the witness agrees" means is the prefix claim, not head equality: the first
`count` entries of the local chain must hash to `head_hash`. A log that has grown
since the anchor was shipped still agrees (that is the normal case), while a
rewritten prefix or a log shorter than the anchor fails -- the second is exactly
the rollback the sink exists to catch, and it is invisible to a local checkpoint
that was cut along with the log.

`--witness <hash>` keeps the stricter head-equality claim: it says the log has not
moved at all since you wrote that hash down.

The ssh call is built without a shell, with `BatchMode=yes`,
`StrictHostKeyChecking=yes`, a `--` separator, a `shlex.quote`d remote path and a
10-second deadline, and the sink spec must match `user@host:/path` with no leading
`-` on the user part (which ssh would read as an option). A failure prints one
fixed reason -- timeout, exit status, ssh unstartable, an unparsable sink line --
and never the exception text, because `subprocess` quotes the argv, and the argv
names the sink. `tests/test_cli_witness_group5.py` pins all of this with ssh
mocked; **no test here talks to a real remote host**, so the end-to-end anchoring
against an actual witness machine remains a CI/manual check.

## One chain, one key, one verifier

Two commands verify the audit chain, and they must never disagree about the same
file. They answer through one function, `asl.audit.verify.verify_log`, so:

* **The authoritative key** is `asl.state.get_hmac_key()` -- the key every writer
  seals entries and checkpoints with. No CLI verifier accepts a key of its own:
  verifying with any other key fails every entry with "key id does not match",
  which an operator cannot tell apart from tampering.
* **The default path** is the log the writers open -- `config.audit_log_path`,
  i.e. `<state>/asl_audit.jsonl`. `--log` overrides it, and `--checkpoint` picks
  the anchor to verify against.
* **`asl verify` and `asl audit verify`** therefore return the same verdict, the
  same messages and the same exit code (0 valid, 1 compromised or unanchored).
  `tests/test_verifier_agreement.py` pins that agreement for a valid chain, a
  tampered chain and a missing checkpoint.

`core_audit.jsonl` is a different chain, not this one's older name. It holds the
signed run-assurance manifests written by `asl run-assurance write`, and it is
verified by `asl run-assurance verify`, which uses the core token signing key
because that key is what sealed those entries. The `asl audit` group used to
default to that file; it no longer does.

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
   Head Hash: c43bad74da5ee85becbb6966be3b94504e667166e117385463a56a95e01a1c3d
   Entry Count: 6284
   ```
   Store this information externally.

2. **Verify against a Witness**
   ```bash
   asl verify --witness c43bad74da5ee85becbb6966be3b94504e667166e117385463a56a95e01a1c3d
   ```
   If the log was rolled back (even if the checkpoint is mathematically valid for the rolled-back state), the verification will fail loudly:
   `LOG INTEGRITY COMPROMISED! Witness mismatch!`

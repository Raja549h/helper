# Privacy by Design

The Agent Safety Layer (ASL) is built on data sovereignty. ASL sends nothing by default, verified by tests, and here is how to check.

## 1. Zero Telemetry & Local Execution
ASL operates entirely on your machine.
- All risk scoring, semantic intent evaluation, and sandbox validations occur locally.
- Dependencies are audited and telemetry flags are globally disabled.
- The ASL proxy and dashboard forcefully bind only to `127.0.0.1` (localhost), protected by strict Host/Origin validation and Content-Security-Policies.

## 2. Data Inventory
ASL stores the following data in your local, private user application directory (`%LOCALAPPDATA%\asl` or `~/.local/share/asl`):
- **asl_audit.jsonl**: The cryptographic audit log. Contains tool execution records, statuses, and (if enabled) raw arguments/outputs.
- **killswitch.db**: The operational state of the Kill Switch.
- **asl.db**: Approval queues and risk baselines.
- **consent.db**: Cryptographic records of data export consent.
- **vault.db**: Encrypted secrets.
- **.checkpoint**: The HMAC signature of the latest audit log entry.

ASL provides configuration options to limit this footprint:
- `store_raw_data`: Disable to drop raw arguments and outputs from the audit log.
- `retention_days`: Auto-delete log entries older than this threshold.

## 3. Data Export & Consent
If you choose to export your audit log, you must explicitly opt in using the **Consent Store**. Consent is time-limited, operator-only, and cryptographically bound to the hash of the exact redacted payload.
Export uses a strict allowlist of fields. Raw arguments and outputs are only exported if explicitly requested. A rigorous redaction pass scrubs PII, secrets, API tokens, emails, and local file paths.

## 4. Cryptographic Wipe (`asl wipe`)
You maintain the right to erasure. To permanently delete ASL history:

```bash
asl wipe --reason "Starting fresh"
```

This operation deletes the telemetry databases and log files, leaving the kill switch intact. It then starts a new cryptographic chain, placing a signed wipe marker in the genesis entry (containing the previous head hash).
*Note: `asl wipe` issues standard file deletion commands. It cannot guarantee forensic erasure against hardware recovery tools unless you are using OS-level encryption-at-rest.*

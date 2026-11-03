import hashlib
import json
import logging
import shutil
import tarfile
import tempfile
from pathlib import Path

from asl.privacy.consent import ConsentStore
from asl.privacy.wipe import enter_maintenance, guard_state_dir, remove_state
from asl.state import get_state_dir

logger = logging.getLogger(__name__)


def redact_sensitive_data(text: str) -> str:
    import re

    # Strip basic paths
    text = re.sub(r"[A-Za-z]:\\[\w\\\.\-]+", "[REDACTED_PATH]", text)
    text = re.sub(r"/home/[\w\.\-]+", "[REDACTED_PATH]", text)
    text = re.sub(r"/Users/[\w\.\-]+", "[REDACTED_PATH]", text)
    # Strip emails
    text = re.sub(r"[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+", "[REDACTED_EMAIL]", text)
    # Strip tokens (e.g. from URLs or typical bearer formats)
    text = re.sub(
        r"Bearer\s+[a-zA-Z0-9\-_]+(?:\.[a-zA-Z0-9\-_]+)*", "Bearer [REDACTED_TOKEN]", text
    )
    text = re.sub(r"token=[a-zA-Z0-9\-_]+", "token=[REDACTED_TOKEN]", text)
    return text


def filter_allowlist(entry_json: str, include_raw: bool = False) -> str:
    try:
        data = json.loads(entry_json)
        allowed = {}
        if "prev_hash" in data:
            allowed["prev_hash"] = data["prev_hash"]
        if "hash" in data:
            allowed["hash"] = data["hash"]

        if "data" in data:
            d = data["data"]
            allowed["data"] = {
                "timestamp": d.get("timestamp"),
                "event": d.get("event"),
                "status": d.get("details", {}).get("status"),
            }
            if include_raw:
                allowed["data"]["details"] = d.get("details", {})

        return json.dumps(allowed)
    except Exception:
        return ""


def export_telemetry(consent_store: ConsentStore, export_path: str, include_raw: bool = False):
    state_dir = get_state_dir()
    audit_file = state_dir / "asl_audit.jsonl"

    if not audit_file.exists():
        raise FileNotFoundError("No audit log found.")

    # The temp directory holds a redacted copy of the audit trail. Nothing that
    # happens between here and the archive may leave it behind, so the cleanup is
    # in a finally block rather than at the end of the happy path: the old code
    # deleted it on two paths only, and a failed ``tarfile.open`` left the
    # payload sitting in the system temp directory.
    temp_dir = tempfile.mkdtemp(prefix="asl_export_")
    try:
        redacted_file = Path(temp_dir) / "asl_audit_redacted.jsonl"

        # 1. Filter and Redact everything into temp file
        hasher = hashlib.sha256()
        with (
            open(audit_file, encoding="utf-8") as fin,
            open(redacted_file, "w", encoding="utf-8") as fout,
        ):
            for line in fin:
                filtered = filter_allowlist(line, include_raw)
                if filtered:
                    redacted_line = redact_sensitive_data(filtered) + "\n"
                    fout.write(redacted_line)
                    hasher.update(redacted_line.encode("utf-8"))

        payload_hash = hasher.hexdigest()
        destination = "local_file"

        # 2. Check strict consent
        if not consent_store.check_consent("telemetry_export", destination, payload_hash):
            raise PermissionError(
                f"Consent required for this EXACT payload hash: {payload_hash}. "
                "Please preview and grant consent first."
            )

        with tarfile.open(export_path, "w:gz") as tar:
            tar.add(redacted_file, arcname="asl_audit_redacted.jsonl")

            # Add head hash + statement
            from asl.audit.logger import audit_logger

            head_hash = audit_logger.head_hash
            statement = Path(temp_dir) / "STATEMENT.txt"
            statement.write_text(
                f"Exported via ASL. Head Hash: {head_hash}\nPayload Hash: {payload_hash}"
            )
            tar.add(statement, arcname="STATEMENT.txt")

        return payload_hash
    finally:
        try:
            shutil.rmtree(temp_dir)
        except OSError:
            logger.warning("export temp directory %s could not be removed", temp_dir)


def perform_wipe(reason: str):
    """Destroy the audit trail and state databases, then close the gateway.

    The state directory is validated first: an ``ASL_STATE_DIR`` that points at
    the working tree is refused rather than deleted. The maintenance flag is set
    before anything is removed, so a crash halfway through leaves the gateway
    closed instead of serving calls on a half-destroyed state.
    """
    state_dir = guard_state_dir(get_state_dir())

    from asl.audit import logger as audit_module
    from asl.audit.logger import AuditLogger, audit_logger

    audit_logger.log_event("system_wipe", reason=reason, status="initiated")
    previous_head = audit_logger.head_hash

    enter_maintenance(state_dir)

    # Overwrite, then unlink: the raw log, its real checkpoint, the approval,
    # vault, kill-switch, consent and baseline databases, the dev secrets
    # directory, and the .bak copies previous releases left behind.
    removed = remove_state(state_dir)
    logger.warning("wipe removed %d state artifacts", len(removed))

    # Fresh chain. Anything reading the old head hash now finds a chain that
    # cannot be extended backwards, which is the point of recording the head.
    audit_module.audit_logger = AuditLogger()
    audit_module.audit_logger.log_event(
        "system_wipe",
        reason=reason,
        status="completed",
        previous_chain_head=previous_head,
        artifacts_removed=len(removed),
    )

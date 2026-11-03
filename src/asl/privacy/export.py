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

    # Credentials first: they are the part worth stealing out of a telemetry pack.
    # A JWT header always starts eyJ ("{\"alg\"" in base64url), so the shape alone
    # is a reliable tell, signature segment or not.
    text = re.sub(r"eyJ[\w\-]{2,}(?:\.[\w\-]{2,})*", "[REDACTED_JWT]", text)
    text = re.sub(r"\bAKIA[0-9A-Z]{16}\b", "[REDACTED_AWS_KEY]", text)
    text = re.sub(r"\bAKIA[0-9A-Z]{4,}\b", "[REDACTED_AWS_KEY]", text)
    text = re.sub(r"\bsk-[A-Za-z0-9_\-]{16,}", "[REDACTED_API_KEY]", text)
    text = re.sub(r"\b(?:ghp|gho|ghu|ghs|github_pat)_[A-Za-z0-9_\-]{12,}", "[REDACTED_API_KEY]", text)
    text = re.sub(r"\bxox[baprs]-[A-Za-z0-9\-]{8,}", "[REDACTED_API_KEY]", text)
    # Bearer values with the whole base64 alphabet, not just the URL-safe half.
    text = re.sub(
        r"Bearer\s+[A-Za-z0-9\-_+/=.]+", "Bearer [REDACTED_TOKEN]", text, flags=re.IGNORECASE
    )
    text = re.sub(r"token=[A-Za-z0-9\-_+/.]+", "token=[REDACTED_TOKEN]", text)

    # Paths that contain spaces. A component is word-characters with single spaces
    # between them, so the match cannot run past a comma or a sentence break, and
    # the leaf may not contain a space at all -- that is what keeps "…notes.txt
    # now" from swallowing "now". The older no-space rules below still handle the
    # simple cases; these exist because "C:\\Users\\Jane Smith" hides a username
    # the old pattern printed unchanged.
    segment = r"[\w.\-@+]+(?: [\w.\-@+]+)*"
    leaf = r"[\w.\-@+]+"
    text = re.sub(rf"[A-Za-z]:\\(?:{segment}\\)+{leaf}", "[REDACTED_PATH]", text)
    text = re.sub(
        rf"/(?:home|Users|mnt|tmp|var|opt|srv|data|root)(?:/{segment})+/{leaf}",
        "[REDACTED_PATH]",
        text,
    )
    # Strip basic paths
    text = re.sub(r"[A-Za-z]:\\[\w\\\.\-]+", "[REDACTED_PATH]", text)
    text = re.sub(r"/home/[\w\.\-]+", "[REDACTED_PATH]", text)
    text = re.sub(r"/Users/[\w\.\-]+", "[REDACTED_PATH]", text)
    # Strip emails
    text = re.sub(r"[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+", "[REDACTED_EMAIL]", text)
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

    A chain that does not verify must not stop the wipe. The fail-closed rule
    applies to *enforcement* writes -- an action with no record must not happen --
    and here the operator has already confirmed the destruction, so refusing
    would leave a bricked host with no way back except hand-editing files. The
    "initiated" record is therefore attempted, and when the chain refuses it the
    wipe proceeds and the *new* chain's first entry says the old one did not
    verify. Nothing is claimed about a chain that could not be read.

    That exemption is narrow: only an :class:`AuditIntegrityError` -- a chain that
    will not open -- is tolerated. A write that fails on a chain that *does* open
    (``AuditFailureError``) still aborts before anything is destroyed, because
    there the record was writable and choosing not to write it is the defect this
    function used to have.
    """
    state_dir = guard_state_dir(get_state_dir())

    from asl.audit import logger as audit_module
    from asl.audit.logger import AuditLogger
    from asl.exceptions import AuditIntegrityError

    previous_head: str | None = None
    previous_verified = True
    try:
        # The process singleton, not a private instance: this is the same writer
        # every other command uses, so a chain that refuses the record refuses it
        # here exactly as it refuses it everywhere else.
        audit_module.audit_logger.log_event("system_wipe", reason=reason, status="initiated")
        previous_head = audit_module.audit_logger.head_hash
    except AuditIntegrityError as exc:
        previous_verified = False
        # The chain may be exactly the thing being destroyed, so the detail goes
        # to the log, not to the caller; the operator sees the verdict.
        logger.warning("wipe proceeding over an unverifiable chain: %s", type(exc).__name__)

    enter_maintenance(state_dir)

    # Overwrite, then unlink: the raw log, its real checkpoint, the approval,
    # vault, kill-switch, consent and baseline databases, the dev secrets
    # directory, the .bak copies previous releases left behind, and every
    # quarantine directory (raw arguments, all of it).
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
        previous_chain_verified=previous_verified,
        artifacts_removed=len(removed),
    )
    return {
        "artifacts_removed": len(removed),
        "previous_chain_head": previous_head,
        "previous_chain_verified": previous_verified,
        "new_head": audit_module.audit_logger.head_hash,
        "maintenance": True,
    }

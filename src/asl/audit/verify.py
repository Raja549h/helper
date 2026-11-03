"""Audit verification for operators and the report generator.

Verification is the last line of the whole design, so two rules are enforced
here rather than assumed:

* **A non-empty log without a checkpoint does not pass.** The chain itself cannot
  tell you that the tail was cut off -- only the signed ``(count, head)`` anchor
  can. ``--allow-missing-checkpoint`` exists for the operator who has that
  anchor somewhere else and wants the chain checked on its own terms.
* **A line that is not an entry is a failure, not a crash.** The log is
  attacker-influenced territory: ``null``, ``[1,2]`` or a truncated half-write
  must be reported, never raised out of the verifier.

Legacy (unkeyed SHA-256) entries, keyed core entries and a log that mixes the
two all verify through :func:`asl.audit.chain.verify_log_chain`.
"""

import os
from pathlib import Path

from asl.audit.chain import GENESIS_HASH, verify_log_chain
from asl.config import get_config
from asl.state import get_hmac_key


class IntegrityError(Exception):
    pass


def _resolve(log_path: str | None) -> Path:
    if log_path:
        return Path(log_path)
    config = get_config()
    return Path(getattr(config, "audit_log_path", os.path.join(os.getcwd(), "asl_audit.jsonl")))


def verify_log(
    log_path: str | None = None,
    witness_hash: str | None = None,
    *,
    allow_missing_checkpoint: bool = False,
) -> tuple[bool, list[str]]:
    """Verify the audit chain. Returns ``(is_valid, messages)``.

    ``allow_missing_checkpoint`` only relaxes the *missing* anchor: a checkpoint
    that is present and does not match the log is always a failure.
    """
    path = _resolve(log_path)
    if not path.exists():
        return False, ["Log file does not exist."]

    report = verify_log_chain(
        path,
        get_hmac_key(),
        witness_hash=witness_hash,
        require_checkpoint=not allow_missing_checkpoint,
    )
    if report.ok:
        return True, [f"Verified {report.count} entries successfully."]
    return False, list(report.errors)


def get_witness(log_path: str | None = None) -> tuple[str, int]:
    """The current ``(head_hash, entry_count)`` anchor, for off-box recording.

    Non-entry lines are not counted: a witness that includes them would not
    match the chain the operator anchors elsewhere.
    """
    path = _resolve(log_path)
    if not path.exists():
        return GENESIS_HASH, 0

    report = verify_log_chain(path, get_hmac_key(), require_checkpoint=False)
    return report.head_hash, report.count

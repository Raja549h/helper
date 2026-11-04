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
* **One verifier serves both CLI commands.** ``asl verify`` and ``asl audit
  verify`` answer through :func:`verify_log` over :func:`resolve_log_path` with
  :func:`asl.state.get_hmac_key` -- the key the writers seal with. Before that,
  the ``audit`` group defaulted to a different file and a different key, so the
  same log produced two contradictory verdicts.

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


def resolve_log_path(log_path: str | os.PathLike | None = None) -> Path:
    """The log the operator means: the one the writers write, unless told otherwise.

    ``asl verify`` and ``asl audit verify`` both answer through this function, so
    the two commands cannot drift apart on the default -- the defect that made an
    operator see "log file does not exist" next to a live chain.
    """
    if log_path:
        return Path(log_path)
    config = get_config()
    return Path(getattr(config, "audit_log_path", os.path.join(os.getcwd(), "asl_audit.jsonl")))


def verify_log(
    log_path: str | os.PathLike | None = None,
    witness_hash: str | None = None,
    *,
    witness_anchor: tuple[int, str] | None = None,
    checkpoint_path: str | os.PathLike | None = None,
    allow_missing_checkpoint: bool = False,
) -> tuple[bool, list[str]]:
    """Verify the audit chain. Returns ``(is_valid, messages)``.

    This is the only verifier the CLI uses for the gateway chain, and it always
    verifies with :func:`asl.state.get_hmac_key` -- the key the logger seals with.
    A different key produces "key id does not match" on every entry, which an
    operator cannot tell apart from tampering, so no caller may pass one.

    ``allow_missing_checkpoint`` only relaxes the *missing* anchor: a checkpoint
    that is present and does not match the log is always a failure.

    ``witness_anchor`` is an off-box ``(count, head)`` anchor and is checked
    against the prefix it names, so a witness shipped yesterday still constrains
    today's log.
    """
    path = resolve_log_path(log_path)
    if not path.exists():
        return False, ["Log file does not exist."]

    report = verify_log_chain(
        path,
        get_hmac_key(),
        checkpoint_path=checkpoint_path,
        witness_hash=witness_hash,
        witness_anchor=witness_anchor,
        require_checkpoint=not allow_missing_checkpoint,
    )
    if report.ok:
        return True, [f"Verified {report.count} entries successfully."]
    return False, list(report.errors)


def get_witness(log_path: str | os.PathLike | None = None) -> tuple[str, int]:
    """The current ``(head_hash, entry_count)`` anchor, for off-box recording.

    Non-entry lines are not counted: a witness that includes them would not
    match the chain the operator anchors elsewhere.
    """
    path = resolve_log_path(log_path)
    if not path.exists():
        return GENESIS_HASH, 0

    report = verify_log_chain(path, get_hmac_key(), require_checkpoint=False)
    return report.head_hash, report.count

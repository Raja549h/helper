"""Move a broken audit chain out of the way without destroying or laundering it.

A chain that does not verify is evidence. Two responses are wrong: deleting it,
which erases what an attacker (or a bug) left behind, and re-anchoring it, which
turns a tampered tail into a "verified" history. Before this command existed the
only way to un-brick a host was to edit files by hand, and hand edits leave no
record of what was changed.

Quarantine instead:

* **moved, never deleted** -- the log and its checkpoint go to
  ``<state>/quarantine-<YYYYMMDD>/``, owner-only, under the same cross-process
  lock the writer uses;
* **never anchored** -- nothing is written for the quarantined head, so no later
  verification can be satisfied by the damaged history;
* **measured first** -- ``MANIFEST.txt`` in that directory holds the SHA-256,
  byte size, line count and the verification errors *as measured at that
  moment*, which is what makes the copy reviewable by someone else;
* **the fresh chain records the damage** -- the new chain's first entry carries
  the quarantined log's SHA-256, so the successor chain is linked to the
  evidence by content rather than by a hash it cannot reproduce.

The halt is *not* cleared here. Quarantine repairs the chain, not the safety
state: ``asl verify`` then ``asl resume`` remain separate human actions.

One operational consequence is worth stating plainly: a gateway that is already
running holds the old chain in memory. After quarantine its next write sees the
log shrink and fails closed with a truncation error, which is correct -- restart
the gateway after quarantining, do not let it write through the transition.
"""

from __future__ import annotations

import hashlib
import logging
import time
from datetime import datetime, timezone
from pathlib import Path

from asl.audit.chain import open_payload_chain, verify_log_chain
from asl.core.algorithm import key_id
from asl.exceptions import ASLError
from asl.privacy.wipe import QUARANTINE_DIR_PREFIX, checkpoint_path_for, guard_state_dir
from asl.secure_fs import (
    enforce_private,
    ensure_private_dir,
    file_lock,
    replace_with_retry,
    write_private_file,
)
from asl.state import get_hmac_key, get_state_dir

logger = logging.getLogger(__name__)

#: The quarantine directory's name is a date; ``-2``, ``-3`` follow when the same
#: day is quarantined twice. Nothing here ever replaces an existing manifest.
MANIFEST_NAME = "MANIFEST.txt"

#: Error lines copied into the manifest and the new chain's first entry. A broken
#: 17k-line log reports thousands of them; the file keeps the total and a sample.
MAX_ERRORS_LISTED = 25

READ_CHUNK_BYTES = 64 * 1024


class QuarantineError(ASLError):
    """The quarantine could not be carried out. Nothing was moved."""


def _digest_and_lines(path: Path) -> tuple[str, int, int]:
    """Stream ``path`` once: returns ``(sha256, bytes, lines)``.

    The log is the largest file in the state directory (multi-megabyte on a busy
    host), so it is hashed in chunks rather than read whole, and the line count
    is taken in the same pass.
    """
    digest = hashlib.sha256()
    size = 0
    lines = 0
    ends_with_newline = True
    with path.open("rb") as handle:
        while True:
            block = handle.read(READ_CHUNK_BYTES)
            if not block:
                break
            size += len(block)
            lines += block.count(b"\n")
            ends_with_newline = block.endswith(b"\n")
            digest.update(block)
    if size and not ends_with_newline:
        lines += 1
    return digest.hexdigest(), size, lines


def measure_chain(log_path: Path, key: bytes) -> dict:
    """Hash, size, line count and verification result for one log."""
    digest, size, lines = _digest_and_lines(log_path)
    checkpoint = checkpoint_path_for(log_path)
    report = verify_log_chain(
        log_path,
        key,
        checkpoint_path=checkpoint,
        require_checkpoint=checkpoint.exists(),
    )
    return {
        "path": log_path,
        "sha256": digest,
        "bytes": size,
        "lines": lines,
        "entries": report.count,
        "head_hash": report.head_hash,
        "ok": report.ok,
        "verdict": "OK" if report.ok else "COMPROMISED",
        "errors": list(report.errors),
        "checkpoint": checkpoint,
    }


def _measure_sidecar(path: Path) -> dict:
    digest, size, lines = _digest_and_lines(path)
    return {"path": path, "sha256": digest, "bytes": size, "lines": lines}


def _quarantine_dir(state: Path, stamp: str) -> Path:
    """A directory that does not exist yet. Evidence is never overwritten."""
    candidate = state / f"{QUARANTINE_DIR_PREFIX}{stamp}"
    suffix = 2
    while candidate.exists():
        candidate = state / f"{QUARANTINE_DIR_PREFIX}{stamp}-{suffix}"
        suffix += 1
    return candidate


def _manifest(
    measured: dict,
    checkpoint: dict | None,
    *,
    reason: str,
    when: datetime,
    state: Path,
    key: bytes,
    quarantine: Path,
) -> str:
    listed = measured["errors"][:MAX_ERRORS_LISTED]
    hidden = len(measured["errors"]) - len(listed)
    lines = [
        "ASL audit chain quarantine",
        "==========================",
        f"moved at        {when.isoformat()}",
        f"reason          {reason or '(none given)'}",
        f"state directory {state}",
        f"quarantine dir  {quarantine.name}",
        f"verifying key   {key_id(key)} (identifier only; the key is not recorded here)",
        "",
        "verdict         " + measured["verdict"],
        f"entries         {measured['entries']}",
        f"errors         {len(measured['errors'])} reported",
    ]
    if listed:
        lines.append("errors (first " + str(len(listed)) + "):")
        lines.extend(f"  - {error}" for error in listed)
    if hidden > 0:
        lines.append(f"  ... and {hidden} more; the log itself is the full record")
    lines += [
        "",
        f"file            {measured['path'].name}",
        f"sha256          {measured['sha256']}",
        f"bytes           {measured['bytes']}",
        f"lines           {measured['lines']}",
        f"non-entry lines {measured['lines'] - measured['entries']}",
    ]
    if checkpoint is not None:
        lines += [
            "",
            f"file            {checkpoint['path'].name}",
            f"sha256          {checkpoint['sha256']}",
            f"bytes           {checkpoint['bytes']}",
            f"lines           {checkpoint['lines']}",
        ]
    lines += [
        "",
        "NOTES",
        "  This directory contains raw tool arguments and outputs. It is evidence,",
        "  not trash: it was moved here by `asl audit quarantine` and is removed only",
        "  by `asl wipe`. Verification of the log inside keeps failing -- that is the",
        "  finding, not something to repair.",
        "  The head hash of the damaged chain was deliberately NOT anchored or",
        "  checkpointed: nothing may make this history look verified again.",
        "",
    ]
    return "\n".join(lines)


def quarantine_audit_chain(
    state_dir: Path | str | None = None,
    *,
    reason: str = "",
    clock=time.time,
) -> dict:
    """Move the state directory's audit chain aside and start a fresh one.

    Returns the record handed to the CLI and written into the new chain's first
    entry. Raises :class:`QuarantineError` without touching anything when the
    state directory is refused, the log is absent, or a file cannot be moved.
    """
    base = Path(state_dir) if state_dir is not None else get_state_dir()
    try:
        state = guard_state_dir(base)
    except ValueError as exc:
        raise QuarantineError(str(exc)) from exc

    if state_dir is None:
        from asl.config import get_config

        log_path = Path(getattr(get_config(), "audit_log_path", state / "asl_audit.jsonl"))
    else:
        # An explicit directory is honoured exactly: the configuration singleton
        # is process-wide and would point at whichever state dir was resolved
        # first, not at the one the caller named.
        log_path = state / "asl_audit.jsonl"
    if not log_path.exists():
        raise QuarantineError(f"nothing to quarantine: {log_path} does not exist")

    key = get_hmac_key()
    checkpoint = checkpoint_path_for(log_path)
    stamp = datetime.fromtimestamp(clock(), timezone.utc).strftime("%Y%m%d")

    with file_lock(log_path):
        checkpoint_measured = _measure_sidecar(checkpoint) if checkpoint.exists() else None
        measured = measure_chain(log_path, key)
        destination = _quarantine_dir(state, stamp)
        ensure_private_dir(destination)
        when = datetime.fromtimestamp(clock(), timezone.utc)
        manifest_path = write_private_file(
            destination / MANIFEST_NAME,
            _manifest(
                measured,
                checkpoint_measured,
                reason=reason,
                when=when,
                state=state,
                key=key,
                quarantine=destination,
            ).encode("utf-8"),
        )

        # The anchor goes first. A live log with no checkpoint fails loudly
        # ("checkpoint is missing"), whereas a checkpoint left behind could be
        # mistaken for the anchor of whatever log sits in that path next.
        try:
            if checkpoint_measured is not None:
                replace_with_retry(checkpoint, destination / checkpoint.name)
                enforce_private(destination / checkpoint.name, directory=False)
            replace_with_retry(log_path, destination / log_path.name)
            enforce_private(destination / log_path.name, directory=False)
        except OSError as exc:
            raise QuarantineError(
                f"the audit chain could not be moved into {destination.name} "
                f"({type(exc).__name__}); nothing was reset"
            ) from exc

        chain = open_payload_chain(log_path, key)
        payload = {
            "timestamp": clock(),
            "event": "audit_chain_quarantined",
            "details": {
                "reason": reason or "(none given)",
                "quarantine_dir": destination.name,
                "manifest": MANIFEST_NAME,
                "log_sha256": measured["sha256"],
                "log_bytes": measured["bytes"],
                "log_lines": measured["lines"],
                "log_entries": measured["entries"],
                "checkpoint_sha256": (
                    checkpoint_measured["sha256"] if checkpoint_measured else None
                ),
                "previous_verdict": measured["verdict"],
                "previous_head_hash": measured["head_hash"],
                "error_count": len(measured["errors"]),
                "errors": measured["errors"][:MAX_ERRORS_LISTED],
                "deleted": False,
                "anchored": False,
            },
        }
        entry = chain.append_payload("audit_chain_quarantined", payload)

    logger.warning(
        "audit chain quarantined to %s (%s, %d bytes, %d errors)",
        destination.name,
        measured["sha256"][:16],
        measured["bytes"],
        len(measured["errors"]),
    )
    return {
        "state_dir": str(state),
        "quarantine_dir": str(destination),
        "manifest": str(manifest_path),
        "verdict": measured["verdict"],
        "error_count": len(measured["errors"]),
        "errors": measured["errors"][:MAX_ERRORS_LISTED],
        "log_sha256": measured["sha256"],
        "log_bytes": measured["bytes"],
        "log_lines": measured["lines"],
        "log_entries": measured["entries"],
        "checkpoint_sha256": checkpoint_measured["sha256"] if checkpoint_measured else None,
        "new_head": entry["hash"],
        "new_count": chain.count,
    }

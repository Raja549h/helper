"""One audit chain, two on-disk shapes: the compatibility seam.

``asl.core.audit`` is the keyed, fsynced, checkpointed chain the trusted core
writes. ``asl.audit.logger`` used to be a *second* implementation of the same
idea -- unkeyed SHA-256, no fsync, no lock, a different checkpoint encoding --
and the product read both as if they were one record. This module is the seam
that makes them one: it writes the core format while keeping the readable
payload shape every existing consumer (replay, reporting, the export allowlist)
depends on, and it reads files that contain legacy entries, keyed entries, or
the two in sequence, because a live log spans the migration.

Keeping it here rather than in ``src/asl/core`` also keeps the core's line
budget and standard-library boundary untouched.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import logging
import os
from dataclasses import dataclass, field
from pathlib import Path

from asl.core.algorithm import DEFAULT_ALGORITHM_ID, FORMAT_VERSION, key_id
from asl.core.audit import (
    GENESIS_HASH,
    AuditChain,
    AuditError,
    ChainIntegrityError,
    CheckpointError,
    PartialWriteError,
    read_checkpoint,
)
from asl.core.canonical import CanonicalizationError, canonical_bytes, parse_json_strict
from asl.exceptions import ASLError, AuditIntegrityError
from asl.secure_fs import file_lock

logger = logging.getLogger(__name__)

#: ``AuditChain.append()`` builds ``data`` from its keyword arguments, and ``event``
#: is already the name of its first positional parameter -- so the historical
#: payload shape cannot be passed through it. The subclass below writes the same
#: bytes the core writes, with the payload assembled by the caller.
KEYED_FIELDS = frozenset(
    {
        "seq",
        "timestamp",
        "event",
        "data",
        "prev_hash",
        "version",
        "algorithm_id",
        "key_id",
        "hash",
    }
)
LEGACY_FIELDS = frozenset({"prev_hash", "data", "hash"})
REDACTED = "[REDACTED_BY_POLICY]"
#: Argument and output bodies, wherever they appear in the tree.
REDACT_KEYS = frozenset({"arguments", "output", "raw_output"})

MAX_LINE_BYTES = 256 * 1024


class AuditFailureError(ASLError):
    """The audit record could not be written. The action must not proceed."""


def legacy_digest(entry: dict) -> str:
    """The pre-migration digest: ``sha256(canonical-ish JSON(data) + prev_hash)``."""
    data_json = json.dumps(entry.get("data"), sort_keys=True)
    return hashlib.sha256(f"{data_json}{entry.get('prev_hash', '')}".encode()).hexdigest()


def keyed_digest(key: bytes, entry: dict) -> str:
    body = {name: entry[name] for name in KEYED_FIELDS if name != "hash"}
    return hmac.new(key, canonical_bytes(body), hashlib.sha256).hexdigest()


def entry_kind(entry: object) -> str | None:
    if not isinstance(entry, dict):
        return None
    names = set(entry)
    if names == KEYED_FIELDS:
        return "keyed"
    if names == LEGACY_FIELDS:
        return "legacy"
    return None


# ---------------------------------------------------------------------------
# redaction
# ---------------------------------------------------------------------------


def redact_tree(node: object, *, parent_key: str | None = None) -> object:
    """Redact every ``arguments`` / ``output`` / ``raw_output`` value at any depth."""
    if parent_key in REDACT_KEYS:
        return REDACTED
    if isinstance(node, dict):
        return {name: redact_tree(value, parent_key=name) for name, value in node.items()}
    if isinstance(node, (list, tuple)):
        return [redact_tree(value) for value in node]
    return node


# ---------------------------------------------------------------------------
# the halt trip wire
# ---------------------------------------------------------------------------


def trip_kill_switch(reason: str) -> None:
    """Persist the halt flag when the audit record cannot be trusted.

    Imported lazily on purpose: ``safety.kill_switch`` writes audit events, so a
    module-level import here would be a cycle -- and a cycle on this path is how
    an integrity failure ends up unrecorded.
    """
    from asl.config import get_config
    from asl.safety.kill_switch import KillSwitch

    path = getattr(get_config(), "kill_switch_file", None)
    if path is None:
        logger.critical("Audit integrity failure (%s) with no kill-switch store configured", reason)
        return
    KillSwitch(str(path)).force_halt(reason)


# ---------------------------------------------------------------------------
# reading a chain that may mix shapes
# ---------------------------------------------------------------------------


@dataclass
class AuditReport:
    """The verification result in the shape ``verify_log`` and the CLI expect."""

    ok: bool = True
    count: int = 0
    head_hash: str = GENESIS_HASH
    errors: list[str] = field(default_factory=list)
    checkpoint_checked: bool = False


def _parse_checkpoint(path: Path, key: bytes) -> tuple[int, str] | list[str]:
    """Read either checkpoint encoding. Returns the pair, or the errors found."""
    try:
        text = path.read_text(encoding="utf-8").strip()
    except OSError:
        return ["Failed to read checkpoint."]
    if not text:
        return ["Checkpoint is empty."]

    if text.startswith("{"):
        try:
            return read_checkpoint(path, key)
        except CheckpointError as exc:
            return [f"Checkpoint invalid: {exc}."]

    parts = text.split(":")
    if len(parts) != 3:
        return ["Invalid checkpoint format"]
    try:
        count = int(parts[0])
    except ValueError:
        return ["Invalid checkpoint format"]
    expected = hmac.new(key, f"{count}:{parts[1]}".encode(), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(parts[2], expected):
        return ["Checkpoint HMAC mismatch! Checkpoint was tampered with."]
    return count, parts[1]


def verify_log_chain(
    log_path: os.PathLike | str,
    key: bytes,
    *,
    checkpoint_path: os.PathLike | str | None = None,
    witness_hash: str | None = None,
    witness_anchor: tuple[int, str] | None = None,
    require_checkpoint: bool = True,
) -> AuditReport:
    """Verify a log of legacy and/or keyed entries against its checkpoint.

    ``witness_hash`` claims "the head is this" -- an anchor taken now, compared
    now. ``witness_anchor`` is the off-box form ``(count, head)``: it claims the
    first ``count`` entries hash to ``head``, which stays true while the log
    grows and stops being true the moment that prefix is rewritten or cut.
    """
    path = Path(log_path)
    report = AuditReport()
    chk_path = Path(checkpoint_path) if checkpoint_path else Path(str(path) + ".checkpoint")

    if not path.exists():
        report.ok = False
        report.errors.append("Log file does not exist.")
        return report

    try:
        raw = path.read_bytes()
    except OSError:
        report.ok = False
        report.errors.append("Log file is unreadable.")
        return report

    expected_prev = GENESIS_HASH
    anchor_count, anchor_head = witness_anchor if witness_anchor else (None, None)
    if anchor_count is not None and anchor_count < 0:
        raise ValueError("a witness anchor count cannot be negative")
    anchor_seen = False
    if anchor_count == 0:
        anchor_seen = True
        if not (anchor_head and hmac.compare_digest(str(anchor_head), GENESIS_HASH)):
            report.errors.append(
                "Witness mismatch! An anchor over no entries must name the genesis hash."
            )
    lines = [line for line in raw.split(b"\n") if line.strip()]
    for index, line in enumerate(lines, start=1):
        if len(line) > MAX_LINE_BYTES:
            report.errors.append(f"Line {index}: entry exceeds the size limit.")
            continue
        try:
            entry = parse_json_strict(line.decode("utf-8"))
        except (CanonicalizationError, UnicodeDecodeError):
            report.errors.append(f"Line {index}: Invalid JSON format.")
            continue
        kind = entry_kind(entry)
        if kind is None:
            if not isinstance(entry, dict):
                report.errors.append(f"Line {index}: entry is not a JSON object.")
            elif set(entry) - {"data"} == LEGACY_FIELDS or "hash" in entry:
                report.errors.append(f"Line {index}: entry has the wrong shape.")
            else:
                report.errors.append(f"Line {index}: entry has the wrong shape.")
            continue

        actual_prev = str(entry.get("prev_hash") or "")
        if not hmac.compare_digest(actual_prev, expected_prev):
            report.errors.append(
                f"Line {index}: Chain broken. Expected prev_hash {expected_prev}, got {actual_prev}"
            )
        wanted = legacy_digest(entry) if kind == "legacy" else keyed_digest(key, entry)
        if not hmac.compare_digest(str(entry.get("hash", "")), wanted):
            report.errors.append(f"Line {index}: Hash mismatch. Data was altered.")
        if kind == "keyed" and entry.get("seq") != index:
            report.errors.append(f"Line {index}: sequence {entry.get('seq')} out of order.")
        if kind == "keyed" and not hmac.compare_digest(
            str(entry.get("key_id", "")), key_id(key)
        ):
            report.errors.append(
                f"Line {index}: entry key id does not match the verifying key."
            )

        report.count = index
        report.head_hash = str(entry.get("hash", GENESIS_HASH))
        expected_prev = report.head_hash

        if anchor_count == index:
            anchor_seen = True
            if not hmac.compare_digest(report.head_hash, str(anchor_head or "")):
                report.errors.append(
                    f"Witness mismatch! Off-box anchor for {index} entries: {anchor_head}, "
                    f"chain head there: {report.head_hash}"
                )

    if anchor_count is not None and not anchor_seen:
        report.errors.append(
            f"Log truncation detected! Off-box witness anchors {anchor_count} entries, "
            f"log holds {report.count}."
        )

    if chk_path.exists():
        report.checkpoint_checked = True
        parsed = _parse_checkpoint(chk_path, key)
        if isinstance(parsed, list):
            report.errors.extend(parsed)
        else:
            chk_count, chk_hash = parsed
            if report.count != chk_count:
                report.errors.append(
                    f"Log truncation detected! Checkpoint count: {chk_count}, "
                    f"Actual: {report.count}"
                )
            if not hmac.compare_digest(report.head_hash, str(chk_hash)):
                report.errors.append(
                    f"Log truncation detected! Checkpoint hash: {chk_hash}, Actual: {report.head_hash}"
                )
    elif require_checkpoint and report.count > 0:
        report.errors.append(
            "Checkpoint is missing for a non-empty log: truncation cannot be detected."
        )

    if witness_hash and not report.errors and not hmac.compare_digest(
        report.head_hash, str(witness_hash)
    ):
        report.errors.append(
            f"Witness mismatch! Witness hash: {witness_hash}, Log head hash: {report.head_hash}"
        )

    report.ok = not report.errors
    return report


# ---------------------------------------------------------------------------
# writing
# ---------------------------------------------------------------------------


class PayloadChain(AuditChain):
    """The core chain, written with the payload shape the readers already know.

    Subclassed rather than patched into ``src/asl/core``: the trusted core keeps
    its byte format, its budget and its standard-library boundary, and this is
    the one place that knows about the ``details`` payload.
    """

    def _load_tail(self) -> tuple[int, str]:
        if not self.log_path.exists() or self.log_path.stat().st_size == 0:
            self._tail_bytes = 0
            return 0, GENESIS_HASH
        checkpoint = self.checkpoint_path if self.checkpoint_path.exists() else None
        report = verify_log_chain(
            self.log_path, self._key, checkpoint_path=checkpoint, require_checkpoint=False
        )
        if not report.ok:
            raise ChainIntegrityError("; ".join(report.errors))
        self._tail_bytes = self.log_path.stat().st_size
        return report.count, report.head_hash

    def resync(self) -> None:
        """Adopt anything another writer appended since our last write.

        Two gateway processes (or a gateway and a CLI) appending to one log is
        the normal deployment, not an edge case: whichever one holds the lock
        writes next must chain from the head that is actually on disk, or the
        file forks and every later verification fails. The size check is O(1);
        the full re-verification only runs when someone else really did write.
        """
        size = self.log_path.stat().st_size if self.log_path.exists() else 0
        if size == self._tail_bytes:
            return
        if size < self._tail_bytes:
            raise ChainIntegrityError(
                f"audit log shrank by {self._tail_bytes - size} bytes: truncation"
            )
        checkpoint = self.checkpoint_path if self.checkpoint_path.exists() else None
        report = verify_log_chain(
            self.log_path, self._key, checkpoint_path=checkpoint, require_checkpoint=False
        )
        if not report.ok:
            raise ChainIntegrityError("; ".join(report.errors))
        self._count = report.count
        self._head = report.head_hash
        self._tail_bytes = size

    def append_payload(self, event: str, payload: dict) -> dict:
        """Append one entry whose ``data`` is exactly ``payload``."""
        seq = self._count + 1
        body = {
            "seq": seq,
            "timestamp": payload.get("timestamp"),
            "event": event,
            "data": payload,
            "prev_hash": self._head,
            "version": FORMAT_VERSION,
            "algorithm_id": DEFAULT_ALGORITHM_ID,
            "key_id": key_id(self._key),
        }
        digest = hmac.new(self._key, canonical_bytes(body), hashlib.sha256).hexdigest()
        line = canonical_bytes({**body, "hash": digest}) + b"\n"
        if len(line) > MAX_LINE_BYTES:
            raise AuditError("entry exceeds the size limit")
        self._append_bytes(line)
        self._count = seq
        self._head = digest
        self._tail_bytes = self.log_path.stat().st_size
        self.write_checkpoint()
        return {**body, "hash": digest}

    def verify(self, *, checkpoint_path=None) -> AuditReport:  # type: ignore[override]
        target = self.checkpoint_path if checkpoint_path is None else checkpoint_path
        return verify_log_chain(self.log_path, self._key, checkpoint_path=target)


def open_payload_chain(log_path: Path, key: bytes) -> PayloadChain:
    """Open a chain under the cross-process lock, translating integrity failures.

    A chain that does not verify is not restarted at genesis: that is exactly how
    a tampered tail disappears. The halt is tripped and the caller is refused.
    """
    try:
        with file_lock(log_path):
            return PayloadChain(log_path, key)
    except ChainIntegrityError as exc:
        logger.critical("Audit chain failed verification: %s", exc)
        trip_kill_switch("audit chain integrity failure")
        raise AuditIntegrityError(str(exc)) from exc
    except (CheckpointError, AuditError) as exc:
        logger.critical("Audit chain could not be opened: %s", exc)
        trip_kill_switch("audit checkpoint failure")
        raise AuditIntegrityError("The audit chain could not be opened.") from exc
    except OSError as exc:
        logger.critical("Audit chain could not be opened: %s", type(exc).__name__)
        raise AuditFailureError("The audit log could not be opened.") from exc

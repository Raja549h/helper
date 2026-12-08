"""Append-only, tamper-evident audit chain for the trusted core.

Each entry's HMAC covers the previous entry's hash plus the canonical entry, so
editing, deleting, reordering or truncating the file all break verification. A
separate HMAC-signed checkpoint records ``(count, head_hash)`` and can be copied
elsewhere; verifying against it detects truncation and rollback to an older copy.

Standard library only. Fails closed: any doubt raises
:class:`AuditError` and callers must refuse to continue.
"""

from __future__ import annotations

import contextlib
import hashlib
import hmac
import os
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from asl.core.algorithm import DEFAULT_ALGORITHM_ID, FORMAT_VERSION, key_id
from asl.core.canonical import CanonicalizationError, canonical_bytes, parse_json_strict

GENESIS_HASH = "0" * 64
CHECKPOINT_VERSION = 1
AUDIT_LOG_ENV = "ASL_CORE_AUDIT_LOG"
_MAX_ENTRY_BYTES = 256 * 1024
_MAX_LOG_BYTES = 512 * 1024 * 1024

#: Bounded tolerance for a transient PermissionError on the checkpoint rename.
CHECKPOINT_REPLACE_ATTEMPTS = 3
CHECKPOINT_REPLACE_BACKOFF_SECONDS = 0.05
_ENTRY_FIELDS = frozenset(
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


class AuditError(Exception):
    """Base class for audit failures. Fail closed."""


class ChainIntegrityError(AuditError):
    """The existing log does not verify; refusing to append to it."""


class PartialWriteError(AuditError):
    """An append did not reach the disk completely."""


class CheckpointError(AuditError):
    """The checkpoint is missing, malformed, or not authentic."""


@dataclass(frozen=True)
class ChainStatus:
    """Result of verifying a chain. ``ok`` is False for any doubt at all."""

    ok: bool
    count: int
    head_hash: str
    errors: tuple[str, ...]
    checkpoint_checked: bool


def default_audit_log_path() -> Path:
    """Where the core audit chain lives, outside the repository."""
    override = os.environ.get(AUDIT_LOG_ENV)
    if override:
        return Path(override)
    from asl.core.tokens import core_state_dir

    return core_state_dir() / "core_audit.jsonl"


def _entry_body(
    seq: int, timestamp: float, event: str, data: Any, prev_hash: str, key_id: str
) -> dict:
    return {
        "seq": seq,
        "timestamp": timestamp,
        "event": event,
        "data": data,
        "prev_hash": prev_hash,
        "version": FORMAT_VERSION,
        "algorithm_id": DEFAULT_ALGORITHM_ID,
        "key_id": key_id,
    }


def _entry_hash(key: bytes, body: dict) -> str:
    return hmac.new(key, canonical_bytes(body), hashlib.sha256).hexdigest()


def _is_number(value: Any) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool)


def _checkpoint_hmac(key: bytes, payload: dict) -> str:
    return hmac.new(key, canonical_bytes(payload), hashlib.sha256).hexdigest()


def _validate_key(key: bytes) -> bytes:
    if not isinstance(key, (bytes, bytearray)) or len(key) < 32:
        raise AuditError("audit key must be at least 32 bytes")
    return bytes(key)


def _replace_checkpoint(tmp_name: str, path: Path) -> None:
    """``os.replace`` with a bounded retry on PermissionError.

    On Windows another process can hold a deny-write share on the destination
    for a few dozen milliseconds -- an antivirus scan, a indexer, a second
    gateway. That is a transient condition, and treating it as an audit failure
    throws away a checkpoint that was ready to publish. Three attempts, ~50 ms
    apart, is the whole tolerance: a persistent denial is still an audit failure
    and still raises.
    """
    for attempt in range(1, CHECKPOINT_REPLACE_ATTEMPTS + 1):
        try:
            os.replace(tmp_name, path)
            return
        except PermissionError:
            if attempt >= CHECKPOINT_REPLACE_ATTEMPTS:
                raise
            time.sleep(CHECKPOINT_REPLACE_BACKOFF_SECONDS * attempt)


def _fsync_directory(directory: Path) -> None:
    """Persist the directory entry that makes a newly created file findable.

    fsync on the file promises the bytes; only fsync on the containing
    directory promises the *name*. A crash between the two can leave an audit
    log whose entries are on disk but whose name never reached the directory,
    which is indistinguishable from a truncation. Windows cannot open a
    directory for fsync, so there the file fsync is the whole guarantee -- and
    ``docs/limits.md`` says so.
    """
    if os.name == "nt":  # pragma: no cover - exercised on Windows only
        return
    fd = os.open(directory, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _atomic_write(path: Path, blob: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(dir=str(path.parent), prefix=".asl-cp-")
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(blob)
            handle.flush()
            os.fsync(handle.fileno())
        _replace_checkpoint(tmp_name, path)
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(tmp_name)
        raise


def read_checkpoint(checkpoint_path: os.PathLike | str, key: bytes) -> tuple[int, str]:
    """Load and authenticate a checkpoint. Raises :class:`CheckpointError`."""
    key = _validate_key(key)
    path = Path(checkpoint_path)
    if not path.exists():
        raise CheckpointError("checkpoint does not exist")
    try:
        doc = parse_json_strict(path.read_text(encoding="utf-8"))
    except (OSError, CanonicalizationError) as exc:
        raise CheckpointError(f"checkpoint is unreadable: {exc}") from exc
    if not isinstance(doc, dict) or set(doc) != {"version", "checkpoint", "hmac"}:
        raise CheckpointError("checkpoint has the wrong shape")
    if doc["version"] != CHECKPOINT_VERSION:
        raise CheckpointError("unsupported checkpoint version")
    payload = doc["checkpoint"]
    if not isinstance(payload, dict) or set(payload) != {
        "count",
        "head_hash",
        "algorithm_id",
        "key_id",
    }:
        raise CheckpointError("checkpoint payload has the wrong shape")
    count, head = payload["count"], payload["head_hash"]
    if not isinstance(count, int) or isinstance(count, bool) or count < 0:
        raise CheckpointError("checkpoint count is invalid")
    if not isinstance(head, str) or len(head) != 64:
        raise CheckpointError("checkpoint head hash is invalid")
    if payload["algorithm_id"] != DEFAULT_ALGORITHM_ID:
        raise CheckpointError("unsupported checkpoint algorithm")
    if not isinstance(payload["key_id"], str) or payload["key_id"] != key_id(key):
        raise CheckpointError("checkpoint key id does not match the verifying key")
    expected = _checkpoint_hmac(key, payload)
    if not hmac.compare_digest(expected, str(doc["hmac"])):
        raise CheckpointError("checkpoint HMAC does not verify")
    return count, head


def verify_chain(
    log_path: os.PathLike | str,
    key: bytes,
    *,
    checkpoint_path: os.PathLike | str | None = None,
) -> ChainStatus:
    """Verify the chain, optionally anchored to a signed checkpoint.

    Detects edited entries, deleted middle entries, reordered entries, truncated
    tails, partial writes, and rollback (a shorter log than the anchor).
    """
    key = _validate_key(key)
    entry_key_id = key_id(key)
    path = Path(log_path)
    errors: list[str] = []
    checkpoint_checked = False

    anchor: tuple[int, str] | None = None
    if checkpoint_path is not None:
        checkpoint_checked = True
        try:
            anchor = read_checkpoint(checkpoint_path, key)
        except CheckpointError as exc:
            errors.append(str(exc))

    if not path.exists():
        return ChainStatus(
            False, 0, GENESIS_HASH, tuple(errors + ["log file does not exist"]), checkpoint_checked
        )

    try:
        raw = path.read_bytes()
    except OSError as exc:
        return ChainStatus(
            False,
            0,
            GENESIS_HASH,
            tuple(errors + [f"log file is unreadable: {exc}"]),
            checkpoint_checked,
        )

    if len(raw) > _MAX_LOG_BYTES:
        errors.append("log file exceeds the size limit")
        return ChainStatus(False, 0, GENESIS_HASH, tuple(errors), checkpoint_checked)

    if raw and not raw.endswith(b"\n"):
        errors.append("partial write: log does not end with a newline")

    lines = raw.split(b"\n")[:-1] if raw.endswith(b"\n") else [ln for ln in raw.split(b"\n") if ln]

    expected_prev = GENESIS_HASH
    anchor_hash_at: str | None = None
    for index, line in enumerate(lines, start=1):
        if len(line) > _MAX_ENTRY_BYTES:
            errors.append(f"line {index}: entry exceeds the size limit")
            continue
        try:
            text = line.decode("utf-8")
        except UnicodeDecodeError:
            errors.append(f"line {index}: not valid UTF-8")
            continue
        try:
            entry = parse_json_strict(text)
        except CanonicalizationError:
            errors.append(f"line {index}: not canonical JSON")
            continue
        if not isinstance(entry, dict) or set(entry) != _ENTRY_FIELDS:
            errors.append(f"line {index}: wrong entry shape")
            continue
        # The writer emits canonical bytes, so the line must re-serialize to
        # exactly the bytes on disk. Hash checks alone miss an edit that parses
        # to the same value (a decimal digit below float precision, say).
        try:
            if line.rstrip(b"\r") != canonical_bytes(entry):
                errors.append(f"line {index}: entry is not in canonical form (entry was edited)")
        except CanonicalizationError:
            errors.append(f"line {index}: entry is not canonicalisable")
            continue
        if not isinstance(entry["seq"], int) or isinstance(entry["seq"], bool):
            errors.append(f"line {index}: seq is not an integer")
            continue
        if not _is_number(entry["timestamp"]) or not isinstance(entry["event"], str):
            errors.append(f"line {index}: timestamp or event is invalid")
            continue
        if not isinstance(entry["prev_hash"], str) or not isinstance(entry["hash"], str):
            errors.append(f"line {index}: hashes must be strings")
            continue
        if entry["seq"] != index:
            errors.append(f"line {index}: sequence {entry['seq']} out of order")
        if entry["prev_hash"] != expected_prev:
            errors.append(f"line {index}: chain broken (prev_hash mismatch)")
        if entry["version"] != FORMAT_VERSION:
            errors.append(f"line {index}: unsupported entry version {entry['version']!r}")
        if entry["algorithm_id"] != DEFAULT_ALGORITHM_ID:
            errors.append(f"line {index}: unsupported entry algorithm {entry['algorithm_id']!r}")
        if not isinstance(entry["key_id"], str) or entry["key_id"] != entry_key_id:
            errors.append(f"line {index}: entry key id does not match the verifying key")
        try:
            computed = _entry_hash(
                key,
                _entry_body(
                    entry["seq"],
                    entry["timestamp"],
                    entry["event"],
                    entry["data"],
                    entry["prev_hash"],
                    entry_key_id,
                ),
            )
        except CanonicalizationError:
            errors.append(f"line {index}: entry data is not canonicalisable")
            continue
        if not hmac.compare_digest(computed, entry["hash"]):
            errors.append(f"line {index}: hash mismatch (entry was edited)")
        expected_prev = entry["hash"]
        if anchor is not None and entry["seq"] == anchor[0]:
            anchor_hash_at = entry["hash"]

    count = len(lines)
    head = expected_prev if lines else GENESIS_HASH

    if anchor is not None and not errors:
        anchor_count, anchor_head = anchor
        if count < anchor_count:
            errors.append(
                f"log is shorter than the checkpoint ({count} < {anchor_count}): "
                "truncation or rollback"
            )
        elif anchor_count > 0 and anchor_hash_at is None:
            errors.append("checkpoint entry is missing from the log")
        elif anchor_hash_at is not None and not hmac.compare_digest(anchor_hash_at, anchor_head):
            errors.append("checkpoint head hash mismatch: the anchored prefix was altered")

    return ChainStatus(not errors, count, head, tuple(errors), checkpoint_checked)


class AuditChain:
    """Append-only hash-chained log. Verification is never optional."""

    def __init__(
        self,
        log_path: os.PathLike | str,
        key: bytes,
        *,
        checkpoint_path: os.PathLike | str | None = None,
    ):
        self._key = _validate_key(key)
        self.log_path = Path(log_path)
        self.checkpoint_path = (
            Path(checkpoint_path)
            if checkpoint_path is not None
            else Path(str(self.log_path) + ".checkpoint")
        )
        self.log_path.parent.mkdir(parents=True, exist_ok=True)
        self._count, self._head = self._load_tail()

    def __repr__(self) -> str:  # pragma: no cover - secrecy
        return f"<AuditChain path={self.log_path.name} key=REDACTED>"

    # -- internals ---------------------------------------------------------

    def _load_tail(self) -> tuple[int, str]:
        if not self.log_path.exists() or self.log_path.stat().st_size == 0:
            return 0, GENESIS_HASH
        checkpoint = self.checkpoint_path if self.checkpoint_path.exists() else None
        status = verify_chain(self.log_path, self._key, checkpoint_path=checkpoint)
        if not status.ok:
            raise ChainIntegrityError(
                "refusing to append to a log that does not verify: " + "; ".join(status.errors)
            )
        return status.count, status.head_hash

    # -- public API --------------------------------------------------------

    @property
    def count(self) -> int:
        return self._count

    @property
    def head_hash(self) -> str:
        return self._head

    def append(self, event: str, **data: Any) -> dict:
        """Append one entry, fsync it, and refresh the checkpoint."""
        if not isinstance(event, str) or not event:
            raise AuditError("event must be a non-empty string")
        seq = self._count + 1
        timestamp = time.time()
        prev_hash = self._head
        entry_key_id = key_id(self._key)
        body = _entry_body(seq, timestamp, event, dict(data), prev_hash, entry_key_id)
        try:
            digest = _entry_hash(self._key, body)
            line = canonical_bytes({**body, "hash": digest}) + b"\n"
        except CanonicalizationError as exc:
            raise AuditError(f"entry cannot be canonicalised: {exc}") from exc
        if len(line) > _MAX_ENTRY_BYTES:
            raise AuditError("entry exceeds the size limit")
        self._append_bytes(line)
        self._count = seq
        self._head = digest
        self.write_checkpoint()
        return {**body, "hash": digest}

    def _append_bytes(self, line: bytes) -> None:
        created = not self.log_path.exists()
        fd = os.open(self.log_path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        try:
            view = memoryview(line)
            while view:
                written = os.write(fd, view)
                if written <= 0:
                    raise PartialWriteError("write made no progress")
                view = view[written:]
            os.fsync(fd)
        finally:
            os.close(fd)
        if created:
            # The first entry of a chain also created the file; fsync the
            # directory so the name survives a crash, not just the bytes.
            _fsync_directory(self.log_path.parent)

    def checkpoint_document(self) -> dict:
        payload = {
            "count": self._count,
            "head_hash": self._head,
            "algorithm_id": DEFAULT_ALGORITHM_ID,
            "key_id": key_id(self._key),
        }
        return {
            "version": CHECKPOINT_VERSION,
            "checkpoint": payload,
            "hmac": _checkpoint_hmac(self._key, payload),
        }

    def write_checkpoint(self, out_path: os.PathLike | str | None = None) -> Path:
        """Write the checkpoint atomically. ``out_path`` exports it elsewhere."""
        target = Path(out_path) if out_path is not None else self.checkpoint_path
        blob = canonical_bytes(self.checkpoint_document()) + b"\n"
        _atomic_write(target, blob)
        return target

    def verify(self, *, checkpoint_path: os.PathLike | str | None = None) -> ChainStatus:
        """Verify this chain against a checkpoint (defaults to its own)."""
        target = self.checkpoint_path if checkpoint_path is None else checkpoint_path
        return verify_chain(self.log_path, self._key, checkpoint_path=target)

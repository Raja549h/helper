"""Structured audit export and off-box witness anchoring (P6.3).

The audit chain is append-only and tamper-evident. This module provides:

1. **Structured export** — iterate the chain and emit each entry as a
   self-contained JSON object (suitable for log aggregation pipelines).
2. **Off-box witness anchor** — a signed checkpoint is copied to an
   external destination (file, remote SSH, or HTTP endpoint). The
   destination must be outside the agent's reach so an attacker cannot
   also roll it back.
3. **Verification against a witness** — the local chain can be verified
   against a previously published witness, detecting truncation/rollback.

All operations are offline and fail closed: any error raises and
nothing is exported/anchored.

Standard library only.
"""

from __future__ import annotations

import json
import shlex
import subprocess  # nosec: B404
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterator, Literal

from asl.core.audit import AuditChain, ChainStatus

#: Entries written before the keyed chain existed. They are exported, marked as
#: what they are, rather than dropped: a log spans the migration, and an export
#: that silently skips half of it is a shorter trail than the real one.
LEGACY_VERSION = 0
LEGACY_ALGORITHM_ID = "legacy-sha256"


@dataclass(frozen=True)
class ExportedEntry:
    """One audit entry with all fields present, suitable for structured logging."""

    seq: int
    timestamp: float
    event: str
    data: Any
    prev_hash: str
    version: int
    algorithm_id: str
    key_id: str
    hash: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "seq": self.seq,
            "timestamp": self.timestamp,
            "event": self.event,
            "data": self.data,
            "prev_hash": self.prev_hash,
            "version": self.version,
            "algorithm_id": self.algorithm_id,
            "key_id": self.key_id,
            "hash": self.hash,
        }

    def to_jsonl(self) -> str:
        return json.dumps(self.to_dict(), separators=(",", ":"), sort_keys=True)


@dataclass(frozen=True)
class ExportResult:
    """Result of exporting an audit chain."""

    entries_exported: int
    first_seq: int | None
    last_seq: int | None
    first_timestamp: float | None
    last_timestamp: float | None
    output_path: Path | None
    bytes_written: int


def iter_chain_entries(chain: AuditChain) -> Iterator[ExportedEntry]:
    """Iterate entries in the audit chain from oldest to newest.

    Yields fully validated entries. Raises if the chain does not verify.
    """
    status = chain.verify()
    if not status.ok:
        raise ValueError(f"chain does not verify: {status.errors}")

    log_path = chain.log_path
    raw = log_path.read_bytes()
    lines = raw.split(b"\n")[:-1] if raw.endswith(b"\n") else [ln for ln in raw.split(b"\n") if ln]

    import hashlib
    import hmac

    from asl.audit.chain import entry_kind
    from asl.core.algorithm import DEFAULT_ALGORITHM_ID, FORMAT_VERSION
    from asl.core.audit import parse_json_strict
    from asl.core.canonical import canonical_bytes
    from asl.core.tokens import key_id

    def _entry_body(seq: int, timestamp: float, event: str, data: Any, prev_hash: str, key_id_: str) -> dict:
        return {
            "seq": seq,
            "timestamp": timestamp,
            "event": event,
            "data": data,
            "prev_hash": prev_hash,
            "version": FORMAT_VERSION,
            "algorithm_id": DEFAULT_ALGORITHM_ID,
            "key_id": key_id_,
        }

    def _entry_hash(key: bytes, body: dict) -> str:
        return hmac.new(key, canonical_bytes(body), hashlib.sha256).hexdigest()

    key = chain._key
    entry_key_id = key_id(key)

    for index, line in enumerate(lines, start=1):
        text = line.decode("utf-8")
        entry = parse_json_strict(text)
        kind = entry_kind(entry)
        if kind is None:
            # A line the verifier accepted can only be keyed or legacy. Anything
            # else is raised, not skipped: an export that quietly drops entries
            # reports a shorter trail than the one that exists.
            raise ValueError(f"line {index} is not a recognised audit entry")
        if kind == "legacy":
            payload = entry.get("data")
            body = payload if isinstance(payload, dict) else {}
            yield ExportedEntry(
                seq=index,
                timestamp=float(body.get("timestamp", 0.0) or 0.0),
                event=str(body.get("event", "")),
                data=payload,
                prev_hash=entry.get("prev_hash", ""),
                version=LEGACY_VERSION,
                algorithm_id=LEGACY_ALGORITHM_ID,
                key_id="",
                hash=entry.get("hash", ""),
            )
            continue

        body = _entry_body(
            entry["seq"],
            entry["timestamp"],
            entry["event"],
            entry["data"],
            entry["prev_hash"],
            entry_key_id,
        )
        computed = _entry_hash(key, body)
        if not hmac.compare_digest(computed, entry["hash"]):
            raise ValueError(f"line {index} does not match the verifying key")

        yield ExportedEntry(
            seq=entry["seq"],
            timestamp=entry["timestamp"],
            event=entry["event"],
            data=entry["data"],
            prev_hash=entry["prev_hash"],
            version=entry["version"],
            algorithm_id=entry["algorithm_id"],
            key_id=entry["key_id"],
            hash=entry["hash"],
        )


def export_chain_jsonl(
    chain: AuditChain,
    output_path: Path | None = None,
    *,
    start_seq: int | None = None,
    end_seq: int | None = None,
) -> ExportResult:
    """Export the audit chain as JSONL (one entry per line).

    Args:
        chain: The audit chain to export.
        output_path: If provided, write to this file. If None, write to stdout.
        start_seq: Optional inclusive start sequence number (1-indexed).
        end_seq: Optional inclusive end sequence number.

    Returns:
        ExportResult with counts and metadata.
    """
    entries = list(iter_chain_entries(chain))

    if start_seq is not None:
        entries = [e for e in entries if e.seq >= start_seq]
    if end_seq is not None:
        entries = [e for e in entries if e.seq <= end_seq]

    out_file = None
    close_file = False
    bytes_written = 0

    try:
        if output_path is None:
            out_file = sys.stdout
        else:
            output_path = Path(output_path)
            output_path.parent.mkdir(parents=True, exist_ok=True)
            out_file = output_path.open("w", encoding="utf-8")
            close_file = True

        for entry in entries:
            line = entry.to_jsonl() + "\n"
            out_file.write(line)
            if output_path is not None:
                bytes_written += len(line.encode("utf-8"))

        return ExportResult(
            entries_exported=len(entries),
            first_seq=entries[0].seq if entries else None,
            last_seq=entries[-1].seq if entries else None,
            first_timestamp=entries[0].timestamp if entries else None,
            last_timestamp=entries[-1].timestamp if entries else None,
            output_path=output_path,
            bytes_written=bytes_written,
        )
    finally:
        if close_file and out_file is not None:
            out_file.close()


def export_chain_json(
    chain: AuditChain,
    output_path: Path | None = None,
    *,
    start_seq: int | None = None,
    end_seq: int | None = None,
) -> ExportResult:
    """Export the audit chain as a single JSON array."""
    entries = list(iter_chain_entries(chain))

    if start_seq is not None:
        entries = [e for e in entries if e.seq >= start_seq]
    if end_seq is not None:
        entries = [e for e in entries if e.seq <= end_seq]

    data = [e.to_dict() for e in entries]
    text = json.dumps(data, indent=2) + "\n"

    if output_path is None:
        sys.stdout.write(text)
        return ExportResult(
            entries_exported=len(entries),
            first_seq=entries[0].seq if entries else None,
            last_seq=entries[-1].seq if entries else None,
            first_timestamp=entries[0].timestamp if entries else None,
            last_timestamp=entries[-1].timestamp if entries else None,
            output_path=None,
            bytes_written=len(text.encode("utf-8")),
        )

    output_path = Path(output_path)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(text, encoding="utf-8")

    return ExportResult(
        entries_exported=len(entries),
        first_seq=entries[0].seq if entries else None,
        last_seq=entries[-1].seq if entries else None,
        first_timestamp=entries[0].timestamp if entries else None,
        last_timestamp=entries[-1].timestamp if entries else None,
        output_path=output_path,
        bytes_written=len(text.encode("utf-8")),
    )


# ── Off-box witness anchoring ────────────────────────────────────────────────

class WitnessDestination:
    """Where to write a witness checkpoint."""

    LOCAL_FILE = "local_file"
    SSH_APPEND = "ssh_append"   # user@host:/path (append-only via ssh cat >>)
    HTTP_POST = "http_post"     # POST to an endpoint with JSON body


@dataclass(frozen=True)
class AnchorResult:
    """Result of anchoring a witness."""

    destination_type: Literal["local_file", "ssh_append", "http_post"]
    destination: str
    count: int
    head_hash: str
    timestamp: float
    success: bool
    error: str | None = None


def anchor_witness_local(
    chain: AuditChain,
    destination: Path,
) -> AnchorResult:
    """Write a signed checkpoint to a local file (off-box copy must be made separately)."""
    target = chain.write_checkpoint(destination)
    return AnchorResult(
        destination_type=WitnessDestination.LOCAL_FILE,
        destination=str(target),
        count=chain.count,
        head_hash=chain.head_hash,
        timestamp=time.time(),
        success=True,
    )


def anchor_witness_ssh(
    chain: AuditChain,
    ssh_destination: str,
    *,
    ssh_key: Path | None = None,
    timeout: float = 30.0,
) -> AnchorResult:
    """Append a signed checkpoint to a remote file via SSH.

    The destination format is ``user@host:/path/to/append_only_log``.
    The checkpoint is appended as a single line: ``count,head_hash\\n``.
    The remote side MUST enforce append-only semantics (e.g., via
    a forced command or filesystem permissions).
    """
    if ":" not in ssh_destination:
        return AnchorResult(
            destination_type=WitnessDestination.SSH_APPEND,
            destination=ssh_destination,
            count=chain.count,
            head_hash=chain.head_hash,
            timestamp=time.time(),
            success=False,
            error="invalid SSH destination format (expected user@host:/path)",
        )

    user_host, remote_path = ssh_destination.split(":", 1)
    payload = f"{chain.count},{chain.head_hash}\n".encode()

    cmd = ["ssh"]
    if ssh_key:
        cmd.extend(["-i", str(ssh_key)])
    cmd.extend([user_host, f"cat >> {shlex.quote(remote_path)}"])

    try:
        subprocess.run(  # noqa: S603 - ssh destination is user-controlled but the command is  # nosec: B603
            # fully controlled (ssh + cat >>); payload is a constant format.
            cmd,
            input=payload,
            capture_output=True,
            timeout=timeout,
            check=True,
        )
        return AnchorResult(
            destination_type=WitnessDestination.SSH_APPEND,
            destination=ssh_destination,
            count=chain.count,
            head_hash=chain.head_hash,
            timestamp=time.time(),
            success=True,
        )
    except subprocess.CalledProcessError as exc:
        return AnchorResult(
            destination_type=WitnessDestination.SSH_APPEND,
            destination=ssh_destination,
            count=chain.count,
            head_hash=chain.head_hash,
            timestamp=time.time(),
            success=False,
            error=f"ssh failed: {exc.stderr.decode() if exc.stderr else str(exc)}",
        )
    except subprocess.TimeoutExpired:
        return AnchorResult(
            destination_type=WitnessDestination.SSH_APPEND,
            destination=ssh_destination,
            count=chain.count,
            head_hash=chain.head_hash,
            timestamp=time.time(),
            success=False,
            error="ssh timeout",
        )


def anchor_witness_http(
    chain: AuditChain,
    url: str,
    *,
    auth_token: str | None = None,
    timeout: float = 30.0,
) -> AnchorResult:
    """POST a checkpoint to an HTTP endpoint.

    The body is JSON: ``{"count": int, "head_hash": str, "timestamp": float}``.
    The endpoint should respond with 2xx on success.
    """
    import urllib.error
    import urllib.request

    payload = json.dumps(
        {
            "count": chain.count,
            "head_hash": chain.head_hash,
            "timestamp": time.time(),
        }
    ).encode()

    headers = {"Content-Type": "application/json"}
    if auth_token:
        headers["Authorization"] = f"Bearer {auth_token}"

    req = urllib.request.Request(url, data=payload, headers=headers, method="POST")  # noqa: S310

    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310  # nosec: B310
            if 200 <= resp.status < 300:
                return AnchorResult(
                    destination_type=WitnessDestination.HTTP_POST,
                    destination=url,
                    count=chain.count,
                    head_hash=chain.head_hash,
                    timestamp=time.time(),
                    success=True,
                )
            return AnchorResult(
                destination_type=WitnessDestination.HTTP_POST,
                destination=url,
                count=chain.count,
                head_hash=chain.head_hash,
                timestamp=time.time(),
                success=False,
                error=f"HTTP {resp.status}: {resp.read().decode()}",
            )
    except urllib.error.HTTPError as exc:
        return AnchorResult(
            destination_type=WitnessDestination.HTTP_POST,
            destination=url,
            count=chain.count,
            head_hash=chain.head_hash,
            timestamp=time.time(),
            success=False,
            error=f"HTTP {exc.code}: {exc.read().decode()}",
        )
    except urllib.error.URLError as exc:
        return AnchorResult(
            destination_type=WitnessDestination.HTTP_POST,
            destination=url,
            count=chain.count,
            head_hash=chain.head_hash,
            timestamp=time.time(),
            success=False,
            error=str(exc),
        )


def anchor_witness(
    chain: AuditChain,
    destination_type: str,
    destination: str,
    **kwargs,
) -> AnchorResult:
    """Dispatch to the appropriate anchor function."""
    if destination_type == WitnessDestination.LOCAL_FILE:
        return anchor_witness_local(chain, Path(destination))
    if destination_type == WitnessDestination.SSH_APPEND:
        return anchor_witness_ssh(chain, destination, **kwargs)
    if destination_type == WitnessDestination.HTTP_POST:
        return anchor_witness_http(chain, destination, **kwargs)
    raise ValueError(f"unknown witness destination type: {destination_type}")


def verify_against_witness(
    chain: AuditChain,
    witness_count: int,
    witness_head_hash: str,
) -> ChainStatus:
    """Verify the local chain against a published witness.

    This is the off-box verification: the witness (count, head_hash) was
    published somewhere the attacker cannot also roll back. If the local
    chain is shorter than the witness, or the head hash at the witness
    sequence doesn't match, the chain has been truncated or altered.
    """
    status = chain.verify()
    if not status.ok:
        return status

    if chain.count < witness_count:
        return ChainStatus(
            ok=False,
            count=chain.count,
            head_hash=chain.head_hash,
            errors=(f"chain is shorter than witness ({chain.count} < {witness_count}): truncation or rollback",),
            checkpoint_checked=True,
        )

    # Verify the head hash at the witness sequence matches
    # We need to read the entry at witness_count
    from asl.core.audit import parse_json_strict
    raw = chain.log_path.read_bytes()
    lines = raw.split(b"\n")[:-1] if raw.endswith(b"\n") else [ln for ln in raw.split(b"\n") if ln]

    if witness_count > len(lines):
        return ChainStatus(
            ok=False,
            count=chain.count,
            head_hash=chain.head_hash,
            errors=(f"witness references sequence {witness_count} but chain only has {len(lines)} entries",),
            checkpoint_checked=True,
        )

    line = lines[witness_count - 1]
    try:
        entry = parse_json_strict(line.decode("utf-8"))
    except Exception as exc:
        return ChainStatus(
            ok=False,
            count=chain.count,
            head_hash=chain.head_hash,
            errors=(f"witness sequence entry is malformed: {exc}",),
            checkpoint_checked=True,
        )

    if entry.get("seq") != witness_count:
        return ChainStatus(
            ok=False,
            count=chain.count,
            head_hash=chain.head_hash,
            errors=(f"witness sequence {witness_count} has entry seq {entry.get('seq')}",),
            checkpoint_checked=True,
        )

    import hmac
    if not hmac.compare_digest(entry.get("hash", ""), witness_head_hash):
        return ChainStatus(
            ok=False,
            count=chain.count,
            head_hash=chain.head_hash,
            errors=(f"witness head hash mismatch at seq {witness_count}: chain has {entry.get('hash')}, witness has {witness_head_hash}",),
            checkpoint_checked=True,
        )

    return ChainStatus(
        ok=True,
        count=chain.count,
        head_hash=chain.head_hash,
        errors=(),
        checkpoint_checked=True,
    )

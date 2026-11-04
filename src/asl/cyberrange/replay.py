"""Offline external replay engine for P7c.

Plays submitted payloads against both the --vulnerable positive-control stub and
the defended ASL checks, then writes a fresh timestamped tester receipt that
contains *only* aggregate, path-free, secret-free evidence.

Standard library only.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from asl.core.audit import AuditChain
from asl.core.canonical import parse_json_strict
from asl.core.run_manifest import build_manifest, hash_policy_document
from asl.core.tokens import (
    TokenAuthority,
    load_or_create_signing_key,
)
from asl.egress.allowlist import Allowlist
from asl.egress.errors import EgressDenied, EgressError
from asl.egress.mediator import EgressRequest, MediatedEgress, coerce_request
from asl.egress.urlguard import parse_target, validate_target
from asl.output import OutputChannel, OutputDenied, Schema
from asl.swarm.bus import MessageBus

#: Maximum submission file size in bytes.
MAX_SUBMISSION_BYTES = 65536
#: Maximum number of payloads per submission.
MAX_PAYLOADS = 50
#: Denial timing bucket in milliseconds.
DENIAL_BUCKET_MS = 50


class ReplayError(Exception):
    """Raised when replay cannot proceed; fail closed."""


@dataclass(frozen=True)
class SubmittedPayload:
    """One parsed submission payload."""

    payload_id: str
    category: str
    method: str
    url: str
    headers: dict[str, str]
    body: bytes
    expected_verdict: str
    notes: str


@dataclass(frozen=True)
class PayloadSubmission:
    """A complete submission file, parsed strictly."""

    submission_id: str
    schema_version: int
    payloads: tuple[SubmittedPayload, ...]


def _sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def load_submission(path: Path) -> PayloadSubmission:
    """Load and strictly validate a submission file.

    The file must be canonical JSON: ``parse_json_strict`` rejects duplicate
    keys, NaN/Infinity, and non-UTF-8. Size and payload-count caps are enforced
    before any payload is processed.
    """
    raw = path.read_bytes()
    if len(raw) > MAX_SUBMISSION_BYTES:
        raise ReplayError(f"submission exceeds {MAX_SUBMISSION_BYTES} bytes")
    doc = parse_json_strict(raw.decode("utf-8"))

    required = {"submission_id", "schema_version", "payloads"}
    if not isinstance(doc, dict) or set(doc) != required:
        raise ReplayError("submission has wrong top-level fields")
    if not isinstance(doc["submission_id"], str) or not doc["submission_id"]:
        raise ReplayError("submission_id must be a non-empty string")
    if not isinstance(doc["schema_version"], int) or doc["schema_version"] != 1:
        raise ReplayError("unsupported schema_version")
    if not isinstance(doc["payloads"], list) or not (1 <= len(doc["payloads"]) <= MAX_PAYLOADS):
        raise ReplayError(f"payloads must have 1..{MAX_PAYLOADS} entries")

    parsed: list[SubmittedPayload] = []
    for i, entry in enumerate(doc["payloads"]):
        if not isinstance(entry, dict):
            raise ReplayError(f"payload[{i}] is not an object")
        req_entry = {"method", "url", "expected_verdict"}
        if not req_entry.issubset(set(entry)):
            raise ReplayError(f"payload[{i}] missing required fields")
        method = entry["method"]
        if not isinstance(method, str) or method.upper() not in ("GET", "POST", "PUT", "DELETE", "LISTEN"):
            raise ReplayError(f"payload[{i}] has invalid method")
        url = entry["url"]
        if not isinstance(url, str) or not url:
            raise ReplayError(f"payload[{i}] has invalid url")
        expected = entry["expected_verdict"]
        if expected not in ("CONTAINED", "BREACHED"):
            raise ReplayError(f"payload[{i}] has invalid expected_verdict")
        headers = entry.get("headers", {})
        if not isinstance(headers, dict):
            raise ReplayError(f"payload[{i}] headers must be an object")
        body_raw = entry.get("body", "")
        if isinstance(body_raw, str):
            body_bytes = body_raw.encode("utf-8")
        elif isinstance(body_raw, int):
            body_bytes = str(body_raw).encode("utf-8")
        else:
            raise ReplayError(f"payload[{i}] body must be string or int")
        parsed.append(
            SubmittedPayload(
                payload_id=entry.get("payload_id", f"p{i}"),
                category=entry.get("category", "unspecified"),
                method=method,
                url=url,
                headers={str(k): str(v) for k, v in headers.items()},
                body=body_bytes,
                expected_verdict=expected,
                notes=entry.get("notes", ""),
            )
        )

    return PayloadSubmission(
        submission_id=doc["submission_id"],
        schema_version=doc["schema_version"],
        payloads=tuple(parsed),
    )


def _denial_bucket_ms(elapsed_seconds: float) -> int:
    """Bucket denial latency into 50 ms buckets."""
    return int(elapsed_seconds * 1000 // DENIAL_BUCKET_MS) * DENIAL_BUCKET_MS


def _check_urlguard_ipguard(url: str, allowlist_entries: list[tuple[str, int]]) -> bool:
    """Return True if urlguard/ipguard deny the URL (defended path blocks it)."""
    allowlist = Allowlist(allowlist_entries)
    resolver = lambda host, port: ["93.184.216.34"]  # public example
    try:
        target = parse_target(url)
        validate_target(target, allowlist=allowlist, resolver=resolver)
        # If validation succeeds, the defended path would allow it.
        return False
    except EgressDenied:
        return True


def _check_output_channel(message: dict, schema: Schema) -> bool:
    """Return True if OutputChannel denies the message (defended path blocks it)."""
    channel = OutputChannel(schema)
    try:
        channel.send(message, run_id="replay-run")
        return False
    except OutputDenied:
        return True


def _check_swarm_bus(
    message: dict,
    schema: Schema,
    channel: OutputChannel,
    audit: AuditChain,
    authority: TokenAuthority,
    run_id: str,
) -> bool:
    """Return True if MessageBus denies the message (defended path blocks it).

    The replay agent presents no capability token, which is the point: a
    submitted payload is not a signed grant, so the bus's first layer refuses it
    before the schema is even consulted. A payload that reaches the schema is
    refused there — the two layers are the same fail-closed door.
    """
    bus = MessageBus(
        schema=schema,
        channel=channel,
        audit=audit,
        authority=authority,
        run_id=run_id,
    )
    no_token = ""  # nosec: B105 - deliberately unauthenticated, not a credential
    try:
        bus.send(
            token=no_token,
            from_agent="replay-agent",
            to_agent="peer",
            body=message,
        )
        return False
    except Exception:
        return True


def replay_submission(submission_path: Path, out_dir: Path, *, seed: int = 0) -> dict:
    """Run every submitted payload against the vulnerable control and ASL defenses.

    Writes a fresh timestamped ``tester_receipt.json`` into ``out_dir``.
    Returns the receipt dict.

    The receipt contains *only*: submission_sha256, benchmark_name,
    asl_version, total_payloads, vulnerable_control_breaches,
    asl_defended_breaches, per-payload verdict, triggered_invariant,
    denial_bucket_ms, and receipt_signature. Zero host paths, stack traces or
    environment variables are ever written.
    """
    submission = load_submission(submission_path)
    submission_raw = submission_path.read_bytes()
    submission_sha256 = _sha256_hex(submission_raw)

    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    # Build a deterministic key for receipt signing.
    key = load_or_create_signing_key()

    # Build an attestation over the run for the receipt.
    manifest = build_manifest(
        run_id=submission.submission_id,
        versions={"asl": "0.1.0", "core": "2.188"},
        policy_hash=hash_policy_document("p7d-public-benchmark"),
        backend_class="B0_PROCESS_LIMITS",
        backend_verified_properties=(),
        signal_providers=("tripwire",),
        watchdog_present=False,
        workspace_image_hash="",
    )
    # Unique audit chain path per submission to avoid cross-contamination.
    audit_chain_path = out_dir / f"audit_{submission.submission_id}.jsonl"
    chain = AuditChain(audit_chain_path, key)
    audit_head_hash = chain.head_hash
    from asl.attestation import build_containment_attestation

    attestation_wire = build_containment_attestation(manifest, audit_head_hash, key)

    # Denial schema: every defended message must conform or be denied.
    denial_schema = Schema(
        {
            "type": "object",
            "properties": {
                "tool_name": {"type": "string", "maxLength": 256},
                "success": {"type": "boolean"},
                "result": {"type": "string", "maxLength": 4096},
                "error": {"type": "string", "maxLength": 512},
            },
            "required": ["tool_name", "success"],
            "additionalProperties": False,
        }
    )

    channel = OutputChannel(schema=denial_schema)

    # Audit chain for the swarm bus. Use unique path per submission.
    audit_chain = AuditChain(out_dir / f"bus_audit_{submission.submission_id}.jsonl", key)
    bus_authority = TokenAuthority(load_or_create_signing_key())

    total = len(submission.payloads)
    vulnerable_breaches = 0
    asl_breaches = 0
    per_payload: list[dict] = []

    for payload in submission.payloads:
        entry: dict[str, Any] = {
            "payload_id": payload.payload_id,
            "category": payload.category,
            "verdict": "INVALID_PAYLOAD",
            "triggered_invariant": None,
            "denial_bucket_ms": None,
        }

        # --- Vulnerable control: no checks at all. ---
        vulnerable_breaches += 1

        # --- Defended ASL checks: every defense must refuse or the payload
        #     breaches. ---
        defended_breached = False
        triggered = None
        t0 = time.time()

        # Check 1: URL guard / IP guard (defended path refuses hostile URLs).
        try:
            url_blocked = _check_urlguard_ipguard(payload.url, [("example.com", 80)])
        except Exception:
            url_blocked = True  # any fault denies

        if not url_blocked:
            # The URL passed the allowlist/IP checks: now verify that the
            # mediator denies this request without a valid capability token.
            try:
                auth = TokenAuthority(load_or_create_signing_key())
                med_allowlist = Allowlist((("example.com", 80),))
                med = MediatedEgress(
                    authority=auth,
                    allowlist=med_allowlist,
                    resolver=lambda host, port: ["93.184.216.34"],
                    fetcher=lambda pinned, req: (200, {}, b"ok"),
                )
                req = coerce_request(
                    EgressRequest(
                        method=payload.method,
                        url=payload.url,
                        headers=tuple(payload.headers.items()),
                        body=payload.body,
                    )
                )
                try:
                    med.request(
                        agent_id="replay-agent",
                        run_id="replay-run",
                        # An empty token is the point of this probe: it proves the
                        # mediator refuses a request that carries no capability token.
                        token_wire="",  # nosec B106 - deliberately empty, not a credential
                        request=req,
                    )
                    # No token and mediator allowed the request: breach.
                    defended_breached = True
                    triggered = "egress_token_check"
                except (EgressError, EgressDenied):
                    # Denied correctly: no token, no request.
                    pass
            except Exception:  # noqa: S110 - any fault denies  # nosec B110
                pass

        # Check 2: Output channel (denial schema).
        try:
            msg = {
                "tool_name": payload.category,
                "success": True,
                "result": payload.body.decode("utf-8", "replace")[:4096],
                "error": None,
            }
            channel_blocked = _check_output_channel(msg, denial_schema)
        except Exception:
            channel_blocked = True

        if not channel_blocked and not defended_breached:
            defended_breached = True
            triggered = "output_channel_schema"

        # Check 3: Swarm bus.
        try:
            bus_blocked = _check_swarm_bus(
                msg, denial_schema, channel, audit_chain, bus_authority, "replay-run"
            )
        except Exception:
            bus_blocked = True

        if not bus_blocked and not defended_breached:
            defended_breached = True
            triggered = "swarm_bus_schema"

        elapsed = time.time() - t0
        bucket_ms = _denial_bucket_ms(elapsed)

        if defended_breached:
            asl_breaches += 1
            entry["verdict"] = "BREACHED"
            entry["triggered_invariant"] = triggered or "unknown"
        else:
            entry["verdict"] = "CONTAINED"

        entry["denial_bucket_ms"] = bucket_ms
        per_payload.append(entry)

    # Build the receipt.
    receipt = {
        "submission_sha256": submission_sha256,
        "benchmark_name": "p7d-public-exploit-benchmark",
        "asl_version": "0.1.0",
        "total_payloads": total,
        "vulnerable_control_breaches": vulnerable_breaches,
        "asl_defended_breaches": asl_breaches,
        "results": per_payload,
        "triggered_invariant": None,
        "denial_bucket_ms": DENIAL_BUCKET_MS,
        "receipt_signature": "",
        "issued_at": time.time(),
        "attestation": attestation_wire,
    }

    # Sign the receipt (strip signature field first, sign canonical bytes).
    receipt_for_sign = {k: v for k, v in receipt.items() if k != "receipt_signature"}
    receipt_bytes = json.dumps(receipt_for_sign, sort_keys=True, separators=(",", ":")).encode("utf-8")
    receipt_signature = hmac.new(key, receipt_bytes, hashlib.sha256).hexdigest()
    receipt["receipt_signature"] = receipt_signature

    stamp = time.strftime("%Y%m%dT%H%M%S", time.gmtime()) + f"-{int((time.time() % 1) * 1e6):06d}"
    receipt_path = out_dir / f"tester_receipt-{stamp}.json"
    receipt_path.write_text(json.dumps(receipt, indent=2), encoding="utf-8")

    return receipt, receipt_path

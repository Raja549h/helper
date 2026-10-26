"""Portable containment attestation: signed wire token attesting a run-assurance
manifest and audit head hash. HMAC-SHA256 over canonical JSON.

Standard library only. Lives outside the trusted core so the core stays under
the 3,000-line TCB budget.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import time

from asl.core.canonical import CanonicalizationError, canonical_bytes, parse_json_strict
from asl.core.tokens import key_id

#: Attestation wire format version.
ATTESTATION_VERSION = 1
#: Attestation algorithm id.
ATTESTATION_ALGORITHM_ID = "HS256"
#: Default maximum age (seconds) for an attestation to be considered fresh.
ATTESTATION_MAX_AGE_SECONDS = 300.0


def build_containment_attestation(
    manifest,
    audit_head_hash: str,
    key: bytes,
    *,
    key_id_override: str | None = None,
) -> str:
    """Build a compact ``X-ASL-Attestation`` wire token.

    Wire form: ``<base64url(payload)>.<hex signature>``. Payload is canonical
    JSON covering version, algorithm_id, key_id, run_id, backend_class,
    policy_hash, audit_head_hash, issued_at. Signature is HMAC-SHA256 over the
    canonical payload bytes under ``key``.
    """
    issued_at = time.time()
    kid = key_id_override or key_id(key)
    payload = {
        "version": ATTESTATION_VERSION,
        "algorithm_id": ATTESTATION_ALGORITHM_ID,
        "key_id": kid,
        "run_id": manifest.run_id,
        "backend_class": manifest.backend_class,
        "policy_hash": manifest.policy_hash,
        "audit_head_hash": audit_head_hash,
        "issued_at": issued_at,
    }
    body = canonical_bytes(payload)
    signature = hmac.new(key, body, hashlib.sha256).hexdigest()
    wrapper = base64.urlsafe_b64encode(body).rstrip(b"=")
    return f"{wrapper.decode('ascii')}.{signature}"


def verify_containment_attestation(
    wire: str,
    key: bytes,
    *,
    now: float | None = None,
    max_age_seconds: float = ATTESTATION_MAX_AGE_SECONDS,
) -> dict:
    """Verify an ``X-ASL-Attestation`` wire token and return its payload.

    Verifies base64url framing, the 64-hex signature, version, algorithm id,
    key id (via HMAC), and the issued_at freshness window. Raises ValueError on
    any doubt: fail closed.
    """
    if not isinstance(wire, str) or not wire:
        raise ValueError("attestation wire must be a non-empty string")
    parts = wire.split(".")
    if len(parts) != 2:
        raise ValueError("attestation must have exactly two parts")
    body_b64, signature = parts
    if len(signature) != 64:
        raise ValueError("attestation signature must be 64 hex characters")
    try:
        raw = base64.b64decode(
            body_b64 + "=" * (-len(body_b64) % 4), altchars=b"-_", validate=True
        )
        text = raw.decode("utf-8")
    except (binascii.Error, UnicodeDecodeError, ValueError) as exc:
        raise ValueError(f"attestation payload is not decodable: {exc}") from exc
    try:
        payload = parse_json_strict(text)
    except CanonicalizationError as exc:
        raise ValueError(f"attestation payload is not canonical JSON: {exc}") from exc

    required = {
        "version",
        "algorithm_id",
        "key_id",
        "run_id",
        "backend_class",
        "policy_hash",
        "audit_head_hash",
        "issued_at",
    }
    if not isinstance(payload, dict) or set(payload) != required:
        raise ValueError("attestation payload has the wrong fields")
    if not isinstance(payload["version"], int) or isinstance(payload["version"], bool):
        raise ValueError("attestation version must be an integer")
    if payload["version"] != ATTESTATION_VERSION:
        raise ValueError(
            f"unsupported attestation version {payload['version']!r} "
            f"(expected {ATTESTATION_VERSION})"
        )
    if payload["algorithm_id"] != ATTESTATION_ALGORITHM_ID:
        raise ValueError(
            f"unsupported attestation algorithm {payload['algorithm_id']!r} "
            f"(expected {ATTESTATION_ALGORITHM_ID})"
        )
    if not isinstance(payload["key_id"], str) or not payload["key_id"]:
        raise ValueError("attestation key_id must be a non-empty string")
    if not isinstance(payload["run_id"], str) or not payload["run_id"]:
        raise ValueError("attestation run_id must be a non-empty string")
    if not isinstance(payload["backend_class"], str) or not payload["backend_class"]:
        raise ValueError("attestation backend_class must be a non-empty string")
    if not isinstance(payload["policy_hash"], str) or not payload["policy_hash"]:
        raise ValueError("attestation policy_hash must be a non-empty string")
    if not isinstance(payload["audit_head_hash"], str) or not payload["audit_head_hash"]:
        raise ValueError("attestation audit_head_hash must be a non-empty string")
    if not isinstance(payload["issued_at"], (int, float)) or isinstance(
        payload["issued_at"], bool
    ):
        raise ValueError("attestation issued_at must be a number")

    # Verify HMAC signature.
    body = canonical_bytes(payload)
    expected_sig = hmac.new(key, body, hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expected_sig, signature):
        raise ValueError("attestation signature does not verify")

    # Freshness check.
    moment = time.time() if now is None else float(now)
    if moment < payload["issued_at"]:
        raise ValueError("attestation is not valid yet")
    if moment - payload["issued_at"] > max_age_seconds:
        raise ValueError("attestation has expired")

    return dict(payload)

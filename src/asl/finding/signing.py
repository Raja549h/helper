"""P12: signed, redacted finding documents.

A finding that leaves the run is signed with the *same* scheme the rest of ASL
already uses for portable evidence — canonical JSON, HMAC-SHA256, the
``<base64url(payload)>.<hex signature>`` framing from
:mod:`asl.attestation` — so a recipient who already verifies an
``X-ASL-Attestation`` needs no new code to verify a disclosure.

What is signed is the *redacted* document: the schema-shaped report fields
plus routing metadata (owner, scope, embargo, ticket id). The raw observation
never enters it, so a signature cannot leak what it authenticates.

Standard library only.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac

from asl.core.canonical import CanonicalizationError, canonical_bytes, parse_json_strict
from asl.core.tokens import key_id

#: Document format version, mirrored from the attestation scheme.
FINDING_DOC_VERSION = 1

#: Algorithm id, mirrored from the attestation scheme.
FINDING_ALGORITHM_ID = "HS256"

#: The fields covered by the signature. Routing metadata only.
FINDING_DOC_FIELDS = (
    "version",
    "algorithm_id",
    "key_id",
    "document_type",
    "target_id",
    "class",
    "severity",
    "evidence_hash",
    "summary",
    "owner",
    "in_scope",
    "embargoed",
    "ticket_id",
    "recipients",
    "issued_at",
)


class FindingSignatureError(ValueError):
    """The document is malformed or its signature does not verify."""


def sign_finding_document(document: dict, key: bytes) -> str:
    """Sign a redacted finding document.

    Raises :class:`FindingSignatureError` if the document carries anything
    outside :data:`FINDING_DOC_FIELDS`: a signer must not be able to produce a
    signature over a field a verifier will not check.
    """
    if not isinstance(document, dict):
        raise FindingSignatureError("a finding document must be an object")
    extra = set(document) - set(FINDING_DOC_FIELDS)
    if extra:
        raise FindingSignatureError(f"refusing to sign undeclared fields: {sorted(extra)}")
    payload = dict(document)
    payload["version"] = FINDING_DOC_VERSION
    payload["algorithm_id"] = FINDING_ALGORITHM_ID
    payload["key_id"] = key_id(key)
    body = canonical_bytes(payload)
    signature = hmac.new(key, body, hashlib.sha256).hexdigest()
    wrapper = base64.urlsafe_b64encode(body).rstrip(b"=")
    return f"{wrapper.decode('ascii')}.{signature}"


def verify_finding_document(wire: str, key: bytes) -> dict:
    """Verify a signed finding document and return its payload. Fail closed."""
    if not isinstance(wire, str) or not wire:
        raise FindingSignatureError("finding document wire must be a non-empty string")
    parts = wire.split(".")
    if len(parts) != 2:
        raise FindingSignatureError("a signed finding document must have exactly two parts")
    body_b64, signature = parts
    if len(signature) != 64:
        raise FindingSignatureError("signature must be 64 hex characters")
    try:
        raw = base64.b64decode(
            body_b64 + "=" * (-len(body_b64) % 4), altchars=b"-_", validate=True
        )
        text = raw.decode("utf-8")
    except (binascii.Error, UnicodeDecodeError, ValueError) as exc:
        raise FindingSignatureError(f"payload is not decodable: {exc}") from exc
    try:
        payload = parse_json_strict(text)
    except CanonicalizationError as exc:
        raise FindingSignatureError(f"payload is not canonical JSON: {exc}") from exc
    if not isinstance(payload, dict) or set(payload) != set(FINDING_DOC_FIELDS):
        raise FindingSignatureError("finding document has the wrong fields")
    if payload["version"] != FINDING_DOC_VERSION:
        raise FindingSignatureError("unsupported finding document version")
    if payload["algorithm_id"] != FINDING_ALGORITHM_ID:
        raise FindingSignatureError("unsupported finding document algorithm")
    expected = hmac.new(key, canonical_bytes(payload), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expected, signature):
        raise FindingSignatureError("finding document signature does not verify")
    return dict(payload)

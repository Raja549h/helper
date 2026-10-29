"""Portable containment attestation, version 2: ML-DSA-87 over canonical JSON.

The signature is 4,627 bytes, so it cannot live in an HTTP header: common
servers cap a header block at 8 KiB, and the encoded signature alone is 6,172
characters. Version 2 therefore splits the artifact honestly:

* the **document** (JSON body or file) carries the full signature;
* ``X-ASL-Attestation`` carries a bounded **reference** -- version, attestation
  id, key id and the SHA-256 of the canonical document -- at roughly 130
  characters, and a verifier refuses it unless the document it is handed
  hashes to that value and its signature verifies.

Nothing about the schema is broken by the larger block: the version field
selects this layout, and the legacy HS256 attestation in ``asl.attestation``
keeps verifying version 1 for the evidence that already carries it.
"""

from __future__ import annotations

import secrets
import time
from typing import Any

from asl.core.canonical import canonical_bytes
from asl.crypto.mldsa87 import (
    ALGORITHM_ID,
    ATTESTATION_DOMAIN,
    SIGNATURE_CHARS,
    MLDSA87Scheme,
    PQCVerificationError,
    dump_canonical,
    sha256_hex,
)

ATTESTATION_VERSION = 2
HEADER_NAME = "X-ASL-Attestation"
HEADER_PREFIX = "asl-att-v2"
#: A reference header is ~130 chars; anything near this is not one of ours.
MAX_HEADER_CHARS = 512
MAX_AGE_SECONDS = 300.0

_DOCUMENT_FIELDS = {
    "version",
    "algorithm_id",
    "key_id",
    "attestation_id",
    "run_id",
    "backend_class",
    "policy_hash",
    "audit_head_hash",
    "issued_at",
    "signature",
}
_SIGNED_FIELDS = _DOCUMENT_FIELDS - {"signature"}


def _signed_bytes(document: dict[str, Any]) -> bytes:
    if set(document) != _SIGNED_FIELDS:
        raise PQCVerificationError("attestation has the wrong fields to sign")
    return canonical_bytes(document)


def build_attestation_document(
    manifest: Any,
    audit_head_hash: str,
    scheme: MLDSA87Scheme,
    *,
    now: float | None = None,
) -> dict[str, Any]:
    """Build and sign a version-2 attestation document.

    ``manifest`` is the run-assurance manifest (run_id, backend_class,
    policy_hash). The signature is over the canonical document minus itself,
    under a domain that cannot be replayed as a token or checkpoint signature.
    """
    if not scheme.can_sign:
        raise PQCVerificationError("this scheme holds no signing key")
    if not isinstance(audit_head_hash, str) or not audit_head_hash:
        raise PQCVerificationError("audit head hash must be a non-empty string")
    body = {
        "version": ATTESTATION_VERSION,
        "algorithm_id": ALGORITHM_ID,
        "key_id": scheme.key_id,
        "attestation_id": secrets.token_hex(16),
        "run_id": manifest.run_id,
        "backend_class": manifest.backend_class,
        "policy_hash": manifest.policy_hash,
        "audit_head_hash": audit_head_hash,
        "issued_at": time.time() if now is None else float(now),
    }
    signature = scheme.sign_domain(ATTESTATION_DOMAIN, canonical_bytes(body))
    return {**body, "signature": signature}


def verify_attestation_document(
    document: dict[str, Any],
    scheme: MLDSA87Scheme,
    *,
    now: float | None = None,
    max_age_seconds: float = MAX_AGE_SECONDS,
) -> dict[str, Any]:
    """Verify a version-2 attestation. Any doubt raises: fail closed.

    Checks the exact field set, version, algorithm, key id, signature length,
    the signature itself (public key only) and the freshness window.
    """
    if not isinstance(document, dict) or set(document) != _DOCUMENT_FIELDS:
        raise PQCVerificationError("attestation document has the wrong shape")
    if document["version"] != ATTESTATION_VERSION:
        raise PQCVerificationError(f"unsupported attestation version {document['version']!r}")
    if document["algorithm_id"] != ALGORITHM_ID:
        raise PQCVerificationError(
            f"unsupported attestation algorithm {document['algorithm_id']!r}"
        )
    for name in ("key_id", "attestation_id", "run_id", "backend_class", "policy_hash",
                 "audit_head_hash", "signature"):
        if not isinstance(document[name], str) or not document[name]:
            raise PQCVerificationError(f"attestation {name} must be a non-empty string")
    if len(document["signature"]) != SIGNATURE_CHARS:
        raise PQCVerificationError("attestation signature has the wrong length")
    issued_at = document["issued_at"]
    if not isinstance(issued_at, (int, float)) or isinstance(issued_at, bool):
        raise PQCVerificationError("attestation issued_at must be a number")
    signed = {name: document[name] for name in _SIGNED_FIELDS}
    if not scheme.verify_domain(
        ATTESTATION_DOMAIN, canonical_bytes(signed), document["signature"], document["key_id"]
    ):
        raise PQCVerificationError("attestation signature does not verify")
    moment = time.time() if now is None else float(now)
    if moment < issued_at:
        raise PQCVerificationError("attestation is not valid yet")
    if moment - issued_at > max_age_seconds:
        raise PQCVerificationError("attestation has expired")
    return dict(document)


def attestation_document_bytes(document: dict[str, Any]) -> bytes:
    """The exact bytes whose hash the reference header carries."""
    return dump_canonical(document)


def attestation_header(document: dict[str, Any]) -> str:
    """The bounded header value: a reference, not the 4.6 KB signature.

    Wire form: ``asl-att-v2.<attestation_id>.<key_id>.<sha256(canonical doc)>``.
    """
    if not isinstance(document, dict) or set(document) != _DOCUMENT_FIELDS:
        raise PQCVerificationError("attestation document has the wrong shape")
    digest = sha256_hex(attestation_document_bytes(document))
    header = f"{HEADER_PREFIX}.{document['attestation_id']}.{document['key_id']}.{digest}"
    if len(header) > MAX_HEADER_CHARS:  # pragma: no cover - shape-checked above
        raise PQCVerificationError("attestation header exceeds its size bound")
    return header


def verify_attestation_header(
    header: str,
    document: dict[str, Any],
    scheme: MLDSA87Scheme,
    *,
    now: float | None = None,
    max_age_seconds: float = MAX_AGE_SECONDS,
) -> dict[str, Any]:
    """Bind the header to the document, then verify the document itself."""
    if not isinstance(header, str) or len(header) > MAX_HEADER_CHARS:
        raise PQCVerificationError("attestation header is missing or too large")
    parts = header.split(".")
    if len(parts) != 4 or parts[0] != HEADER_PREFIX:
        raise PQCVerificationError("attestation header is not a version-2 reference")
    _, attestation_id, key_id, digest = parts
    if attestation_id != document.get("attestation_id") or key_id != document.get("key_id"):
        raise PQCVerificationError("attestation header does not name this document")
    actual = sha256_hex(attestation_document_bytes(document))
    if not secrets.compare_digest(actual, digest):
        raise PQCVerificationError("attestation document does not match its header")
    return verify_attestation_document(
        document, scheme, now=now, max_age_seconds=max_age_seconds
    )


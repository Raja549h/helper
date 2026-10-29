"""ML-DSA-87 signatures over audit checkpoints.

The core audit chain already gives per-entry tamper evidence: each entry's HMAC
covers the previous hash, and an HMAC checkpoint anchors ``(count, head_hash)``.
What a shared secret cannot give is *non-repudiation*, because every holder of
the key can produce the same proof. Signing with the token authority's ML-DSA-87
key fixes that at the anchor points.

Why checkpoints and not every entry: a 4,627-byte signature per entry would add
gigabytes to a 700-agent chain and milliseconds to every append, and the chain's
per-entry property is integrity (the HMAC chain), not authorship. The checkpoint
is the statement that matters -- "this host had this many entries and this head
hash at this time" -- and it is the artifact that leaves the box.

The signature is *detached*: the core checkpoint file keeps its exact shape, and
the signature lives in a sibling ``.pqc`` document, so existing verifiers and
evidence are untouched and the new proof is additive.
"""

from __future__ import annotations

import secrets
from pathlib import Path
from typing import Any

from asl.crypto.mldsa87 import (
    ALGORITHM_ID,
    CHECKPOINT_DOMAIN,
    SIGNATURE_CHARS,
    MLDSA87Scheme,
    PQCVerificationError,
    dump_canonical,
    load_json_document,
    sha256_hex,
    write_atomic,
)

SIGNATURE_VERSION = 1
SIGNATURE_SUFFIX = ".pqc"
_FIELDS = {"version", "algorithm_id", "key_id", "checkpoint_sha256", "signature"}


def signature_path_for(checkpoint_path: Path) -> Path:
    return Path(str(checkpoint_path) + SIGNATURE_SUFFIX)


def sign_checkpoint(
    checkpoint_path: str | Path,
    scheme: MLDSA87Scheme,
    *,
    out_path: str | Path | None = None,
) -> Path:
    """Sign the checkpoint bytes and write the detached signature document."""
    checkpoint = Path(checkpoint_path)
    if not checkpoint.exists():
        raise PQCVerificationError(f"checkpoint does not exist: {checkpoint}")
    if not scheme.can_sign:
        raise PQCVerificationError("this scheme holds no signing key")
    raw = checkpoint.read_bytes()
    if not raw.strip():
        raise PQCVerificationError("refusing to sign an empty checkpoint")
    document = {
        "version": SIGNATURE_VERSION,
        "algorithm_id": ALGORITHM_ID,
        "key_id": scheme.key_id,
        "checkpoint_sha256": sha256_hex(raw),
        "signature": scheme.sign_domain(CHECKPOINT_DOMAIN, raw),
    }
    target = Path(out_path) if out_path is not None else signature_path_for(checkpoint)
    return write_atomic(target, dump_canonical(document), mode=0o644)


def verify_signed_checkpoint(
    checkpoint_path: str | Path,
    signature_path: str | Path | None = None,
    *,
    scheme: MLDSA87Scheme,
) -> dict[str, Any]:
    """Verify the detached signature against the checkpoint on disk.

    Fail closed: a missing signature, a digest mismatch, an unknown or revoked
    key id, or a signature that does not verify all raise.
    """
    checkpoint = Path(checkpoint_path)
    signature = Path(signature_path) if signature_path is not None else signature_path_for(checkpoint)
    document = load_json_document(signature, required=_FIELDS)
    if document["version"] != SIGNATURE_VERSION:
        raise PQCVerificationError(f"unsupported signature version {document['version']!r}")
    if document["algorithm_id"] != ALGORITHM_ID:
        raise PQCVerificationError(
            f"unsupported signature algorithm {document['algorithm_id']!r}"
        )
    for name in ("key_id", "checkpoint_sha256", "signature"):
        if not isinstance(document[name], str) or not document[name]:
            raise PQCVerificationError(f"signature {name} must be a non-empty string")
    if len(document["signature"]) != SIGNATURE_CHARS:
        raise PQCVerificationError("checkpoint signature has the wrong length")
    try:
        raw = checkpoint.read_bytes()
    except OSError as exc:
        raise PQCVerificationError(f"checkpoint is unreadable: {exc}") from exc
    digest = sha256_hex(raw)
    if not secrets.compare_digest(digest, document["checkpoint_sha256"]):
        raise PQCVerificationError("checkpoint digest does not match its signature document")
    if not scheme.verify_domain(
        CHECKPOINT_DOMAIN, raw, document["signature"], document["key_id"]
    ):
        raise PQCVerificationError("checkpoint signature does not verify")
    return dict(document)

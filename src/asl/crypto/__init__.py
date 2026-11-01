"""Asymmetric signing for tokens and evidence.

This package is the non-stdlib half of the signature story: the trusted core
keeps the policy and injects the scheme that lives here. Import it only where a
signature is actually needed; ``cryptography`` is imported lazily so the rest of
ASL keeps working without the optional dependency, and a missing provider is a
denial rather than a silent downgrade.

The default scheme is NIST FIPS 204 ML-DSA-87 (post-quantum, ~4.6 KB
signatures). The :class:`SignatureScheme` protocol below defines the interface
that any swappable scheme must implement; lighter schemes such as Ed25519 can be
configured when signature size or verification speed matters. ML-DSA-87 remains
the default for post-quantum audit trails.
"""

from __future__ import annotations

from typing import Protocol, runtime_checkable


@runtime_checkable
class SignatureScheme(Protocol):
    """Interface for any swappable signing scheme injected into TokenAuthority.

    A scheme is responsible only for the cryptographic primitive: sign, verify,
    key management, and algorithm identification. The core keeps every policy
    rule (binding, time, revocation, single use) and never names a primitive.
    A verify-only scheme (no signing key) can verify but must not mint.

    Implementations:

    * :class:`asl.crypto.mldsa87.MLDSA87Scheme` — NIST FIPS 204 ML-DSA-87,
      the default for post-quantum audit trails.
    * :class:`asl.crypto.ed25519.Ed25519Scheme` — Ed25519 (64-byte signatures),
      lighter and faster; suitable when the ~4.6 KB ML-DSA-87 signature is a
      wire-format or performance constraint.
    """

    algorithm_id: str
    name: str

    @property
    def key_id(self) -> str: ...
    @property
    def can_sign(self) -> bool: ...
    def key_ids(self) -> frozenset[str]: ...
    def trust(self, public_key: bytes, *, key_id: str | None = None) -> str: ...
    def revoke(self, key_id: str) -> None: ...
    def sign_domain(self, domain: bytes, body: bytes) -> str: ...
    def sign(self, body: bytes) -> str: ...
    def verify_domain(
        self, domain: bytes, body: bytes, signature: str, key_id: str
    ) -> bool: ...
    def verify(self, body: bytes, signature: str, key_id: str) -> bool: ...


from asl.crypto.ed25519 import Ed25519Scheme
from asl.crypto.mldsa87 import (
    ALGORITHM_ID,
    PRIVATE_KEY_ENV,
    PUBLIC_KEYRING_ENV,
    SIGNATURE_BYTES,
    SIGNATURE_CHARS,
    MLDSA87KeyPair,
    MLDSA87Scheme,
    PQCDependencyError,
    PQCKeyError,
    PQCVerificationError,
    PublicKeyRing,
    build_signing_scheme,
    build_verifying_scheme,
    load_or_create_keypair,
    load_or_create_public_keyring,
    private_key_path,
    public_key_id,
    public_keyring_path,
)
from asl.crypto.pqc_attestation import (
    ATTESTATION_VERSION,
    HEADER_NAME,
    attestation_header,
    build_attestation_document,
    verify_attestation_document,
    verify_attestation_header,
)
from asl.crypto.pqc_audit import sign_checkpoint, verify_signed_checkpoint

__all__ = [
    "ALGORITHM_ID",
    "ATTESTATION_VERSION",
    "Ed25519Scheme",
    "HEADER_NAME",
    "MLDSA87KeyPair",
    "MLDSA87Scheme",
    "PRIVATE_KEY_ENV",
    "PUBLIC_KEYRING_ENV",
    "PQCKeyError",
    "PQCVerificationError",
    "PQCDependencyError",
    "PublicKeyRing",
    "SIGNATURE_BYTES",
    "SIGNATURE_CHARS",
    "SignatureScheme",
    "attestation_header",
    "build_attestation_document",
    "build_signing_scheme",
    "build_verifying_scheme",
    "load_or_create_keypair",
    "load_or_create_public_keyring",
    "private_key_path",
    "public_key_id",
    "public_keyring_path",
    "sign_checkpoint",
    "verify_attestation_document",
    "verify_attestation_header",
    "verify_signed_checkpoint",
]

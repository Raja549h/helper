"""Asymmetric (NIST FIPS 204 ML-DSA-87) signing for tokens and evidence.

This package is the non-stdlib half of the signature story: the trusted core
keeps the policy and injects the scheme that lives here. Import it only where a
signature is actually needed; ``cryptography`` is imported lazily so the rest of
ASL keeps working without the optional dependency, and a missing provider is a
denial rather than a silent downgrade.
"""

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

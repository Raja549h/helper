"""Ed25519 detached signatures for published reports, and their verifier.

Why this exists beside the ML-DSA-87 machinery: a report that leaves the
machine should be checkable by someone who has no access to ASL. The signer
holds the private key (written mode 0600, outside the repository); everybody
else needs the 32-byte public key and a hash function. Nothing in this module
depends on the trusted core, so the verification half can be lifted straight
into ``scripts/verify_report.py``, which imports no ASL code at all.

The signature is *detached*: the report keeps its exact bytes and the proof
lives in a sibling ``<file>.ed25519`` document, so a verifier compares the
bytes it was handed rather than a re-serialization of them.

The provider is the Ed25519 implementation in ``cryptography`` (Rust/OpenSSL).
It is not a FIPS-validated module and this project claims no certificate for
it — see docs/claims.md.
"""

from __future__ import annotations

import base64
import binascii
import contextlib
import hashlib
import json
import os
import secrets
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable

from asl.core.tokens import core_state_dir

ALGORITHM_ID = "Ed25519"
#: Ed25519 signatures are 64 raw bytes: 86 unpadded base64url characters.
SIGNATURE_BYTES = 64
SIGNATURE_CHARS = (SIGNATURE_BYTES * 4 + 2) // 3
SIGNATURE_VERSION = 1
SIGNATURE_SUFFIX = ".ed25519"
#: Domain separation: an Ed25519 report signature is never a token signature.
REPORT_DOMAIN = b"ASL-REPORT\x00" + ALGORITHM_ID.encode() + b"\x00"

PRIVATE_KEY_ENV = "ASL_REPORT_SIGNING_KEY_PATH"
PUBLIC_KEY_ENV = "ASL_REPORT_PUBLIC_KEY_PATH"
KEY_FILENAME = "report_ed25519.key"
PUBLIC_KEY_FILENAME = "report_ed25519.pub.json"

#: Domain separation: a receipt signature is never a report or token signature.
RECEIPT_DOMAIN = b"ASL-RECEIPT\x00" + ALGORITHM_ID.encode() + b"\x00"
#: Receipt signing is configured, never minted on first use.
#:
#: The public half is published once, at ``conformance/verifier_public_key.json``
#: in the conformance kit, and that file is what a stranger checks receipts
#: against. A key minted per host would sign receipts that the published key
#: rejects, so the quieter failure -- publishing evidence nobody can verify --
#: is prevented by making the operator name the one key that matches. Without
#: it, receipts stay HMAC-only v1 and say so.
RECEIPT_PRIVATE_KEY_ENV = "ASL_RECEIPT_SIGNING_KEY_PATH"
RECEIPT_KEY_FILENAME = "receipt_ed25519.key"
VERIFIER_PUBLIC_KEY_FILENAME = "verifier_public_key.json"

_B64URL = frozenset(
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
)

_SIGNATURE_FIELDS = {
    "version",
    "algorithm_id",
    "key_id",
    "document_sha256",
    "signature",
}


class ReportSignatureError(ValueError):
    """A signature document or a public key is malformed. Fail closed."""


def b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def b64url_decode(text: str, *, expected_bytes: int | None = None) -> bytes:
    """Strict, unpadded base64url decode. Non-canonical input is refused."""
    if not isinstance(text, str) or not text:
        raise ReportSignatureError("encoded value must be a non-empty string")
    if any(ch not in _B64URL for ch in text):
        raise ReportSignatureError("encoded value is not base64url")
    try:
        raw = base64.b64decode(text + "=" * (-len(text) % 4), altchars=b"-_", validate=True)
    except (binascii.Error, ValueError) as exc:
        raise ReportSignatureError(f"encoded value is not decodable: {exc}") from exc
    if expected_bytes is not None and len(raw) != expected_bytes:
        raise ReportSignatureError(
            f"expected {expected_bytes} bytes, decoded {len(raw)}"
        )
    if b64url_encode(raw) != text:
        raise ReportSignatureError("encoded value is not canonical base64url")
    return raw


def sha256_hex(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def public_key_id(public_key: bytes) -> str:
    """Non-secret key id: first 16 hex characters of the public key's hash."""
    if not isinstance(public_key, (bytes, bytearray)) or len(public_key) != 32:
        raise ReportSignatureError("an Ed25519 public key is exactly 32 bytes")
    return hashlib.sha256(bytes(public_key)).hexdigest()[:16]


def _provider():
    """Import the provider lazily so a verifier without it still fails closed."""
    try:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import (
            Ed25519PrivateKey,
            Ed25519PublicKey,
        )
    except Exception as exc:  # pragma: no cover - provider is a dev dependency
        from asl.crypto.mldsa87 import PQCDependencyError

        raise PQCDependencyError(
            "Ed25519 signing needs the 'cryptography' package "
            "(pip install '.[pqc]'); refusing to fall back to a shared secret"
        ) from exc
    return Ed25519PrivateKey, Ed25519PublicKey


def _atomic_write(path: Path, blob: bytes, *, mode: int = 0o600) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(dir=str(path.parent), prefix=".asl-ed25519-")
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(blob)
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(tmp_name, mode)
        os.replace(tmp_name, path)
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(tmp_name)
        raise


@dataclass(frozen=True)
class Ed25519KeyPair:
    """One Ed25519 signing key: a 32-byte seed and its 32-byte public key."""

    seed: bytes
    public_key: bytes

    def __post_init__(self) -> None:
        if len(self.seed) != 32:
            raise ReportSignatureError("a private seed is 32 bytes")
        if len(self.public_key) != 32:
            raise ReportSignatureError("a public key is 32 bytes")

    def __repr__(self) -> str:  # pragma: no cover - secrecy matters
        return f"<Ed25519KeyPair key_id={self.key_id} seed=REDACTED>"

    @property
    def key_id(self) -> str:
        return public_key_id(self.public_key)

    @classmethod
    def generate(cls) -> Ed25519KeyPair:
        Ed25519PrivateKey, _ = _provider()
        key = Ed25519PrivateKey.generate()
        return cls(key.private_bytes_raw(), key.public_key().public_bytes_raw())

    @classmethod
    def from_seed(cls, seed: bytes) -> Ed25519KeyPair:
        Ed25519PrivateKey, Ed25519PublicKey = _provider()
        if len(seed) != 32:
            raise ReportSignatureError("a private seed is 32 bytes")
        key = Ed25519PrivateKey.from_private_bytes(seed)
        derived = key.public_key().public_bytes_raw()
        return cls(bytes(seed), derived)

    def sign(self, message: bytes) -> bytes:
        Ed25519PrivateKey, _ = _provider()
        return Ed25519PrivateKey.from_private_bytes(self.seed).sign(message)

    def public_document(self) -> dict[str, Any]:
        return {
            "version": 1,
            "algorithm_id": ALGORITHM_ID,
            "key_id": self.key_id,
            "public_key_b64": b64url_encode(self.public_key),
        }

    def save_private(self, path: os.PathLike | str) -> Path:
        """Write the seed atomically, mode 0600, never inside the repository."""
        document = {
            "version": 1,
            "algorithm_id": ALGORITHM_ID,
            "key_id": self.key_id,
            "seed_b64": b64url_encode(self.seed),
            "public_key_b64": b64url_encode(self.public_key),
        }
        target = Path(path)
        _atomic_write(target, json.dumps(document, sort_keys=True).encode() + b"\n")
        return target

    @classmethod
    def load_private(cls, path: os.PathLike | str) -> Ed25519KeyPair:
        target = Path(path)
        try:
            document = json.loads(target.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise ReportSignatureError(f"private key is unreadable: {exc}") from exc
        if not isinstance(document, dict) or set(document) != {
            "version",
            "algorithm_id",
            "key_id",
            "seed_b64",
            "public_key_b64",
        }:
            raise ReportSignatureError("private key document has the wrong shape")
        if document["version"] != 1 or document["algorithm_id"] != ALGORITHM_ID:
            raise ReportSignatureError("unsupported private key version or algorithm")
        seed = b64url_decode(document["seed_b64"], expected_bytes=32)
        pair = cls.from_seed(seed)
        if document["key_id"] != pair.key_id:
            raise ReportSignatureError("private key document key id does not match")
        return pair


def private_key_path() -> Path:
    override = os.environ.get(PRIVATE_KEY_ENV)
    return Path(override) if override else core_state_dir() / KEY_FILENAME


def public_key_path() -> Path:
    override = os.environ.get(PUBLIC_KEY_ENV)
    return Path(override) if override else core_state_dir() / PUBLIC_KEY_FILENAME


def load_or_create_keypair(path: os.PathLike | str | None = None) -> Ed25519KeyPair:
    """Load the report-signing key, generating it once outside the repository."""
    target = Path(path) if path is not None else private_key_path()
    if target.exists():
        return Ed25519KeyPair.load_private(target)
    pair = Ed25519KeyPair.generate()
    pair.save_private(target)
    return pair


def publish_public_key(pair: Ed25519KeyPair, path: os.PathLike | str) -> Path:
    """Write the public key document. It is public: mode 0644 is intended."""
    target = Path(path)
    _atomic_write(
        target,
        json.dumps(pair.public_document(), sort_keys=True, indent=2).encode() + b"\n",
        mode=0o644,
    )
    return target


def receipt_keypair_or_none() -> Ed25519KeyPair | None:
    """The receipt-signing key when this host is configured with one, else None.

    ``None`` is the normal answer and it is not a failure: a host without the
    key writes HMAC-only v1 receipts rather than v2 receipts signed by a key
    the published verifier document does not name. A configured path that
    cannot be read *is* an error, and it raises instead of degrading.
    """
    override = os.environ.get(RECEIPT_PRIVATE_KEY_ENV, "").strip()
    if not override:
        return None
    return Ed25519KeyPair.load_private(Path(override))


def verify_signature(message: bytes, signature: str, public_key: bytes) -> bool:
    """True only when ``signature`` (unpadded base64url) verifies under the key.

    Never raises. A provider that is not installed, a signature that is not
    canonical, a key that is not 32 bytes and a signature that does not verify
    are all the same answer to a verifier, and that answer is False.
    """
    try:
        _, Ed25519PublicKey = _provider()
    except Exception:
        return False
    try:
        raw = b64url_decode(signature, expected_bytes=SIGNATURE_BYTES)
    except ReportSignatureError:
        return False
    try:
        Ed25519PublicKey.from_public_bytes(bytes(public_key)).verify(raw, message)
    except Exception:
        return False
    return True


def signature_path_for(document: Path) -> Path:
    return Path(str(document) + SIGNATURE_SUFFIX)


def sign_document(
    document_path: os.PathLike | str,
    pair: Ed25519KeyPair,
    *,
    out_path: os.PathLike | str | None = None,
) -> Path:
    """Sign the exact bytes of ``document_path`` into a detached sibling file."""
    source = Path(document_path)
    try:
        raw = source.read_bytes()
    except OSError as exc:
        raise ReportSignatureError(f"document is unreadable: {exc}") from exc
    if not raw.strip():
        raise ReportSignatureError("refusing to sign an empty document")
    header = {
        "version": SIGNATURE_VERSION,
        "algorithm_id": ALGORITHM_ID,
        "key_id": pair.key_id,
        "document_sha256": sha256_hex(raw),
        "signature": b64url_encode(pair.sign(REPORT_DOMAIN + raw)),
    }
    target = Path(out_path) if out_path is not None else signature_path_for(source)
    _atomic_write(
        target, json.dumps(header, sort_keys=True).encode() + b"\n", mode=0o644
    )
    return target


def verify_document(
    document_path: os.PathLike | str,
    signature_path: os.PathLike | str | None = None,
    *,
    public_key: bytes,
) -> dict[str, Any]:
    """Verify a detached Ed25519 signature with public material only.

    Fail closed: a missing or malformed signature document, a digest mismatch,
    a key id that does not match the key, or a signature that does not verify
    all raise :class:`ReportSignatureError`.
    """
    _, Ed25519PublicKey = _provider()
    source = Path(document_path)
    header = Path(signature_path) if signature_path else signature_path_for(source)
    try:
        document = json.loads(header.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ReportSignatureError(f"signature document is unreadable: {exc}") from exc
    if not isinstance(document, dict) or set(document) != _SIGNATURE_FIELDS:
        raise ReportSignatureError("signature document has the wrong shape")
    if document["version"] != SIGNATURE_VERSION:
        raise ReportSignatureError(f"unsupported signature version {document['version']!r}")
    if document["algorithm_id"] != ALGORITHM_ID:
        raise ReportSignatureError(f"unsupported algorithm {document['algorithm_id']!r}")
    if not isinstance(document["key_id"], str) or document["key_id"] != public_key_id(
        public_key
    ):
        raise ReportSignatureError("signature key id does not match the public key")
    signature = b64url_decode(document["signature"], expected_bytes=SIGNATURE_BYTES)
    try:
        raw = source.read_bytes()
    except OSError as exc:
        raise ReportSignatureError(f"document is unreadable: {exc}") from exc
    if not secrets.compare_digest(sha256_hex(raw), str(document["document_sha256"])):
        raise ReportSignatureError("document does not match the signature digest")
    try:
        Ed25519PublicKey.from_public_bytes(public_key).verify(
            signature, REPORT_DOMAIN + raw
        )
    except Exception as exc:
        raise ReportSignatureError("signature does not verify") from exc
    return dict(document)


def load_public_key(path: os.PathLike | str) -> bytes:
    """Read a public key document and return the raw 32 bytes."""
    target = Path(path)
    try:
        document = json.loads(target.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ReportSignatureError(f"public key is unreadable: {exc}") from exc
    if not isinstance(document, dict) or document.get("algorithm_id") != ALGORITHM_ID:
        raise ReportSignatureError("public key document has the wrong shape")
    if document.get("version") != 1:
        raise ReportSignatureError("unsupported public key document version")
    public_key = b64url_decode(document.get("public_key_b64", ""), expected_bytes=32)
    if document.get("key_id") != public_key_id(public_key):
        raise ReportSignatureError("public key document key id does not match")
    return public_key


class _Ed25519KeyRing:
    """Verifier-side key ring for Ed25519: public keys by key id, plus revocation.

    Mirrors :class:`asl.crypto.mldsa87.PublicKeyRing` in shape so the two
    schemes are interchangeable from the authority's point of view.
    """

    def __init__(self, entries: Iterable[dict[str, Any]] = ()) -> None:
        self._keys: dict[str, bytes] = {}
        self._revoked: set[str] = set()
        for entry in entries:
            self.add(
                b64url_decode(entry["public_key_b64"], expected_bytes=32),
                key_id=entry.get("key_id"),
            )

    def add(self, public_key: bytes, *, key_id: str | None = None) -> str:
        derived = public_key_id(public_key)
        if key_id is not None and key_id != derived:
            raise ReportSignatureError("key id does not match the public key")
        self._keys[derived] = bytes(public_key)
        return derived

    def revoke(self, key_id: str) -> None:
        self._revoked.add(key_id)

    def is_revoked(self, key_id: str) -> bool:
        return key_id in self._revoked

    def key_ids(self) -> frozenset[str]:
        return frozenset(self._keys)

    def get(self, key_id: str) -> bytes | None:
        if key_id in self._revoked:
            return None
        return self._keys.get(key_id)


class Ed25519Scheme:
    """Ed25519 signing scheme implementing :class:`SignatureScheme`.

    Lighter and faster than ML-DSA-87 (64-byte signatures vs 4,627 bytes), but
    not post-quantum. Configure this when signature size or verification speed
    is a constraint and post-quantum security is not required. The algorithm
    registry still rejects a scheme mixed with shared keys, and a verify-only
    scheme cannot mint.

    Domain separation: an Ed25519 token signature is never replayed as an
    audit-checkpoint or attestation signature, and vice versa.
    """

    algorithm_id = ALGORITHM_ID
    name = "Ed25519"

    #: Domain separation tags, one per signature context.
    TOKEN_DOMAIN = b"ASL-TOKEN\x00" + ALGORITHM_ID.encode() + b"\x00"
    CHECKPOINT_DOMAIN = b"ASL-AUDIT-CHECKPOINT\x00" + ALGORITHM_ID.encode() + b"\x00"
    ATTESTATION_DOMAIN = b"ASL-ATTESTATION\x00" + ALGORITHM_ID.encode() + b"\x00"

    def __init__(
        self,
        keypair: Ed25519KeyPair | None = None,
        *,
        keyring: _Ed25519KeyRing | None = None,
    ) -> None:
        self._keypair = keypair
        self._ring = _Ed25519KeyRing() if keyring is None else keyring
        if keypair is not None:
            self._ring.trust(keypair.public_key)

    def __repr__(self) -> str:  # pragma: no cover - secrecy matters
        return f"<Ed25519Scheme signing={'yes' if self._keypair else 'no'} keys={len(self._ring.key_ids())}>"

    @property
    def key_id(self) -> str:
        """The signing key id. A verify-only scheme has none and must not mint."""
        if self._keypair is None:
            raise ReportSignatureError("this scheme has no signing key (verification only)")
        return self._keypair.key_id

    @property
    def can_sign(self) -> bool:
        return self._keypair is not None

    def key_ids(self) -> frozenset[str]:
        return self._ring.key_ids()

    def trust(self, public_key: bytes, *, key_id: str | None = None) -> str:
        return self._ring.add(public_key, key_id=key_id)

    def revoke(self, key_id: str) -> None:
        self._ring.revoke(key_id)

    def sign_domain(self, domain: bytes, body: bytes) -> str:
        """Sign ``domain || body`` under the token domain, returning base64url."""
        from asl.core.tokens import TokenError

        Ed25519PrivateKey, _ = _provider()
        if self._keypair is None:
            raise TokenError("no signing key available: refusing to mint")
        try:
            raw = self._keypair.sign(domain + body)
        except ReportSignatureError as exc:
            raise TokenError(str(exc)) from None
        return b64url_encode(raw)

    def sign(self, body: bytes) -> str:
        """Sign the canonical token payload under the token domain."""
        return self.sign_domain(self.TOKEN_DOMAIN, body)

    def verify_domain(
        self, domain: bytes, body: bytes, signature: str, key_id: str
    ) -> bool:
        """Verify one signature under ``key_id``. Never raises, never guesses."""
        public_key = self._ring.get(key_id)
        if public_key is None:
            return False
        try:
            raw = b64url_decode(signature, expected_bytes=SIGNATURE_BYTES)
        except ReportSignatureError:
            return False
        _, Ed25519PublicKey = _provider()
        try:
            Ed25519PublicKey.from_public_bytes(public_key).verify(
                raw, domain + body
            )
            return True
        except Exception:
            return False

    def verify(self, body: bytes, signature: str, key_id: str) -> bool:
        """Verify one token signature under the token domain."""
        return self.verify_domain(self.TOKEN_DOMAIN, body, signature, key_id)



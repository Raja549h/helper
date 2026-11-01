"""ML-DSA-87 (NIST FIPS 204) signatures for capability tokens and evidence.

Why this lives outside ``src/asl/core/``: FIPS 204 is not in the Python standard
library, and the trusted core is standard-library only. The core keeps the
policy that matters -- binding an agent/run/action/args hash, time, revocation
and single use -- and takes a *scheme* object for the signature primitive. This
module is that object.

Non-repudiation, honestly: an ML-DSA-87 signature proves which private key
signed a payload, and a verifier needs nothing but the matching public key. That
is the cryptographic half of a non-repudiation claim. The other half is key
custody and a published public-key registry, which are operational. The provider
is the Rust/OpenSSL implementation in ``cryptography``; it is not a FIPS
validated module and this project does not claim a certificate for it.
"""

from __future__ import annotations

import base64
import binascii
import contextlib
import hashlib
import json
import os
import stat
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable

from asl.core.canonical import CanonicalizationError, canonical_bytes, parse_json_strict

ALGORITHM_ID = "ML-DSA-87"
SCHEME_NAME = "ML-DSA-87 (FIPS 204)"
#: FIPS 204 sizes for the ML-DSA-87 parameter set.
SIGNATURE_BYTES = 4627
PUBLIC_KEY_BYTES = 2592
PRIVATE_SEED_BYTES = 32
#: Unpadded base64url length of one signature (the wire form the core accepts):
#: 4 characters per 3 bytes, minus the padding the encoder strips (6170).
SIGNATURE_CHARS = (SIGNATURE_BYTES * 4 + 2) // 3

#: Domain separation. A signature over a token payload can never be replayed as
#: an audit-checkpoint or attestation signature, and vice versa.
TOKEN_DOMAIN = b"ASL-TOKEN\x00" + ALGORITHM_ID.encode() + b"\x00"
CHECKPOINT_DOMAIN = b"ASL-AUDIT-CHECKPOINT\x00" + ALGORITHM_ID.encode() + b"\x00"
ATTESTATION_DOMAIN = b"ASL-ATTESTATION\x00" + ALGORITHM_ID.encode() + b"\x00"

PRIVATE_KEY_ENV = "ASL_TOKEN_SIGNING_KEY_PATH"
PUBLIC_KEYRING_ENV = "ASL_TOKEN_PUBLIC_KEYRING_PATH"
KEY_FILENAME = "core_token_mldsa87.key"
PUBLIC_KEYRING_FILENAME = "core_token_mldsa87.pub.json"


class PQCDependencyError(RuntimeError):
    """The ML-DSA provider is not installed. The caller must deny, not fall back."""


class PQCKeyError(ValueError):
    """Key material is malformed, missing, or has unsafe permissions."""


class PQCVerificationError(ValueError):
    """A signature or document did not verify. Fail closed."""


def _provider():
    """Import the provider lazily so the rest of ASL works without it."""
    try:
        from cryptography.hazmat.primitives.asymmetric import mldsa
    except Exception as exc:  # pragma: no cover - exercised by the fail-closed test
        raise PQCDependencyError(
            "ML-DSA-87 needs the 'cryptography' package (pip install '.[pqc]'); "
            "refusing to fall back to a shared secret"
        ) from exc
    return mldsa


def b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def b64url_decode(text: str, *, expected_bytes: int | None = None) -> bytes:
    """Strict, unpadded base64url decode. Anything odd raises."""
    if not isinstance(text, str) or not text:
        raise PQCKeyError("encoded value must be a non-empty string")
    if any(ch not in _B64URL for ch in text):
        raise PQCKeyError("encoded value is not base64url")
    try:
        raw = base64.b64decode(text + "=" * (-len(text) % 4), altchars=b"-_", validate=True)
    except (binascii.Error, ValueError) as exc:
        raise PQCKeyError(f"encoded value is not decodable: {exc}") from exc
    if expected_bytes is not None and len(raw) != expected_bytes:
        raise PQCKeyError(f"expected {expected_bytes} bytes, decoded {len(raw)}")
    # Canonical encoding only. An unpadded base64url string has spare low bits
    # in its final character, and a decoder ignores them: without this check,
    # several distinct strings decode to the same signature, which is
    # signature malleability and would let a byte-level tamper pass as valid.
    if b64url_encode(raw) != text:
        raise PQCKeyError("encoded value is not canonical base64url")
    return raw


_B64URL = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_")


def public_key_id(public_key: bytes) -> str:
    """Stable non-secret key id: SHA-256 of the public key, first 16 hex chars.

    Matches the core's ``key_id`` convention so token and audit rows keep one
    identifier space.
    """
    if not isinstance(public_key, (bytes, bytearray)) or len(public_key) != PUBLIC_KEY_BYTES:
        raise PQCKeyError(f"a public key is exactly {PUBLIC_KEY_BYTES} bytes")
    import hashlib as _hashlib

    return _hashlib.sha256(bytes(public_key)).hexdigest()[:16]


def _atomic_write(path: Path, blob: bytes, *, mode: int = 0o600) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(dir=str(path.parent), prefix=".asl-pqc-")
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


def write_atomic(path: os.PathLike | str, blob: bytes, *, mode: int = 0o600) -> Path:
    """Atomically replace ``path`` with ``blob``: temp file, fsync, rename."""
    target = Path(path)
    _atomic_write(target, blob, mode=mode)
    return target


def _reject_unsafe_permissions(path: Path) -> None:
    """A private key readable by group/other is refused on POSIX."""
    if os.name == "nt":
        return
    try:
        mode = stat.S_IMODE(path.stat().st_mode)
    except OSError as exc:
        raise PQCKeyError(f"cannot stat key file: {exc}") from exc
    if mode & 0o077:
        raise PQCKeyError(
            f"private key is readable beyond its owner (mode {oct(mode)}); chmod 600 it"
        )


@dataclass(frozen=True)
class MLDSA87KeyPair:
    """One ML-DSA-87 signing key: a 32-byte seed plus its public key.

    The seed is the private key (FIPS 204 carries the expanded key as a seed).
    ``repr`` never shows it.
    """

    seed: bytes
    public_key: bytes

    def __post_init__(self) -> None:
        if len(self.seed) != PRIVATE_SEED_BYTES:
            raise PQCKeyError(f"private seed must be {PRIVATE_SEED_BYTES} bytes")
        if len(self.public_key) != PUBLIC_KEY_BYTES:
            raise PQCKeyError(f"public key must be {PUBLIC_KEY_BYTES} bytes")

    def __repr__(self) -> str:  # pragma: no cover - secrecy matters
        return f"<MLDSA87KeyPair key_id={self.key_id} seed=REDACTED>"

    @property
    def key_id(self) -> str:
        return public_key_id(self.public_key)

    @classmethod
    def generate(cls) -> MLDSA87KeyPair:
        mldsa = _provider()
        key = mldsa.MLDSA87PrivateKey.generate()
        return cls(key.private_bytes_raw(), key.public_key().public_bytes_raw())

    @classmethod
    def from_seed(cls, seed: bytes, public_key: bytes | None = None) -> MLDSA87KeyPair:
        """Rebuild the key from its seed; derive the public key when absent."""
        if len(seed) != PRIVATE_SEED_BYTES:
            raise PQCKeyError(f"private seed must be {PRIVATE_SEED_BYTES} bytes")
        mldsa = _provider()
        key = mldsa.MLDSA87PrivateKey.from_seed_bytes(seed)
        derived = key.public_key().public_bytes_raw()
        if public_key is not None and bytes(public_key) != derived:
            raise PQCKeyError("public key does not match the private seed")
        return cls(bytes(seed), derived)

    def sign_message(self, domain: bytes, message: bytes) -> bytes:
        """Sign ``domain || message``. The domain is part of the signed bytes."""
        mldsa = _provider()
        key = mldsa.MLDSA87PrivateKey.from_seed_bytes(self.seed)
        return key.sign(domain + message)

    def public_document(self, *, role: str = "token-signing") -> dict[str, Any]:
        return {
            "key_id": self.key_id,
            "public_key_b64": b64url_encode(self.public_key),
            "algorithm_id": ALGORITHM_ID,
            "role": role,
        }

    def private_document(self) -> dict[str, Any]:
        return {
            "version": 1,
            "algorithm_id": ALGORITHM_ID,
            "seed_b64": b64url_encode(self.seed),
            "public_key_b64": b64url_encode(self.public_key),
            "key_id": self.key_id,
        }

    def save_private(self, path: os.PathLike | str) -> Path:
        """Write the private key atomically, mode 0600. Never inside the repo."""
        target = Path(path)
        blob = canonical_bytes(self.private_document()) + b"\n"
        _atomic_write(target, blob, mode=0o600)
        return target

    @classmethod
    def load_private(cls, path: os.PathLike | str) -> MLDSA87KeyPair:
        target = Path(path)
        _reject_unsafe_permissions(target)
        try:
            doc = parse_json_strict(target.read_text(encoding="utf-8"))
        except (OSError, CanonicalizationError, ValueError) as exc:
            raise PQCKeyError(f"private key is unreadable: {exc}") from exc
        required = {"version", "algorithm_id", "seed_b64", "public_key_b64", "key_id"}
        if not isinstance(doc, dict) or set(doc) != required:
            raise PQCKeyError("private key document has the wrong shape")
        if doc["version"] != 1 or doc["algorithm_id"] != ALGORITHM_ID:
            raise PQCKeyError("unsupported private key version or algorithm")
        seed = b64url_decode(doc["seed_b64"], expected_bytes=PRIVATE_SEED_BYTES)
        public = b64url_decode(doc["public_key_b64"], expected_bytes=PUBLIC_KEY_BYTES)
        pair = cls.from_seed(seed, public)
        if doc["key_id"] != pair.key_id:
            raise PQCKeyError("private key document key id does not match its public key")
        return pair


class PublicKeyRing:
    """The verifiers' side: public keys by key id, plus a revocation set.

    A verifier holds no secret. An unknown key id or a revoked one is a denial,
    never a search through the ring.
    """

    def __init__(self, entries: Iterable[dict[str, Any]] = ()) -> None:
        self._keys: dict[str, bytes] = {}
        self._revoked: set[str] = set()
        for entry in entries:
            self.add(
                b64url_decode(entry["public_key_b64"], expected_bytes=PUBLIC_KEY_BYTES),
                key_id=entry.get("key_id"),
            )

    def __repr__(self) -> str:  # pragma: no cover - secrecy matters
        return f"<PublicKeyRing keys={len(self._keys)} revoked={len(self._revoked)}>"

    def add(self, public_key: bytes, *, key_id: str | None = None) -> str:
        derived = public_key_id(public_key)
        if key_id is not None and key_id != derived:
            raise PQCKeyError("key id does not match the public key")
        self._keys[derived] = bytes(public_key)
        return derived

    def trust(self, keypair: MLDSA87KeyPair) -> str:
        return self.add(keypair.public_key)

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

    def entries(self) -> list[dict[str, Any]]:
        return [
            {
                "key_id": kid,
                "public_key_b64": b64url_encode(pub),
                "algorithm_id": ALGORITHM_ID,
                "revoked": kid in self._revoked,
            }
            for kid, pub in sorted(self._keys.items())
        ]

    def save(self, path: os.PathLike | str) -> Path:
        """Write the public registry. It is public: mode 0644 is intended."""
        target = Path(path)
        doc = {
            "version": 1,
            "algorithm_id": ALGORITHM_ID,
            "keys": self.entries(),
        }
        _atomic_write(target, canonical_bytes(doc) + b"\n", mode=0o644)
        return target

    @classmethod
    def load(cls, path: os.PathLike | str) -> PublicKeyRing:
        target = Path(path)
        try:
            doc = parse_json_strict(target.read_text(encoding="utf-8"))
        except (OSError, CanonicalizationError, ValueError) as exc:
            raise PQCKeyError(f"public key registry is unreadable: {exc}") from exc
        if not isinstance(doc, dict) or set(doc) != {"version", "algorithm_id", "keys"}:
            raise PQCKeyError("public key registry has the wrong shape")
        if doc["version"] != 1 or doc["algorithm_id"] != ALGORITHM_ID:
            raise PQCKeyError("unsupported public key registry version or algorithm")
        ring = cls()
        for entry in doc["keys"]:
            if not isinstance(entry, dict):
                raise PQCKeyError("public key entry must be an object")
            kid = ring.add(
                b64url_decode(entry.get("public_key_b64", ""), expected_bytes=PUBLIC_KEY_BYTES),
                key_id=entry.get("key_id"),
            )
            if entry.get("revoked") is True:
                ring.revoke(kid)
        return ring


def verify_message(
    public_key: bytes,
    domain: bytes,
    message: bytes,
    signature: bytes,
) -> bool:
    """True only when ``signature`` verifies. Any provider fault is a denial."""
    if not isinstance(signature, (bytes, bytearray)) or len(signature) != SIGNATURE_BYTES:
        return False
    mldsa = _provider()
    try:
        key = mldsa.MLDSA87PublicKey.from_public_bytes(public_key)
        key.verify(bytes(signature), domain + message)
    except Exception:
        return False
    return True


class MLDSA87Scheme:
    """The object ``TokenAuthority`` injects: sign with the key, verify with keys.

    Implements :class:`asl.crypto.SignatureScheme`, so any scheme conforming to
    that protocol (for example :class:`asl.crypto.ed25519.Ed25519Scheme`) can be
    swapped in without touching the core. ML-DSA-87 (NIST FIPS 204) remains the
    default for post-quantum audit trails; Ed25519 is available when signature
    size (~64 bytes vs ~4,627 bytes) or verification speed is a constraint.

    ``key_ids()`` drives :meth:`TokenAuthority.active_key_ids`; ``verify`` takes
    only public material, so a verifier process needs no shared secret.
    """

    algorithm_id = ALGORITHM_ID
    name = SCHEME_NAME

    def __init__(
        self,
        keypair: MLDSA87KeyPair | None = None,
        *,
        keyring: PublicKeyRing | None = None,
    ) -> None:
        self._keypair = keypair
        self._ring = PublicKeyRing() if keyring is None else keyring
        if keypair is not None:
            self._ring.trust(keypair)

    def __repr__(self) -> str:  # pragma: no cover - secrecy matters
        return f"<MLDSA87Scheme signing={'yes' if self._keypair else 'no'} keys={len(self._ring.key_ids())}>"

    @property
    def key_id(self) -> str:
        """The signing key id. A verify-only scheme has none and must not mint."""
        if self._keypair is None:
            raise PQCKeyError("this scheme has no signing key (verification only)")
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
        """Sign ``domain || body``, returning unpadded base64url.

        The domain is part of the signed bytes, so a token signature cannot be
        replayed as an attestation or checkpoint signature.
        """
        from asl.core.tokens import TokenError

        if self._keypair is None:
            raise TokenError("no signing key available: refusing to mint")
        try:
            return b64url_encode(self._keypair.sign_message(domain, body))
        except PQCDependencyError as exc:
            # A missing provider is a refusal to sign, never a downgrade.
            raise TokenError(str(exc)) from None

    def sign(self, body: bytes) -> str:
        """Sign the canonical token payload under the token domain."""
        return self.sign_domain(TOKEN_DOMAIN, body)

    def verify_domain(
        self, domain: bytes, body: bytes, signature: str, key_id: str
    ) -> bool:
        """Verify one signature under ``key_id``. Never raises, never guesses."""
        public_key = self._ring.get(key_id)
        if public_key is None:
            return False
        try:
            raw = b64url_decode(signature, expected_bytes=SIGNATURE_BYTES)
            return verify_message(public_key, domain, body, raw)
        except Exception:
            # Provider unavailable, malformed encoding, provider error: every
            # one of them is a failed verification, so the caller denies.
            return False

    def verify(self, body: bytes, signature: str, key_id: str) -> bool:
        """Verify one token signature under the token domain."""
        return self.verify_domain(TOKEN_DOMAIN, body, signature, key_id)


def default_state_dir() -> Path:
    """Key material lives beside the core key, outside the repository."""
    from asl.core.tokens import core_state_dir

    return core_state_dir()


def private_key_path() -> Path:
    override = os.environ.get(PRIVATE_KEY_ENV)
    return Path(override) if override else default_state_dir() / KEY_FILENAME


def public_keyring_path() -> Path:
    override = os.environ.get(PUBLIC_KEYRING_ENV)
    return Path(override) if override else default_state_dir() / PUBLIC_KEYRING_FILENAME


def load_or_create_keypair(path: os.PathLike | str | None = None) -> MLDSA87KeyPair:
    """Load the signing key, generating it once, mode 0600, outside the repo."""
    target = Path(path) if path is not None else private_key_path()
    if target.exists():
        return MLDSA87KeyPair.load_private(target)
    pair = MLDSA87KeyPair.generate()
    pair.save_private(target)
    return pair


def load_or_create_public_keyring(
    keypair: MLDSA87KeyPair,
    path: os.PathLike | str | None = None,
) -> PublicKeyRing:
    """Load the public ring and make sure this key is in it."""
    target = Path(path) if path is not None else public_keyring_path()
    ring = PublicKeyRing.load(target) if target.exists() else PublicKeyRing()
    ring.trust(keypair)
    ring.save(target)
    return ring


def build_signing_scheme(
    keypair: MLDSA87KeyPair | None = None,
    *,
    keyring_path: os.PathLike | str | None = None,
) -> MLDSA87Scheme:
    """The authority's scheme: the private key plus every trusted public key."""
    pair = load_or_create_keypair() if keypair is None else keypair
    ring = load_or_create_public_keyring(pair, keyring_path)
    return MLDSA87Scheme(pair, keyring=ring)


def build_verifying_scheme(
    keyring_path: os.PathLike | str | None = None,
) -> MLDSA87Scheme:
    """A verifier's scheme: public keys only, no secret on this host."""
    target = Path(keyring_path) if keyring_path is not None else public_keyring_path()
    return MLDSA87Scheme(None, keyring=PublicKeyRing.load(target))


def sha256_hex(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def load_json_document(path: os.PathLike | str, *, required: Iterable[str]) -> dict:
    """Strictly load a JSON document with an exact field set."""
    try:
        doc = parse_json_strict(Path(path).read_text(encoding="utf-8"))
    except (OSError, CanonicalizationError, ValueError) as exc:
        raise PQCKeyError(f"document is unreadable: {exc}") from exc
    if not isinstance(doc, dict) or set(doc) != set(required):
        raise PQCKeyError("document has the wrong shape")
    return doc


def dump_canonical(doc: dict) -> bytes:
    """Canonical JSON bytes plus newline: the one serialization this project uses."""
    try:
        return canonical_bytes(doc) + b"\n"
    except CanonicalizationError as exc:
        raise PQCKeyError(f"document is not canonicalisable: {exc}") from exc


def json_preview(doc: dict) -> str:
    """Deterministic text for logs and error messages; never includes key material."""
    return json.dumps(doc, sort_keys=True, separators=(",", ":"))[:200]

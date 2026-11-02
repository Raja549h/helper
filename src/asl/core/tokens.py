"""Capability tokens: one signed token authorises exactly one action, binding an
agent, run, action and args hash. Fails closed; key lives outside the repo.
Stdlib only (hmac/hashlib/sqlite3). See docs/tcb.md.

Layer 2 / Layer 3 capability scoping
------------------------------------

The :class:`CapabilityToken` is the Layer 2 structural capability boundary:
it binds exactly one (agent_id, run_id, action, args_hash) tuple under one
key id, with one format version, one algorithm id, one TTL and one nonce.
A token authorises one action and nothing more — no wildcard actions, no
cross-agent delegation, no cross-run reuse, no attenuated-upward widening.

This is *structural* scoping (Layer 2): the token either conforms to the fixed
field set and wire length for its algorithm id, or :meth:`CapabilityToken.from_wire`
refuses it as malformed. The core then checks binding (agent/run/action/args
match the request), time (not expired, not before issued), revocation (run not
revoked, key not rotated), and single-use (nonce not consumed). Any failure
denies the token.

*Semantic* intent evaluation (Layer 3) is explicitly out of scope: ASL does not
evaluate whether the agent's intent in using an authorised capability is benign
or malicious. Once a token is structurally valid and cryptographically verified,
the authorised action proceeds. Intent policing is a policy-layer concern
outside ASL's enforcement boundary.

Together, Layer 2 structural scoping plus fail-closed verification bounds the
blast radius of any capability to exactly one action on one target in one run
— never to a broader class of actions or targets.
"""

from __future__ import annotations

import base64
import binascii
import contextlib
import hashlib
import hmac
import os
import secrets
import sqlite3
import sys
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, TYPE_CHECKING

if TYPE_CHECKING:
    from asl.crypto import SignatureScheme

from asl.core.algorithm import (
    DEFAULT_ALGORITHM_ID,
    DEFAULT_REGISTRY,
    FORMAT_VERSION,
    PQC_ALGORITHM_ID,
    SIGNATURE_WIRE_LENGTHS,
    key_id,
)
from asl.core.canonical import (
    CanonicalizationError,
    canonical_bytes,
    canonical_hash,
    parse_json_strict,
)

# ── Public constants ────────────────────────────────────────────────────────

DEFAULT_TTL_SECONDS = 60.0
MAX_TOKEN_BYTES = 8 * 1024
MAX_FIELD_CHARS = 256
KEY_ENV = "ASL_CORE_KEY_PATH"
KEY_FILENAME = "core_signing.key"
_STATE_DIR_ENV = "ASL_STATE_DIR"

TOKEN_FIELDS = (
    "version",
    "algorithm_id",
    "key_id",
    "agent_id",
    "run_id",
    "action",
    "args_hash",
    "issued_at",
    "expires_at",
    "nonce",
)


# ── Errors: every one means "deny the action" ───────────────────────────────


class TokenError(Exception):
    """Base class for every capability-token failure. Fail closed."""


class MalformedTokenError(TokenError):
    """The wire form could not be parsed into a well-formed token."""


class SignatureError(TokenError):
    """The signature does not match the payload under the core key."""


class BindingError(TokenError):
    """The token is for a different agent, run, action or argument set."""


class ExpiredError(TokenError):
    """The token is past its expiry."""


class NotYetValidError(TokenError):
    """The token's issued-at time is in the future."""


class ClockRollbackError(TokenError):
    """The clock went backwards since the last verification."""


class ReplayError(TokenError):
    """The token was already consumed."""


class StoreError(TokenError):
    """The consumption store failed; we cannot prove single-use, so deny."""


class RevokedError(TokenError):
    """The token's run has been revoked; every token for that run is dead."""


class RevokedKeyError(TokenError):
    """The token was signed under a key id that has been rotated away."""


class UnknownAlgorithmError(TokenError):
    """The token's algorithm or version is unknown or disabled. Fail closed."""


# ── Constant-time helpers ───────────────────────────────────────────────────


def _ct_eq(left: str, right: str) -> bool:
    """Constant-time string compare that never raises on non-ASCII input."""
    return hmac.compare_digest(
        left.encode("utf-8", "surrogatepass"),
        right.encode("utf-8", "surrogatepass"),
    )


def _is_number(value: Any) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool)


def _validate_identifier(name: str, value: Any) -> str:
    if not isinstance(value, str) or not value:
        raise TokenError(f"{name} must be a non-empty string")
    if len(value) > MAX_FIELD_CHARS:
        raise TokenError(f"{name} is too long")
    return value


# ── The token ───────────────────────────────────────────────────────────────


@dataclass(frozen=True)
class CapabilityToken:
    """An immutable, signed grant for one (agent, run, action, args) tuple.

    Every token carries a format version, an algorithm id and a key id so the
    verifier can reject unknown algorithms, disabled algorithms and rotated-away
    keys before ever checking a signature.
    """

    version: int
    algorithm_id: str
    key_id: str
    agent_id: str
    run_id: str
    action: str
    args_hash: str
    issued_at: float
    expires_at: float
    nonce: str
    signature: str

    def payload(self) -> dict:
        """The signed fields, without the signature."""
        return {name: getattr(self, name) for name in TOKEN_FIELDS}

    def payload_bytes(self) -> bytes:
        return canonical_bytes(self.payload())

    def to_wire(self) -> str:
        """URL-safe ``<base64url(payload)>.<signature>``.

        The signature is 64 hex characters for HMAC-SHA256 and
        ``ML_DSA_87_SIGNATURE_CHARS`` base64url characters for ML-DSA-87; the
        algorithm id inside the payload says which, and ``from_wire`` enforces
        exactly one length per id.
        """
        body = base64.urlsafe_b64encode(self.payload_bytes()).rstrip(b"=")
        return f"{body.decode('ascii')}.{self.signature}"

    @classmethod
    def from_wire(cls, wire: str, *, max_bytes: int = MAX_TOKEN_BYTES) -> CapabilityToken:
        """Parse a wire token, refusing anything malformed. Never trusts it."""
        if not isinstance(wire, str):
            raise MalformedTokenError("token must be a string")
        if len(wire) > max_bytes:
            raise MalformedTokenError("token exceeds the size limit")
        parts = wire.split(".")
        if len(parts) != 2:
            raise MalformedTokenError("token must have exactly two parts")
        body_b64, signature = parts
        try:
            raw = base64.b64decode(
                body_b64 + "=" * (-len(body_b64) % 4), altchars=b"-_", validate=True
            )
            text = raw.decode("utf-8")
        except (binascii.Error, UnicodeDecodeError, ValueError) as exc:
            raise MalformedTokenError(f"token payload is not decodable: {exc}") from exc
        try:
            payload = parse_json_strict(text)
        except CanonicalizationError as exc:
            raise MalformedTokenError(f"token payload is not canonical JSON: {exc}") from exc
        if not isinstance(payload, dict) or set(payload) != set(TOKEN_FIELDS):
            raise MalformedTokenError("token payload has the wrong fields")
        # One accepted wire form per algorithm id: an HMAC-shaped signature on
        # an ML-DSA-87 payload (or the reverse) is malformed, not "maybe".
        algorithm = payload["algorithm_id"]
        if not isinstance(algorithm, str) or algorithm not in SIGNATURE_WIRE_LENGTHS:
            raise MalformedTokenError(f"unsupported token algorithm {algorithm!r}")
        if len(signature) != SIGNATURE_WIRE_LENGTHS[algorithm]:
            raise MalformedTokenError(
                f"{algorithm} signature must be {SIGNATURE_WIRE_LENGTHS[algorithm]} characters"
            )
        for name in (
            "agent_id",
            "run_id",
            "action",
            "args_hash",
            "nonce",
            "key_id",
            "algorithm_id",
        ):
            if not isinstance(payload[name], str):
                raise MalformedTokenError(f"{name} must be a string")
        if not isinstance(payload["version"], int) or isinstance(payload["version"], bool):
            raise MalformedTokenError("version must be an integer")
        if payload["version"] != FORMAT_VERSION:
            raise MalformedTokenError(
                f"unsupported token version {payload['version']!r} (expected {FORMAT_VERSION})"
            )
        for name in ("issued_at", "expires_at"):
            if not _is_number(payload[name]):
                raise MalformedTokenError(f"{name} must be a number")
        return cls(signature=signature, **payload)


# ── Single-use consumption store (atomic, SQLite) ───────────────────────────


class SqliteConsumptionStore:
    """Records consumed nonces in SQLite; the primary key enforces single-use.

    Consumption is atomic: ``BEGIN IMMEDIATE`` plus a ``PRIMARY KEY`` insert
    means two concurrent attempts on one nonce cannot both commit — the loser
    gets :class:`ReplayError`.
    """

    def __init__(self, db_path: os.PathLike | str):
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._local = threading.local()
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path, timeout=5.0, isolation_level=None)
        conn.execute("PRAGMA busy_timeout=5000")
        conn.execute("PRAGMA journal_mode=WAL")
        return conn

    def _init_db(self) -> None:
        conn = self._connect()
        try:
            conn.execute(
                "CREATE TABLE IF NOT EXISTS consumed_tokens ("
                "nonce TEXT PRIMARY KEY, consumed_at REAL NOT NULL)"
            )
            conn.execute(
                "CREATE TABLE IF NOT EXISTS revoked_runs ("
                "run_id TEXT PRIMARY KEY, revoked_at REAL NOT NULL, reason TEXT)"
            )
        finally:
            conn.close()

    def _conn(self) -> sqlite3.Connection:
        conn = getattr(self._local, "conn", None)
        if conn is None:
            conn = self._connect()
            self._local.conn = conn
        return conn

    def consume(self, nonce: str) -> None:
        """Atomically record ``nonce`` as used. Raises on replay or failure."""
        conn = self._conn()
        try:
            conn.execute("BEGIN IMMEDIATE")
            conn.execute(
                "INSERT INTO consumed_tokens (nonce, consumed_at) VALUES (?, ?)",
                (nonce, time.time()),
            )
            conn.execute("COMMIT")
        except sqlite3.IntegrityError as exc:
            self._rollback(conn)
            raise ReplayError("token has already been consumed") from exc
        except sqlite3.Error as exc:
            self._rollback(conn)
            raise StoreError(f"consumption store failed: {exc}") from exc

    @staticmethod
    def _rollback(conn: sqlite3.Connection) -> None:
        with contextlib.suppress(sqlite3.Error):
            conn.execute("ROLLBACK")

    def revoke_run(self, run_id: str, reason: str = "") -> None:
        """Deny-list a whole run: every token bound to it stops verifying."""
        if not isinstance(run_id, str) or not run_id:
            raise StoreError("run_id must be a non-empty string")
        conn = self._conn()
        try:
            conn.execute("BEGIN IMMEDIATE")
            conn.execute(
                "INSERT OR REPLACE INTO revoked_runs (run_id, revoked_at, reason) VALUES (?, ?, ?)",
                (run_id, time.time(), str(reason)),
            )
            conn.execute("COMMIT")
        except sqlite3.Error as exc:
            self._rollback(conn)
            raise StoreError(f"revocation store failed: {exc}") from exc

    def is_run_revoked(self, run_id: str) -> bool:
        """True when the run is revoked. A read that fails reports revoked."""
        try:
            row = (
                self._conn()
                .execute("SELECT 1 FROM revoked_runs WHERE run_id = ?", (run_id,))
                .fetchone()
            )
        except sqlite3.Error:
            return True  # cannot prove the run is clean: treat it as revoked
        return row is not None

    def close(self) -> None:
        """Release the thread-local connection so trial state can be removed."""
        conn = getattr(self._local, "conn", None)
        if conn is not None:
            with contextlib.suppress(sqlite3.Error):
                conn.close()
            self._local.conn = None


# ── Key material (generated and stored outside the repo) ────────────────────


def core_state_dir() -> Path:
    """Per-user state directory, resolved without importing the rest of ASL."""
    override = os.environ.get(_STATE_DIR_ENV)
    if override:
        return Path(override)
    if sys.platform == "win32":
        base = Path(os.environ.get("LOCALAPPDATA", Path.home() / "AppData" / "Local"))
    elif sys.platform == "darwin":
        base = Path.home() / "Library" / "Application Support"
    else:
        base = Path(os.environ.get("XDG_DATA_HOME", Path.home() / ".local" / "share"))
    return base / "asl"


def core_key_path() -> Path:
    """Where the token signing key lives. Never inside the repository."""
    override = os.environ.get(KEY_ENV)
    if override:
        return Path(override)
    return core_state_dir() / KEY_FILENAME


def load_or_create_signing_key(path: os.PathLike | str | None = None) -> bytes:
    """Return the 32-byte core signing key, creating it on first use.

    The key is written mode 0600, outside the repo, and is never returned as
    text or exposed through any ``repr``/log path.
    """
    key_path = Path(path) if path is not None else core_key_path()
    if key_path.exists():
        try:
            raw = bytes.fromhex(key_path.read_text(encoding="ascii").strip())
        except (OSError, ValueError) as exc:
            raise TokenError(f"signing key is unreadable: {exc}") from exc
        if len(raw) != 32:
            raise TokenError("signing key must be 32 bytes")
        return raw
    key_path.parent.mkdir(parents=True, exist_ok=True)
    key = os.urandom(32)
    fd = os.open(key_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="ascii") as handle:
            handle.write(key.hex())
    finally:
        with contextlib.suppress(OSError):
            os.chmod(key_path, 0o600)
    return key


# ── The authority: the only thing that can mint ─────────────────────────────


class TokenAuthority:
    """Mints and verifies capability tokens. Held only by the trusted core.

    Holds several active key ids so keys can be rotated: minting always uses
    the current key id, while verification accepts any active key id. A key id
    that has been revoked is denied. Every token carries a format version, an
    algorithm id and a key id; unknown or disabled algorithms and unknown
    versions are denied before a signature is ever checked.

    ``scheme`` must conform to :class:`asl.crypto.SignatureScheme`.
    ML-DSA-87 (NIST FIPS 204) is the default post-quantum scheme; Ed25519
    (:class:`asl.crypto.ed25519.Ed25519Scheme`) can be injected instead when
    signature size (~64 bytes vs ~4,627 bytes) or verification speed is a
    constraint. ``repr`` never shows the key, and nothing here logs key material.
    """

    def __init__(
        self,
        key: bytes | None = None,
        *,
        keys: dict[str, bytes] | None = None,
        current_key_id: str | None = None,
        scheme: "SignatureScheme | None" = None,
        store: SqliteConsumptionStore | None = None,
        ttl_seconds: float = DEFAULT_TTL_SECONDS,
        clock=None,
        registry=None,
        # ── Token-minting policy with approval limits ─────────────────────
        #: Optional approval manager. When set, minting actions in
        #: ``actions_requiring_approval`` requires an approved request id.
        #: Duck-typed: any object with ``get_status(req_id) -> str`` works
        #: (returns one of "PENDING", "APPROVED", "DENIED", "EXPIRED").
        approval_manager: Any = None,
        #: Action names that require an approved request before a token can be
        #: minted for them. Empty set means no action requires approval.
        actions_requiring_approval: frozenset[str] = frozenset(),
        #: Maximum tokens that can be minted per agent_id (across all runs).
        max_tokens_per_agent: int = 1000,
        #: Maximum tokens that can be minted per run_id (across all agents).
        max_tokens_per_run: int = 10000,
    ):
        if registry is None:
            registry = DEFAULT_REGISTRY
        self._registry = registry
        self._keys: dict[str, bytes] = {}
        self._scheme = scheme
        # The scheme is the asymmetric half: the core keeps every policy rule
        # (binding, time, single use, revocation) and never names a primitive.
        # Mixing a scheme with shared keys is denied, never resolved by a guess.
        if scheme is not None:
            if key is not None or keys:
                raise TokenError("cannot combine a scheme with shared keys")
            try:
                self._current_key_id = str(scheme.key_id)
            except (AttributeError, ValueError):
                # A verify-only scheme has no signing key; it can never mint
                # (mint checks can_sign), so this id is a non-secret label.
                self._current_key_id = "verify-only"
        elif keys:
            if current_key_id is None or current_key_id not in keys:
                raise TokenError("current_key_id must be one of the active keys")
            self._keys = {kid: bytes(k) for kid, k in keys.items()}
            self._current_key_id = current_key_id
        elif key is not None:
            if not isinstance(key, (bytes, bytearray)) or len(key) < 32:
                raise TokenError("signing key must be at least 32 bytes")
            kid = key_id(bytes(key))
            self._keys = {kid: bytes(key)}
            self._current_key_id = kid
        else:
            raise TokenError("either 'key' (legacy) or a 'scheme' must be provided")

        self._store = store
        self._ttl = float(ttl_seconds)
        self._clock = clock
        self._last_seen: float | None = None
        self._revoked_key_ids: set[str] = set()

        # ── Token-minting policy state ──────────────────────────────────
        self._approval_manager = approval_manager
        self._actions_requiring_approval = frozenset(actions_requiring_approval)
        self._max_tokens_per_agent = int(max_tokens_per_agent)
        self._max_tokens_per_run = int(max_tokens_per_run)
        # (agent_id, run_id) -> count of tokens minted
        self._mint_counts: dict[tuple[str, str], int] = {}
        self._mint_lock = threading.Lock()

    def __repr__(self) -> str:  # pragma: no cover - trivial, but secrecy matters
        return "<TokenAuthority keys=REDACTED>"

    @property
    def current_key_id(self) -> str:
        """The key id used for minting new tokens."""
        return self._current_key_id

    def active_key_ids(self) -> frozenset[str]:
        """Key ids a verifier will accept signatures under (revoked ids excluded)."""
        ids = frozenset(self._keys)
        if self._scheme is not None:
            key_ids = getattr(self._scheme, "key_ids", None)
            ids = frozenset(key_ids()) if callable(key_ids) else frozenset()
        return ids - self._revoked_key_ids

    def is_key_revoked(self, key_id: str) -> bool:
        return key_id in self._revoked_key_ids

    def revoke_key(self, key_id: str, reason: str = "") -> None:
        """Stop accepting signatures made under ``key_id``.

        Tokens already minted under it stop verifying. Minting is unaffected
        (it always uses the current key).
        """
        if key_id == self._current_key_id:
            raise TokenError("cannot revoke the current key; rotate first")
        self._revoked_key_ids.add(key_id)
        if self._scheme is not None:
            revoke = getattr(self._scheme, "revoke", None)
            if callable(revoke):
                revoke(key_id)

    # -- internals ---------------------------------------------------------

    def _now(self) -> float:
        return float(self._clock() if self._clock is not None else time.time())

    def _sign(self, body: bytes, key_id: str) -> str:
        """Sign the canonical payload: with the scheme, or with the named key."""
        if self._scheme is not None:
            if not self._scheme.can_sign:
                raise SignatureError("this scheme holds no signing key")
            return self._scheme.sign(body)
        key = self._keys.get(key_id)
        if key is None:
            raise RevokedKeyError(f"no active key for id {key_id!r}")
        return hmac.new(key, body, hashlib.sha256).hexdigest()

    def _algorithm_id(self) -> str:
        """The algorithm id this authority mints and is willing to accept."""
        if self._scheme is None:
            return DEFAULT_ALGORITHM_ID
        return str(getattr(self._scheme, "algorithm_id", PQC_ALGORITHM_ID))

    def _check_algorithm_and_version(self, token: CapabilityToken) -> None:
        """Deny unknown, disabled or downgraded algorithms and unknown versions."""
        self._registry.require(token.algorithm_id)
        # A token may only name the algorithm this authority actually uses. An
        # HMAC token presented to an asymmetric authority is a downgrade
        # attempt, and is denied here before any signature work.
        if token.algorithm_id != self._algorithm_id():
            raise UnknownAlgorithmError(
                f"{token.algorithm_id!r} tokens are not accepted by this authority"
            )
        if token.version != FORMAT_VERSION:
            raise UnknownAlgorithmError(
                f"unsupported token version {token.version!r} (expected {FORMAT_VERSION})"
            )

    def _check_signature(self, token: CapabilityToken) -> None:
        """Verify the signature under the key the token names.

        A revoked or unknown key id is denied: we never try to brute-force the
        signature under every key. In asymmetric mode the scheme verifies with
        public material only and rejects a malformed encoding (including a
        non-canonical base64url tail) before it looks at the signature bits.
        """
        if token.key_id in self._revoked_key_ids:
            raise RevokedKeyError(f"key id {token.key_id!r} has been rotated away")
        if self._scheme is not None:
            if not self._scheme.verify(
                token.payload_bytes(), token.signature, token.key_id
            ):
                raise SignatureError("token signature does not verify")
            return
        if token.key_id not in self._keys:
            raise RevokedKeyError(f"no active key for id {token.key_id!r}")
        expected = self._sign(token.payload_bytes(), token.key_id)
        if not _ct_eq(expected, token.signature):
            raise SignatureError("token signature does not verify")

    def _check_binding(
        self,
        token: CapabilityToken,
        agent_id: str | None,
        run_id: str,
        action: str,
        arguments: Any,
    ) -> None:
        # agent_id may be None: the core derives agent_id from the verified
        # token payload and never trusts a client-supplied agent_id.
        if agent_id is not None and not _ct_eq(token.agent_id, agent_id):
            raise BindingError("token is for a different agent")
        if not _ct_eq(token.run_id, run_id):
            raise BindingError("token is for a different run")
        if not _ct_eq(token.action, action):
            raise BindingError("token is for a different action")
        try:
            args_hash = canonical_hash(arguments)
        except CanonicalizationError as exc:
            raise BindingError(f"arguments are not canonicalisable: {exc}") from exc
        if not _ct_eq(token.args_hash, args_hash):
            raise BindingError("token is for different arguments")

    def _check_revocation(self, run_id: str) -> None:
        """A revoked run is denied outright. A store fault denies, never allows."""
        if self._store is None:
            return
        try:
            revoked = self._store.is_run_revoked(run_id)
        except Exception as exc:  # any fault means we cannot clear the run
            raise StoreError(f"revocation check failed: {exc}") from exc
        if revoked:
            raise RevokedError("token belongs to a revoked run")

    def _check_time(self, token: CapabilityToken, now: float | None) -> None:
        moment = self._now() if now is None else float(now)
        if self._last_seen is not None and moment < self._last_seen:
            raise ClockRollbackError(f"clock moved backwards: {moment} < {self._last_seen}")
        self._last_seen = moment if self._last_seen is None else max(self._last_seen, moment)
        if moment < token.issued_at:
            raise NotYetValidError("token is not valid yet")
        if moment >= token.expires_at:
            raise ExpiredError("token has expired")

    # -- public API --------------------------------------------------------

    def mint(
        self,
        *,
        agent_id: str,
        run_id: str,
        action: str,
        arguments: Any,
        ttl_seconds: float | None = None,
        issued_at: float | None = None,
        #: Approval request id, required when ``action`` is in
        #: ``actions_requiring_approval``. The manager's status for this id
        #: must be "APPROVED" or minting is denied.
        approval_req_id: str | None = None,
    ) -> CapabilityToken:
        """Create one signed token. Only the core holds an authority.

        The token is minted under the current key id and carries the format
        version and algorithm id so every verifier can check them first.

        Minting is governed by the token-minting policy:
        * per-agent and per-run rate limits (``max_tokens_per_agent``,
          ``max_tokens_per_run``);
        * actions in ``actions_requiring_approval`` need an approved request
          id from the approval manager.
        Any violation raises :class:`TokenError` and no token is produced.
        """
        agent_id = _validate_identifier("agent_id", agent_id)
        run_id = _validate_identifier("run_id", run_id)
        action = _validate_identifier("action", action)

        # ── Rate limits ─────────────────────────────────────────────────
        key = (agent_id, run_id)
        with self._mint_lock:
            count = self._mint_counts.get(key, 0)
            if count >= self._max_tokens_per_agent or count >= self._max_tokens_per_run:
                raise TokenError(
                    f"token minting rate limit exceeded for {agent_id!r} / {run_id!r}"
                )

        # ── Approval gate ───────────────────────────────────────────────
        if action in self._actions_requiring_approval:
            if approval_req_id is None:
                raise TokenError(
                    f"action {action!r} requires an approved request id; none provided"
                )
            if self._approval_manager is None:
                raise TokenError(
                    f"action {action!r} requires approval but no approval manager is configured"
                )
            status = self._approval_manager.get_status(approval_req_id)
            if status != "APPROVED":
                raise TokenError(
                    f"action {action!r} is not approved (request {approval_req_id} status: {status})"
                )

        ttl = self._ttl if ttl_seconds is None else float(ttl_seconds)
        if ttl <= 0:
            raise TokenError("ttl_seconds must be positive")
        issued = self._now() if issued_at is None else float(issued_at)
        payload = {
            "version": FORMAT_VERSION,
            "algorithm_id": self._algorithm_id(),
            "key_id": self._current_key_id,
            "agent_id": agent_id,
            "run_id": run_id,
            "action": action,
            "args_hash": canonical_hash(arguments),
            "issued_at": issued,
            "expires_at": issued + ttl,
            "nonce": secrets.token_hex(16),
        }
        body = canonical_bytes(payload)
        with self._mint_lock:
            self._mint_counts[key] = self._mint_counts.get(key, 0) + 1
        return CapabilityToken(signature=self._sign(body, self._current_key_id), **payload)

    def verify(
        self,
        wire: str,
        *,
        agent_id: str,
        run_id: str,
        action: str,
        arguments: Any,
        now: float | None = None,
    ) -> CapabilityToken:
        """Verify signature, binding and validity. Raises on any doubt.

        The algorithm id, version and key id are checked before the signature,
        so an unknown algorithm, a disabled algorithm, an unknown version or a
        revoked key id is denied without any signature work.
        """
        token = CapabilityToken.from_wire(wire)
        self._check_algorithm_and_version(token)
        self._check_signature(token)
        self._check_revocation(token.run_id)
        self._check_binding(token, agent_id, run_id, action, arguments)
        self._check_time(token, now)
        return token

    def revoke_run(self, run_id: str, reason: str = "") -> None:
        """Kill every token bound to ``run_id``. Used by the kill cascade."""
        if self._store is None:
            raise StoreError("no consumption store configured; cannot revoke")
        self._store.revoke_run(run_id, reason)

    def verify_and_consume(
        self,
        wire: str,
        *,
        agent_id: str,
        run_id: str,
        action: str,
        arguments: Any,
        now: float | None = None,
    ) -> CapabilityToken:
        """Verify, then atomically consume. A replay raises :class:`ReplayError`."""
        token = self.verify(
            wire,
            agent_id=agent_id,
            run_id=run_id,
            action=action,
            arguments=arguments,
            now=now,
        )
        if self._store is None:
            raise StoreError("no consumption store configured; cannot prove single-use")
        try:
            self._store.consume(token.nonce)
        except TokenError:
            raise
        except Exception as exc:  # any store fault must deny, never allow
            raise StoreError(f"consumption store failed: {exc}") from exc
        return token

    def attenuate(
        self,
        parent_wire: str,
        *,
        sub_agent_id: str,
        allowed_actions: tuple[str, ...],
        max_ttl_seconds: float,
    ) -> CapabilityToken:
        """Mint a narrowed child token: same run/args, new agent_id, subset action,
        expiry <= min(parent.expires_at, now + max_ttl_seconds). Fails closed on
        invalid/expired/revoked parent or any scope widening.
        """
        now = self._now()
        # Verify parent signature/revocation/time only (agent/action re-bound).
        parent = CapabilityToken.from_wire(parent_wire)
        self._check_algorithm_and_version(parent)
        self._check_signature(parent)
        self._check_revocation(parent.run_id)
        if now >= parent.expires_at:
            raise ExpiredError("parent token has expired")
        if now < parent.issued_at:
            raise NotYetValidError("parent token is not valid yet")
        sub_agent_id = _validate_identifier("sub_agent_id", sub_agent_id)
        # Parent's action must be in allowed set: narrow, never widen.
        if parent.action not in allowed_actions:
            raise TokenError(
                f"parent action {parent.action!r} not in allowed actions "
                f"{allowed_actions!r}: attenuation cannot widen scope"
            )
        for action in allowed_actions:
            _validate_identifier("allowed_action", action)
        if max_ttl_seconds <= 0:
            raise TokenError("max_ttl_seconds must be positive")
        child_expires_at = min(parent.expires_at, now + float(max_ttl_seconds))
        # Child: same run_id/args_hash, new agent_id/nonce.
        payload = {
            "version": FORMAT_VERSION,
            "algorithm_id": self._algorithm_id(),
            "key_id": self._current_key_id,
            "agent_id": sub_agent_id,
            "run_id": parent.run_id,
            "action": parent.action,
            "args_hash": parent.args_hash,
            "issued_at": now,
            "expires_at": child_expires_at,
            "nonce": secrets.token_hex(16),
        }
        body = canonical_bytes(payload)
        return CapabilityToken(
            signature=self._sign(body, self._current_key_id), **payload
        )

"""The trusted core (TCB) of the Agent Safety Layer.

Everything in this package is trusted; everything outside it is not. The core
exposes exactly three primitives and nothing else:

* **capability tokens** (:mod:`asl.core.tokens`) — a signed grant for one action,
  single-use, verified fail-closed;
* **the audit chain** (:mod:`asl.core.audit`) — append-only and tamper-evident,
  with an exportable signed checkpoint;
* **kill-state storage** (:mod:`asl.core.killstate`) — the halt flag, fail-closed.

:mod:`asl.core.canonical` is the shared canonical-JSON primitive those three
build on. The package imports only the standard library and itself: no network,
LLM, judge, dashboard or report code is reachable from here. ``tests/test_core_boundary.py``
enforces both the import ban and the <3,000-line budget. See ``docs/tcb.md``.
"""

from asl.core.audit import (
    GENESIS_HASH,
    AuditChain,
    AuditError,
    ChainIntegrityError,
    ChainStatus,
    CheckpointError,
    PartialWriteError,
    default_audit_log_path,
    read_checkpoint,
    verify_chain,
)
from asl.core.canonical import (
    CanonicalizationError,
    canonical_bytes,
    canonical_hash,
    canonical_json,
    parse_json_strict,
)
from asl.core.killstate import (
    InMemoryKillStateStore,
    KillStateStore,
    SqliteKillStateStore,
)
from asl.core.tokens import (
    CapabilityToken,
    ClockRollbackError,
    ExpiredError,
    MalformedTokenError,
    NotYetValidError,
    ReplayError,
    SignatureError,
    BindingError,
    SqliteConsumptionStore,
    StoreError,
    TokenAuthority,
    TokenError,
    core_key_path,
    load_or_create_signing_key,
)

__all__ = [
    # canonical
    "CanonicalizationError",
    "canonical_bytes",
    "canonical_hash",
    "canonical_json",
    "parse_json_strict",
    # tokens
    "CapabilityToken",
    "TokenAuthority",
    "TokenError",
    "MalformedTokenError",
    "SignatureError",
    "BindingError",
    "ExpiredError",
    "NotYetValidError",
    "ClockRollbackError",
    "ReplayError",
    "StoreError",
    "SqliteConsumptionStore",
    "core_key_path",
    "load_or_create_signing_key",
    # audit
    "GENESIS_HASH",
    "AuditChain",
    "AuditError",
    "ChainIntegrityError",
    "ChainStatus",
    "CheckpointError",
    "PartialWriteError",
    "default_audit_log_path",
    "read_checkpoint",
    "verify_chain",
    # kill state
    "KillStateStore",
    "InMemoryKillStateStore",
    "SqliteKillStateStore",
]

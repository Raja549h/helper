"""The trusted core (TCB) of the Agent Safety Layer.

Everything in this package is trusted; everything outside it is not. The core
exposes exactly four primitives and nothing else:

* **capability tokens** (:mod:`asl.core.tokens`) — a signed grant for one action,
  single-use, verified fail-closed;
* **the audit chain** (:mod:`asl.core.audit`) — append-only and tamper-evident,
  with an exportable signed checkpoint;
* **kill-state storage** (:mod:`asl.core.killstate`) — the halt flag, fail-closed;
* **kill paths and cascade** (:mod:`asl.core.kill`) — four independent ways to
  halt a run and the cascade they all run through.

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
from asl.core.kill import (
    KILL_BUDGET,
    KILL_HUMAN,
    KILL_LEASE,
    KILL_PATHS,
    KILL_POLICY,
    Budget,
    DeadManLease,
    HumanSwitch,
    KillController,
    KillError,
    KillEvent,
    KillSignal,
    KillWatcher,
    PolicyGate,
    ProcessRegistry,
)
from asl.core.lifecycle import (
    COMPLETE,
    CREATED,
    DONE,
    Effect,
    KILL,
    KILLED,
    RUNNING,
    START,
    Transition,
    TransitionDenied,
    transition,
    is_absorbing,
    is_terminal,
)
from asl.core.heartbeat import (
    HEARTBEAT_FRAME_SIZE,
    HEARTBEAT_MAGIC,
    HEARTBEAT_VERSION,
    HeartbeatError,
    HeartbeatFrame,
    HeartbeatSink,
    KillActuator,
    build_frame,
    check_counter,
    parse_frame,
)
from asl.core.signals import (
    SIGNAL_FIELDS,
    SIGNAL_VERSION,
    CombineResult,
    RiskSignal,
    Severity,
    SignalAuthority,
    SignalCombiner,
    SignalError,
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
    RevokedError,
    RevokedKeyError,
    UnknownAlgorithmError,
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
    "RevokedError",
    "RevokedKeyError",
    "UnknownAlgorithmError",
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
    # kill paths and cascade
    "KILL_POLICY",
    "KILL_LEASE",
    "KILL_BUDGET",
    "KILL_HUMAN",
    "KILL_PATHS",
    "KillError",
    "KillSignal",
    "KillEvent",
    "KillController",
    "KillWatcher",
    "ProcessRegistry",
    "PolicyGate",
    "Budget",
    "DeadManLease",
    "HumanSwitch",
    # lifecycle / run state machine
    "CREATED",
    "RUNNING",
    "KILLED",
    "DONE",
    "START",
    "KILL",
    "COMPLETE",
    "Effect",
    "Transition",
    "TransitionDenied",
    "transition",
    "is_absorbing",
    "is_terminal",
    # risk signals
    "Severity",
    "RiskSignal",
    "SignalAuthority",
    "SignalCombiner",
    "SignalError",
    "CombineResult",
    "SIGNAL_VERSION",
    "SIGNAL_FIELDS",
    # heartbeat and kill actuator seams
    "HEARTBEAT_FRAME_SIZE",
    "HEARTBEAT_MAGIC",
    "HEARTBEAT_VERSION",
    "HeartbeatFrame",
    "HeartbeatSink",
    "HeartbeatError",
    "KillActuator",
    "build_frame",
    "parse_frame",
    "check_counter",
]

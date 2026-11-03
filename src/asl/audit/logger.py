"""The enforcement-side audit logger: one writer, the core chain.

This module used to be a second implementation of the tamper-evident log --
unkeyed SHA-256, no fsync, no cross-process lock, its own checkpoint encoding,
and ``except Exception`` around the write. The product therefore had two
notions of "this action is recorded", and the weaker one was the one the gateway
and the approval queue used.

It is now a thin adapter over :class:`asl.core.audit.AuditChain` (through
:mod:`asl.audit.chain`, which keeps the readable payload shape and can still
read logs written before the migration). Two rules define the behaviour:

* **A write failure is a denial**, not a log line. ``log_event`` raises
  :class:`~asl.audit.chain.AuditFailureError`; the gateway's generic error
  handler turns that into a refused call. An action with no record did not happen.
* **An integrity failure halts.** A corrupt tail, a broken chain or a checkpoint
  that does not match is ``AuditIntegrityError`` plus the kill switch. The chain
  is never restarted at genesis, because that is exactly how tampering vanishes.
"""

import logging
import os
import time
from pathlib import Path

from asl.audit.chain import (
    AuditFailureError,
    redact_tree,
    trip_kill_switch,
)
from asl.audit.chain import open_payload_chain
from asl.config import get_config
from asl.core.audit import AuditError, ChainIntegrityError, CheckpointError
from asl.exceptions import AuditIntegrityError
from asl.secure_fs import file_lock
from asl.state import get_hmac_key

logger = logging.getLogger(__name__)

LOCK_STALL_SECONDS = 10.0


class AuditLogger:
    """Appends keyed, fsynced, hash-chained events to the audit log."""

    def __init__(self, log_path: str | None = None, key: bytes | None = None):
        config = get_config()
        if not log_path:
            self.log_path = Path(
                getattr(config, "audit_log_path", os.path.join(os.getcwd(), "asl_audit.jsonl"))
            )
        else:
            self.log_path = Path(log_path)

        self.log_path.parent.mkdir(parents=True, exist_ok=True)
        # The audit HMAC key comes from the active SecretsBackend, which today is
        # the development file backend (adapters/secrets/dev_local.py). It is not
        # an OS keyring; enterprise deployments replace the backend.
        self.hmac_key = bytes(key) if key is not None else get_hmac_key()
        self._chain = open_payload_chain(self.log_path, self.hmac_key)

    # -- chain view ----------------------------------------------------------

    @property
    def chain(self):
        return self._chain

    @property
    def count(self) -> int:
        return self._chain.count

    @property
    def head_hash(self) -> str:
        return self._chain.head_hash

    @property
    def checkpoint_path(self) -> Path:
        """Where this log's signed checkpoint lives, straight from the chain.

        Duplicating the ``<log>.checkpoint`` formula here is how the wipe ended
        up deleting ``<state>/.checkpoint`` -- a file nothing ever wrote.
        """
        return Path(self._chain.checkpoint_path)

    @property
    def current_hash(self) -> str:
        return self._chain.head_hash

    def _get_last_hash(self) -> str:
        """Head hash, kept for the readers written before the migration."""
        return self._chain.head_hash

    def verify(self):
        return self._chain.verify()

    # -- the write path ------------------------------------------------------

    def _prepare(self, kwargs: dict) -> dict:
        if not get_config().store_raw_data:
            return {name: redact_tree(value, parent_key=name) for name, value in kwargs.items()}
        return dict(kwargs)

    def log_event(self, event_name: str, **kwargs) -> dict:
        """Append one event. Raises :class:`AuditFailureError` if it is not durable."""
        payload = {
            "timestamp": time.time(),
            "event": event_name,
            "details": self._prepare(kwargs),
        }
        try:
            with file_lock(self.log_path, timeout=LOCK_STALL_SECONDS):
                # Whoever held the lock last may have written since we looked:
                # chain from the head that is on disk, not from our memory of it.
                self._chain.resync()
                entry = self._chain.append_payload(event_name, payload)
        except (ChainIntegrityError, CheckpointError, AuditError) as exc:
            logger.critical("Audit write refused for %s: %s", event_name, type(exc).__name__)
            trip_kill_switch("audit chain integrity failure")
            raise AuditIntegrityError(
                f"Audit record for '{event_name}' could not be written safely."
            ) from exc
        except AuditFailureError:
            raise
        except OSError as exc:
            logger.critical(
                "Audit write failed for %s (%s); the action is denied",
                event_name,
                type(exc).__name__,
            )
            raise AuditFailureError(
                f"Audit record for '{event_name}' could not be written; action denied."
            ) from exc

        logger.debug("AUDIT: %s", event_name)
        return entry


#: The process-wide logger, built on first *use* rather than at import (PEP 562).
#:
#: Constructing it opens the audit chain, and a chain that does not verify raises
#: and trips the kill switch. Built at import time, that failure landed inside
#: ``import asl.audit.logger`` -- so every command that reached the logger through
#: an import (the CLI, through the approval queue) died before it could parse its
#: arguments, including the four commands whose job is to repair the chain. Lazy
#: construction keeps the halt where it belongs: on the write, not on the import.
def __getattr__(name: str):
    if name != "audit_logger":
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    instance = AuditLogger()
    globals()[name] = instance
    return instance

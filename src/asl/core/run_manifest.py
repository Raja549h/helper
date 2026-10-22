"""Signed run assurance manifest written into the audit chain.

At run start the gateway writes one manifest entry into the per-run audit
chain. Because audit entries are HMAC-signed and hash-chained, the manifest is
tamper-evident: any edit to run_id, the policy hash, the backend's verified
properties, the workspace image hash, or the validity window breaks the chain.

Fields (all covered by the entry's HMAC):

* run_id — the run the manifest describes
* versions — asl/core versions in force
* policy_hash — SHA-256 of the policy document that governed the run
* backend — the sandbox backend's assurance class and its VERIFIED properties
* signal_providers — which risk signal providers were present
* watchdog_present — whether the heartbeat watchdog was running
* workspace_image_hash — hash of the read-only golden workspace image
* issued_at / expires_at — the manifest's validity window

Standard library only. Part of the trusted core. No network.
"""

from __future__ import annotations

import hashlib
import time
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from asl.core.audit import AuditChain

EVENT_RUN_ASSURANCE = "run_assurance"

#: Manifest format version.
MANIFEST_VERSION = 1


@dataclass(frozen=True)
class RunManifest:
    run_id: str
    versions: dict[str, str]
    policy_hash: str
    backend_class: str
    backend_verified_properties: tuple[str, ...]
    signal_providers: tuple[str, ...]
    watchdog_present: bool
    workspace_image_hash: str
    issued_at: float
    expires_at: float

    def to_dict(self) -> dict[str, Any]:
        return {
            "manifest_version": MANIFEST_VERSION,
            "run_id": self.run_id,
            "versions": dict(self.versions),
            "policy_hash": self.policy_hash,
            "backend": {
                "class": self.backend_class,
                "verified_properties": list(self.backend_verified_properties),
            },
            "signal_providers": list(self.signal_providers),
            "watchdog_present": self.watchdog_present,
            "workspace_image_hash": self.workspace_image_hash,
            "issued_at": self.issued_at,
            "expires_at": self.expires_at,
        }


def build_manifest(
    *,
    run_id: str,
    versions: dict[str, str],
    policy_hash: str,
    backend_class: str,
    backend_verified_properties: tuple[str, ...] = (),
    signal_providers: tuple[str, ...] = (),
    watchdog_present: bool = False,
    workspace_image_hash: str,
    issued_at: float | None = None,
    ttl_seconds: float = 3600.0,
) -> RunManifest:
    """Build a manifest. ``issued_at`` defaults to now; ``expires_at`` follows."""
    issued = time.time() if issued_at is None else float(issued_at)
    return RunManifest(
        run_id=run_id,
        versions=dict(versions),
        policy_hash=policy_hash,
        backend_class=backend_class,
        backend_verified_properties=tuple(backend_verified_properties),
        signal_providers=tuple(signal_providers),
        watchdog_present=bool(watchdog_present),
        workspace_image_hash=workspace_image_hash,
        issued_at=issued,
        expires_at=issued + float(ttl_seconds),
    )


def write_manifest(chain: AuditChain, manifest: RunManifest) -> dict[str, Any]:
    """Append the manifest as a signed audit-chain entry.

    The chain's HMAC signs the entry, so the manifest is tamper-evident.
    """
    return chain.append(EVENT_RUN_ASSURANCE, manifest=manifest.to_dict())


def _sha256_hex(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def hash_policy_document(policy_text: str) -> str:
    """SHA-256 of a policy document, for the manifest's policy_hash."""
    return _sha256_hex(policy_text)


def hash_workspace_image(image_path_bytes: bytes) -> str:
    """SHA-256 of a golden workspace image's contents."""
    return _sha256_hex(image_path_bytes.decode("utf-8", "surrogatepass"))


def verify_chain_integrity(chain: AuditChain) -> bool:
    """True when the chain holding the manifest verifies against its checkpoint."""
    return chain.verify().ok

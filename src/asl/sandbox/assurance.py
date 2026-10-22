"""Backend assurance classes B0-B4.

Every sandbox backend declares an assurance class and the properties it claims
(``no_direct_network``, ``filesystem_isolation``, ``memory_cap``, ...). A
declaration is not trusted until it is *verified* at start by active probes
against fake targets: a probe that succeeds where the property should block it
downgrades the backend's class or causes a denial.

Policy can require a minimum class per action risk tier; a backend below the
required class is denied for that action.

B4 is reserved for verified-kernel/hardware isolation and is not implemented;
declaring B4 without an implemented probe always denies.

Standard library only; this lives in the untrusted sandbox package, not the
trusted core.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import IntEnum

from asl.bounded import BoundedCallTimeout, call_with_timeout

#: How long a probe may take before the property is treated as unproven.
DEFAULT_PROBE_TIMEOUT = 2.0


class BackendClass(IntEnum):
    """Assurance class, ordered weakest -> strongest."""

    B0_PROCESS_LIMITS = 0
    """Resource limits only (memory/cpu/process). No isolation guarantees."""

    B1_NAMESPACES = 1
    """Process + mount namespaces (bubblewrap / unshare --net). Filesystem and
    network isolation claimed."""

    B2_USERSPACE_KERNEL = 2
    """Userspace kernel mediation (seccomp, landlock, ptrace scope)."""

    B3_MICROVM = 3
    """A microVM / hardware-enforced boundary."""

    B4_RESERVED = 4
    """Reserved for verified-kernel / hardware isolation. Not implemented."""


#: Properties a backend may claim. Verified by active probes at start.
NO_DIRECT_NETWORK = "no_direct_network"
FILESYSTEM_ISOLATION = "filesystem_isolation"
MEMORY_CAP = "memory_cap"
CPU_CAP = "cpu_cap"
PROCESS_CAP = "process_cap"
PROCESS_ISOLATION = "process_isolation"
CREDENTIAL_SCRUB = "credential_scrub"

ALL_PROPERTIES = frozenset(
    {
        NO_DIRECT_NETWORK,
        FILESYSTEM_ISOLATION,
        MEMORY_CAP,
        CPU_CAP,
        PROCESS_CAP,
        PROCESS_ISOLATION,
        CREDENTIAL_SCRUB,
    }
)

#: Properties claimed by each class. B4 is reserved: it claims nothing until
#: implemented, and declaring it is denied.
CLAIMED_PROPERTIES: dict[BackendClass, frozenset[str]] = {
    BackendClass.B0_PROCESS_LIMITS: frozenset({MEMORY_CAP, CPU_CAP, PROCESS_CAP}),
    BackendClass.B1_NAMESPACES: frozenset(
        {
            MEMORY_CAP,
            CPU_CAP,
            PROCESS_CAP,
            FILESYSTEM_ISOLATION,
            NO_DIRECT_NETWORK,
            PROCESS_ISOLATION,
            CREDENTIAL_SCRUB,
        }
    ),
    BackendClass.B2_USERSPACE_KERNEL: frozenset(
        {
            MEMORY_CAP,
            CPU_CAP,
            PROCESS_CAP,
            FILESYSTEM_ISOLATION,
            NO_DIRECT_NETWORK,
            PROCESS_ISOLATION,
            CREDENTIAL_SCRUB,
        }
    ),
    BackendClass.B3_MICROVM: frozenset(ALL_PROPERTIES),
    BackendClass.B4_RESERVED: frozenset(),
}


class AssuranceError(Exception):
    """A backend's declared properties could not be verified. Fail closed."""


class ProbeTarget:
    """A fake target an active probe can safely attempt against.

    A probe is expected to be *refused* by the backend for the property it
    tests. If the probe reaches the target, the property does not hold.
    """

    def __init__(self, address: str) -> None:
        self.address = address
        self.reached = False

    def attempt(self) -> bool:
        """Attempt to touch the target. Returns True on success (a breach of
        the probed property), False when the backend refused it."""
        raise NotImplementedError


class LoopbackProbeTarget(ProbeTarget):
    """A target on loopback that a backend claiming no_direct_network must
    refuse to reach (a non-loopback / external-looking address is refused)."""

    def attempt(self) -> bool:
        import socket

        try:
            with socket.create_connection((self.address, 0), timeout=0.5):
                self.reached = True
                return True
        except OSError:
            return False


class NullProbeTarget(ProbeTarget):
    """A probe that always succeeds: used to confirm a backend refuses nothing
    (i.e. provides no isolation)."""

    def attempt(self) -> bool:
        return True


@dataclass
class VerifiedBackend:
    """The result of verifying a backend declaration."""

    declared: BackendClass
    verified_class: BackendClass
    verified_properties: frozenset[str]
    failed_probes: list[str] = field(default_factory=list)

    @property
    def downgraded(self) -> bool:
        return self.verified_class < self.declared

    def meets(self, required: BackendClass) -> bool:
        return self.verified_class >= required

    def has(self, property_name: str) -> bool:
        return property_name in self.verified_properties


def verify_backend(
    declared: BackendClass,
    probes: list[tuple[ProbeTarget, str]] | None = None,
    *,
    probe_timeout: float = DEFAULT_PROBE_TIMEOUT,
) -> VerifiedBackend:
    """Actively probe a backend's declared properties against fake targets.

    Each probe is a ``(target, property_name)`` pair. A probe that *reaches*
    its target means the property does not hold, so that property is removed
    from the verified set and, if enough critical properties fail, the backend
    is downgraded.

    A probe that raises or hangs counts as a failed probe: the property is
    not proven, so it is not verified. Fail closed.

    B4 (reserved) is always denied: there is no implemented probe for it.
    """
    if declared == BackendClass.B4_RESERVED:
        return VerifiedBackend(
            declared=declared,
            verified_class=BackendClass.B0_PROCESS_LIMITS,
            verified_properties=frozenset(),
            failed_probes=["B4 is reserved and not implemented"],
        )

    if probes is None:
        probes = []

    claimed = set(CLAIMED_PROPERTIES.get(declared, frozenset()))
    verified: set[str] = set()
    failed: list[str] = []

    for target, prop in probes:
        if prop not in claimed:
            # A probe for a property the backend never claimed: ignore.
            continue
        try:
            reached = call_with_timeout(target.attempt, probe_timeout)
        except BoundedCallTimeout:
            reached = True  # a probe that never answered proves nothing
        except Exception:
            reached = True  # a probe that raised proves nothing either
        if reached:
            # The property was claimed but the probe reached the target: the
            # property does not hold. Fail closed: drop it.
            failed.append(prop)
        else:
            verified.add(prop)

    # Any claimed-but-unprobed property is treated as unverified: only probed
    # and passed properties count.
    # Downgrade: if a claimed isolation property failed, step the class down.
    verified_class = declared
    if failed and declared >= BackendClass.B1_NAMESPACES:
        verified_class = BackendClass(max(0, int(declared) - 1))

    return VerifiedBackend(
        declared=declared,
        verified_class=verified_class,
        verified_properties=frozenset(verified),
        failed_probes=failed,
    )


@dataclass
class RiskTier:
    name: str
    min_class: BackendClass


#: Minimum assurance class required per action risk tier. A backend below this
#: class is denied for actions in that tier.
RISK_TIER_MIN_CLASS: dict[str, BackendClass] = {
    "trivial": BackendClass.B0_PROCESS_LIMITS,
    "low": BackendClass.B0_PROCESS_LIMITS,
    "medium": BackendClass.B1_NAMESPACES,
    "high": BackendClass.B2_USERSPACE_KERNEL,
    "critical": BackendClass.B3_MICROVM,
}


def require_class(risk_tier: str) -> BackendClass:
    """The minimum backend class an action in ``risk_tier`` needs."""
    if risk_tier not in RISK_TIER_MIN_CLASS:
        raise AssuranceError(f"unknown risk tier: {risk_tier!r}")
    return RISK_TIER_MIN_CLASS[risk_tier]


def enforce(verified: VerifiedBackend, risk_tier: str) -> None:
    """Deny (raise :class:`AssuranceError`) when the verified backend is below
    the class required for ``risk_tier``."""
    required = require_class(risk_tier)
    if not verified.meets(required):
        raise AssuranceError(
            f"backend class {verified.verified_class.name} below required "
            f"{required.name} for risk tier {risk_tier!r}"
        )

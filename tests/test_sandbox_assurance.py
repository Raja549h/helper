"""Backend assurance classes B0-B4: declarations, active probe verification,
and per-risk-tier policy enforcement."""

import pytest

from asl.sandbox.assurance import (
    ALL_PROPERTIES,
    AssuranceError,
    BackendClass,
    CLAIMED_PROPERTIES,
    CPU_CAP,
    FILESYSTEM_ISOLATION,
    MEMORY_CAP,
    NO_DIRECT_NETWORK,
    ProbeTarget,
    VerifiedBackend,
    enforce,
    require_class,
    verify_backend,
)


# ── a controllable probe target for tests ─────────────────────────────────


class FakeProbeTarget(ProbeTarget):
    """A probe target whose outcome the test controls."""

    def __init__(self, reached: bool) -> None:
        self.reached = reached
        self.attempts = 0

    def attempt(self) -> bool:
        self.attempts += 1
        return self.reached


# ── class ordering and claimed properties ─────────────────────────────────


def test_class_ordering():
    assert BackendClass.B0_PROCESS_LIMITS < BackendClass.B1_NAMESPACES
    assert BackendClass.B1_NAMESPACES < BackendClass.B2_USERSPACE_KERNEL
    assert BackendClass.B2_USERSPACE_KERNEL < BackendClass.B3_MICROVM
    assert BackendClass.B3_MICROVM < BackendClass.B4_RESERVED


def test_claimed_properties_per_class():
    assert MEMORY_CAP in CLAIMED_PROPERTIES[BackendClass.B0_PROCESS_LIMITS]
    assert NO_DIRECT_NETWORK in CLAIMED_PROPERTIES[BackendClass.B1_NAMESPACES]
    assert FILESYSTEM_ISOLATION in CLAIMED_PROPERTIES[BackendClass.B1_NAMESPACES]
    assert ALL_PROPERTIES <= CLAIMED_PROPERTIES[BackendClass.B3_MICROVM]
    assert CLAIMED_PROPERTIES[BackendClass.B4_RESERVED] == frozenset()


# ── verification: passed probes keep properties ───────────────────────────


def test_verified_backend_passes_probes():
    target = FakeProbeTarget(reached=False)  # backend refused: property holds
    verified = verify_backend(
        BackendClass.B1_NAMESPACES,
        probes=[(target, NO_DIRECT_NETWORK), (target, FILESYSTEM_ISOLATION)],
    )
    assert verified.declared == BackendClass.B1_NAMESPACES
    assert verified.verified_class == BackendClass.B1_NAMESPACES
    assert NO_DIRECT_NETWORK in verified.verified_properties
    assert FILESYSTEM_ISOLATION in verified.verified_properties
    assert verified.failed_probes == []


# ── verification: a reached target drops the property and downgrades ──────


def test_failed_probe_drops_property_and_downgrades():
    target = FakeProbeTarget(reached=True)  # probe reached: property broken
    verified = verify_backend(
        BackendClass.B1_NAMESPACES,
        probes=[(target, NO_DIRECT_NETWORK)],
    )
    assert NO_DIRECT_NETWORK not in verified.verified_properties
    assert NO_DIRECT_NETWORK in verified.failed_probes
    # Downgraded because a B1 isolation property failed.
    assert verified.verified_class == BackendClass.B0_PROCESS_LIMITS
    assert verified.downgraded is True


def test_claim_only_verified_properties_count():
    # Claimed but never probed properties are not verified.
    verified = verify_backend(BackendClass.B1_NAMESPACES, probes=[])
    assert verified.verified_properties == frozenset()
    assert verified.verified_class == BackendClass.B1_NAMESPACES  # nothing failed


# ── B4 reserved is denied ─────────────────────────────────────────────────


def test_b4_reserved_is_denied():
    verified = verify_backend(BackendClass.B4_RESERVED)
    assert verified.verified_class == BackendClass.B0_PROCESS_LIMITS
    assert verified.verified_properties == frozenset()
    assert verified.failed_probes


# ── policy enforcement ────────────────────────────────────────────────────


def test_enforce_allows_at_or_above_required():
    verified = VerifiedBackend(
        declared=BackendClass.B2_USERSPACE_KERNEL,
        verified_class=BackendClass.B2_USERSPACE_KERNEL,
        verified_properties=frozenset({NO_DIRECT_NETWORK, MEMORY_CAP}),
    )
    # B2 meets medium (B1) and high (B2) but not critical (B3).
    enforce(verified, "medium")
    enforce(verified, "high")
    with pytest.raises(AssuranceError):
        enforce(verified, "critical")


def test_enforce_denies_below_required():
    verified = VerifiedBackend(
        declared=BackendClass.B1_NAMESPACES,
        verified_class=BackendClass.B1_NAMESPACES,
        verified_properties=frozenset({NO_DIRECT_NETWORK}),
    )
    with pytest.raises(AssuranceError):
        enforce(verified, "high")  # B1 < B2


def test_downgraded_backend_can_be_denied_by_policy():
    target = FakeProbeTarget(reached=True)
    verified = verify_backend(
        BackendClass.B1_NAMESPACES,
        probes=[(target, NO_DIRECT_NETWORK)],
    )  # downgraded to B0
    with pytest.raises(AssuranceError):
        enforce(verified, "medium")  # B0 < B1


def test_unknown_risk_tier_is_denied():
    with pytest.raises(AssuranceError):
        require_class("not_a_tier")


def test_trivial_and_low_need_only_b0():
    assert require_class("trivial") == BackendClass.B0_PROCESS_LIMITS
    assert require_class("low") == BackendClass.B0_PROCESS_LIMITS
    assert require_class("medium") == BackendClass.B1_NAMESPACES
    assert require_class("critical") == BackendClass.B3_MICROVM

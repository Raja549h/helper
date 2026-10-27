"""The external boundary: wire contracts for hardware the software cannot reach.

Nothing in this package is part of the trusted computing base. It exists to
finish the *software* half of dependencies that are physical — an off-box
witness's signature, a power relay's kill frame — and to say plainly, in one
place, which claims a single host can prove and which it cannot.
"""

from asl.boundary.external_contracts import (
    EXTERNAL_REQUIREMENTS,
    ExternalBoundaryManifest,
    ExternalRequirement,
    HardwareKillCommandPacket,
    NonceLedger,
    SoloGate,
    WitnessCheckpointWirePacket,
    seal_boundary_receipt,
    sign_witness_ack,
    verify_boundary_receipt,
    verify_solo_ceiling,
    verify_witness_ack,
)

__all__ = [
    "EXTERNAL_REQUIREMENTS",
    "ExternalBoundaryManifest",
    "ExternalRequirement",
    "HardwareKillCommandPacket",
    "NonceLedger",
    "SoloGate",
    "WitnessCheckpointWirePacket",
    "seal_boundary_receipt",
    "sign_witness_ack",
    "verify_boundary_receipt",
    "verify_solo_ceiling",
    "verify_witness_ack",
]

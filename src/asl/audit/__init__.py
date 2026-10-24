"""Tamper-evident logging: hash chain, verify, replay."""

from asl.audit.export import (
    ExportedEntry,
    ExportResult,
    anchor_witness,
    anchor_witness_http,
    anchor_witness_local,
    anchor_witness_ssh,
    export_chain_json,
    export_chain_jsonl,
    iter_chain_entries,
    verify_against_witness,
)

__all__ = [
    "ExportedEntry",
    "ExportResult",
    "anchor_witness",
    "anchor_witness_local",
    "anchor_witness_ssh",
    "anchor_witness_http",
    "export_chain_jsonl",
    "export_chain_json",
    "iter_chain_entries",
    "verify_against_witness",
]

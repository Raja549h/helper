"""Signed run assurance manifest tests."""

from asl.core.audit import AuditChain
from asl.core.run_manifest import (
    EVENT_RUN_ASSURANCE,
    MANIFEST_VERSION,
    build_manifest,
    hash_policy_document,
    hash_workspace_image,
    verify_chain_integrity,
    write_manifest,
)
from asl.core.tokens import load_or_create_signing_key


def make_chain(tmp_path):
    key = load_or_create_signing_key(tmp_path / "manifest.key")
    return AuditChain(tmp_path / "manifest.jsonl", key)


def test_build_manifest_fields():
    m = build_manifest(
        run_id="run-1",
        versions={"asl": "0.1.0", "core": "2.188"},
        policy_hash="pol-hash",
        backend_class="B1_NAMESPACES",
        backend_verified_properties=("no_direct_network", "memory_cap"),
        signal_providers=("tripwire", "budget"),
        watchdog_present=True,
        workspace_image_hash="img-hash",
        issued_at=1_000_000.0,
        ttl_seconds=3600.0,
    )
    assert m.run_id == "run-1"
    assert m.versions == {"asl": "0.1.0", "core": "2.188"}
    assert m.policy_hash == "pol-hash"
    assert m.backend_class == "B1_NAMESPACES"
    assert m.backend_verified_properties == ("no_direct_network", "memory_cap")
    assert m.signal_providers == ("tripwire", "budget")
    assert m.watchdog_present is True
    assert m.workspace_image_hash == "img-hash"
    assert m.issued_at == 1_000_000.0
    assert m.expires_at == 1_003_600.0


def test_manifest_round_trip_through_audit_chain(tmp_path):
    chain = make_chain(tmp_path)
    manifest = build_manifest(
        run_id="run-1",
        versions={"asl": "0.1.0"},
        policy_hash="pol-hash",
        backend_class="B1_NAMESPACES",
        backend_verified_properties=("no_direct_network",),
        signal_providers=("tripwire",),
        watchdog_present=False,
        workspace_image_hash="img-hash",
    )
    entry = write_manifest(chain, manifest)
    assert entry["event"] == EVENT_RUN_ASSURANCE
    assert entry["data"]["manifest"]["run_id"] == "run-1"
    assert entry["data"]["manifest"]["manifest_version"] == MANIFEST_VERSION
    # The chain holding the manifest verifies.
    assert verify_chain_integrity(chain) is True


def test_manifest_entry_is_hash_chained(tmp_path):
    chain = make_chain(tmp_path)
    write_manifest(
        chain,
        build_manifest(
            run_id="run-1",
            versions={},
            policy_hash="p",
            backend_class="B0",
            backend_verified_properties=(),
            signal_providers=(),
            watchdog_present=False,
            workspace_image_hash="img",
        ),
    )
    write_manifest(
        chain,
        build_manifest(
            run_id="run-2",
            versions={},
            policy_hash="p",
            backend_class="B0",
            backend_verified_properties=(),
            signal_providers=(),
            watchdog_present=False,
            workspace_image_hash="img",
        ),
    )
    # Each entry's prev_hash links to the previous head.
    assert chain.count == 2
    assert verify_chain_integrity(chain) is True


def test_tampering_breaks_chain(tmp_path):
    chain = make_chain(tmp_path)
    write_manifest(
        chain,
        build_manifest(
            run_id="run-1",
            versions={},
            policy_hash="p",
            backend_class="B0",
            backend_verified_properties=(),
            signal_providers=(),
            watchdog_present=False,
            workspace_image_hash="img",
        ),
    )
    status = chain.verify()
    assert status.ok is True
    # Rewrite the log line to tamper the policy hash.
    lines = chain.log_path.read_bytes().split(b"\n")
    import json

    entry = json.loads(lines[0].decode("utf-8"))
    entry["data"]["manifest"]["policy_hash"] = "tampered"
    lines[0] = json.dumps(entry, sort_keys=True).encode("utf-8")
    chain.log_path.write_bytes(b"\n".join(lines) + b"\n")
    status = chain.verify()
    assert status.ok is False


def test_hash_policy_document_deterministic():
    doc = "allow read only"
    assert hash_policy_document(doc) == hash_policy_document(doc)
    assert hash_policy_document(doc) != hash_policy_document("allow write")


def test_hash_workspace_image_deterministic():
    img = b"golden-image-bytes"
    assert hash_workspace_image(img) == hash_workspace_image(img)
    assert hash_workspace_image(img) != hash_workspace_image(b"other")


def test_manifest_validity_window():
    now = 1_000_000.0
    m = build_manifest(
        run_id="r",
        versions={},
        policy_hash="p",
        backend_class="B0",
        backend_verified_properties=(),
        signal_providers=(),
        watchdog_present=False,
        workspace_image_hash="i",
        issued_at=now,
        ttl_seconds=60.0,
    )
    assert m.expires_at - m.issued_at == 60.0
    assert m.expires_at > m.issued_at


def test_manifest_to_dict_shape():
    m = build_manifest(
        run_id="r",
        versions={"asl": "0.1.0"},
        policy_hash="p",
        backend_class="B1",
        backend_verified_properties=("a",),
        signal_providers=("tripwire",),
        watchdog_present=True,
        workspace_image_hash="i",
        issued_at=1.0,
        ttl_seconds=2.0,
    )
    d = m.to_dict()
    assert set(d) == {
        "manifest_version",
        "run_id",
        "versions",
        "policy_hash",
        "backend",
        "signal_providers",
        "watchdog_present",
        "workspace_image_hash",
        "issued_at",
        "expires_at",
    }
    assert set(d["backend"]) == {"class", "verified_properties"}

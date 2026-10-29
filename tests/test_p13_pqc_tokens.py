"""P13: asymmetric (NIST FIPS 204 ML-DSA-87) capability tokens and evidence.

The core keeps the policy -- binding, time, revocation, single use -- and takes
the signature primitive as an injected scheme. These tests pin the properties a
non-repudiation claim actually rests on:

* a verifier needs only the public key;
* the authority holds no shared secret, and a verify-only scheme cannot mint;
* every tamper, wrong-key, wrong-binding and downgrade attempt is denied;
* losing the provider is a refusal, never a fallback to HMAC;
* the 4,627-byte signature is carried without breaking the wire formats (a
  bounded reference header, not an 8 KiB header).
"""

import base64
import os
from types import SimpleNamespace

import pytest

from asl.core.algorithm import AlgorithmError
from asl.core.canonical import canonical_bytes
from asl.core.tokens import (
    BindingError,
    MalformedTokenError,
    ReplayError,
    SignatureError,
    SqliteConsumptionStore,
    TokenAuthority,
    TokenError,
)
from asl.crypto import (
    MLDSA87KeyPair,
    MLDSA87Scheme,
    PQCDependencyError,
    PQCKeyError,
    PQCVerificationError,
    PublicKeyRing,
    attestation_header,
    build_attestation_document,
    mldsa87,
    sign_checkpoint,
    verify_attestation_document,
    verify_attestation_header,
    verify_signed_checkpoint,
)

ARGS = {"path": "/tmp/x"}  # noqa: S108 - a temp path the test controls
BINDING = {"agent_id": "agent-1", "run_id": "run-1", "action": "read_file", "arguments": ARGS}
LEGACY_KEY = b"k" * 32


@pytest.fixture(scope="module")
def keypair():
    return MLDSA87KeyPair.generate()


@pytest.fixture
def ring(keypair):
    ring = PublicKeyRing()
    ring.trust(keypair)
    return ring


@pytest.fixture
def signing_scheme(keypair, ring):
    return MLDSA87Scheme(keypair, keyring=ring)


@pytest.fixture
def verifying_scheme(ring):
    return MLDSA87Scheme(None, keyring=ring)


@pytest.fixture
def authority(signing_scheme):
    return TokenAuthority(scheme=signing_scheme, ttl_seconds=300.0)


def _mint(authority, **overrides):
    return authority.mint(**{**BINDING, **overrides})


def _reencode(payload, signature):
    body = base64.urlsafe_b64encode(canonical_bytes(payload)).rstrip(b"=").decode("ascii")
    return f"{body}.{signature}"


# ── the token is asymmetric ─────────────────────────────────────────────────


def test_a_minted_token_declares_mldsa87_and_the_public_key_id(authority, keypair):
    token = _mint(authority)
    assert token.algorithm_id == "ML-DSA-87"
    assert token.key_id == keypair.key_id
    # 4,627-byte signature + a small payload, still inside the 8 KiB wire cap.
    assert 6_000 < len(token.to_wire()) < 8 * 1024


def test_a_verifier_needs_only_the_public_key(authority, verifying_scheme):
    token = _mint(authority)
    verifier = TokenAuthority(scheme=verifying_scheme)
    assert verifier.verify(token.to_wire(), **BINDING).nonce == token.nonce


def test_the_authority_holds_no_shared_secret(authority):
    assert authority._keys == {}
    assert "REDACTED" in repr(authority)
    assert LEGACY_KEY.hex() not in repr(authority)


def test_a_verify_only_scheme_refuses_to_mint(verifying_scheme):
    verifier = TokenAuthority(scheme=verifying_scheme)
    with pytest.raises(TokenError):
        _mint(verifier)


def test_a_scheme_cannot_be_mixed_with_shared_keys(signing_scheme):
    with pytest.raises(TokenError):
        TokenAuthority(LEGACY_KEY, scheme=signing_scheme)
    with pytest.raises(TokenError):
        TokenAuthority(keys={"k1": LEGACY_KEY}, current_key_id="k1", scheme=signing_scheme)


# ── every tamper is denied ─────────────────────────────────────────────────


def test_a_tampered_signature_is_denied(authority, verifying_scheme):
    wire = _mint(authority).to_wire()
    flipped = wire[:-1] + ("A" if wire[-1] != "A" else "B")
    with pytest.raises(SignatureError):
        TokenAuthority(scheme=verifying_scheme).verify(flipped, **BINDING)


def test_a_tampered_payload_is_denied(authority, verifying_scheme):
    token = _mint(authority)
    payload = dict(token.payload())
    payload["agent_id"] = "agent-2"
    with pytest.raises(SignatureError):
        TokenAuthority(scheme=verifying_scheme).verify(
            _reencode(payload, token.signature), **{**BINDING, "agent_id": "agent-2"}
        )


@pytest.mark.parametrize(
    "field,value",
    [
        ("agent_id", "agent-2"),
        ("run_id", "run-2"),
        ("action", "write_file"),
        ("arguments", {"path": "/tmp/y"}),  # noqa: S108 - test-controlled path
    ],
)
def test_binding_is_enforced_for_every_bound_field(authority, verifying_scheme, field, value):
    token = _mint(authority)
    with pytest.raises(BindingError):
        TokenAuthority(scheme=verifying_scheme).verify(
            token.to_wire(), **{**BINDING, field: value}
        )


def test_an_unknown_key_id_is_denied_even_with_a_valid_signature(
    authority, verifying_scheme
):
    token = _mint(authority)
    payload = dict(token.payload())
    payload["key_id"] = "0" * 16
    with pytest.raises(SignatureError):
        TokenAuthority(scheme=verifying_scheme).verify(
            _reencode(payload, token.signature), **BINDING
        )


def test_a_revoked_key_stops_verifying(authority, ring):
    scheme = MLDSA87Scheme(None, keyring=ring)
    scheme.revoke(next(iter(ring.key_ids())))
    with pytest.raises(TokenError):
        TokenAuthority(scheme=scheme).verify(_mint(authority).to_wire(), **BINDING)


def test_a_signature_shaped_like_an_hmac_is_rejected_at_parse(authority):
    token = _mint(authority)
    body = token.to_wire().split(".")[0]
    with pytest.raises(MalformedTokenError):
        TokenAuthority(scheme=MLDSA87Scheme(None)).verify(f"{body}.{'0' * 64}", **BINDING)


# ── downgrade is denied in both directions ─────────────────────────────────


def test_a_legacy_hmac_token_is_denied_by_an_asymmetric_authority(verifying_scheme):
    legacy = TokenAuthority(LEGACY_KEY, clock=lambda: 1_000_000.0)
    wire = legacy.mint(**{**BINDING, "issued_at": 1_000_000.0}).to_wire()
    with pytest.raises(TokenError):
        TokenAuthority(scheme=verifying_scheme).verify(wire, **BINDING, now=1_000_000.0)


def test_an_asymmetric_token_is_denied_by_a_legacy_authority(authority):
    wire = _mint(authority).to_wire()
    legacy = TokenAuthority(LEGACY_KEY)
    # Denied either by the registry (algorithm disabled in a fresh process) or
    # by the signature check (key id unknown to the HMAC authority). Both are
    # denials; neither falls back to a shared secret.
    with pytest.raises((TokenError, AlgorithmError)):
        legacy.verify(wire, **BINDING)


# ── the policy seams still apply ───────────────────────────────────────────


def test_attenuation_verifies_with_the_public_key_alone(authority, verifying_scheme):
    parent = _mint(authority)
    child = authority.attenuate(
        parent.to_wire(),
        sub_agent_id="child-agent",
        allowed_actions=("read_file",),
        max_ttl_seconds=30.0,
    )
    assert child.algorithm_id == "ML-DSA-87"
    verified = TokenAuthority(scheme=verifying_scheme).verify(
        child.to_wire(),
        agent_id="child-agent",
        run_id="run-1",
        action="read_file",
        arguments=ARGS,
    )
    assert verified.expires_at <= parent.expires_at


def test_attenuation_still_refuses_to_widen_scope(authority):
    parent = _mint(authority)
    with pytest.raises(TokenError):
        authority.attenuate(
            parent.to_wire(),
            sub_agent_id="child-agent",
            allowed_actions=("write_file",),
            max_ttl_seconds=30.0,
        )


def test_expiry_and_single_use_still_apply(tmp_path):
    clock = [1_000_000.0]
    scheme = MLDSA87Scheme(MLDSA87KeyPair.generate())
    store = SqliteConsumptionStore(tmp_path / "tokens.db")
    authority = TokenAuthority(scheme=scheme, store=store, clock=lambda: clock[0])
    wire = _mint(authority).to_wire()
    authority.verify_and_consume(wire, **BINDING)
    with pytest.raises(ReplayError):
        authority.verify_and_consume(wire, **BINDING)
    fresh = _mint(authority).to_wire()
    clock[0] += 301.0
    with pytest.raises(TokenError):
        authority.verify(fresh, **BINDING)


# ── the 4.6 KB signature and the wire formats ──────────────────────────────


def _manifest():
    return SimpleNamespace(
        run_id="run-1", backend_class="B1_NAMESPACES", policy_hash="p" * 64
    )


def test_the_attestation_document_carries_the_full_signature(keypair, signing_scheme):
    document = build_attestation_document(_manifest(), "a" * 64, signing_scheme)
    assert len(document["signature"]) == mldsa87.SIGNATURE_CHARS
    assert document["algorithm_id"] == "ML-DSA-87"
    assert document["key_id"] == keypair.key_id


def test_the_attestation_header_is_a_bounded_reference_not_the_signature(
    signing_scheme, verifying_scheme
):
    document = build_attestation_document(_manifest(), "a" * 64, signing_scheme)
    header = attestation_header(document)
    assert len(header) < 512
    assert document["signature"] not in header
    verified = verify_attestation_header(header, document, verifying_scheme)
    assert verified["run_id"] == "run-1"


def test_the_attestation_header_is_bound_to_its_document(signing_scheme, verifying_scheme):
    document = build_attestation_document(_manifest(), "a" * 64, signing_scheme)
    header = attestation_header(document)
    other = build_attestation_document(_manifest(), "b" * 64, signing_scheme)
    with pytest.raises(PQCVerificationError):
        verify_attestation_header(header, other, verifying_scheme)


def test_a_tampered_or_expired_attestation_is_denied(signing_scheme, verifying_scheme):
    document = build_attestation_document(_manifest(), "a" * 64, signing_scheme, now=1_000.0)
    tampered = {**document, "audit_head_hash": "b" * 64}
    with pytest.raises(PQCVerificationError):
        verify_attestation_document(tampered, verifying_scheme, now=1_000.0)
    with pytest.raises(PQCVerificationError):
        verify_attestation_document(document, verifying_scheme, now=1_000.0 + 301.0)


def test_a_checkpoint_signature_verifies_and_detects_a_changed_checkpoint(
    tmp_path, signing_scheme, verifying_scheme
):
    checkpoint = tmp_path / "checkpoint.json"
    checkpoint.write_text('{"checkpoint":{}}\n', encoding="utf-8")
    signature = sign_checkpoint(checkpoint, signing_scheme)
    assert verify_signed_checkpoint(checkpoint, signature, scheme=verifying_scheme)[
        "algorithm_id"
    ] == "ML-DSA-87"
    checkpoint.write_text('{"checkpoint":{"count":9}}\n', encoding="utf-8")
    with pytest.raises(PQCVerificationError):
        verify_signed_checkpoint(checkpoint, signature, scheme=verifying_scheme)


# ── the mediated path, end to end, with an asymmetric token ────────────────


def _egress(scheme, tmp_path):
    from asl.egress.allowlist import AllowEntry, Allowlist
    from asl.egress.mediator import EgressRequest, MediatedEgress

    authority = TokenAuthority(
        scheme=scheme, store=SqliteConsumptionStore(tmp_path / "tokens.db")
    )
    allowlist = Allowlist([AllowEntry("127.0.0.1", 9, allow_loopback=True)])
    request = EgressRequest(method="GET", url="http://127.0.0.1:9/x", headers=(), body=b"")
    egress = MediatedEgress(
        authority=authority,
        allowlist=allowlist,
        fetcher=lambda pinned, req: (200, {}, b"ok"),
        audit=lambda entry: None,
        allow_loopback=True,
    )
    return authority, egress, request


def test_the_mediated_path_accepts_an_asymmetric_token(signing_scheme, tmp_path):
    authority, egress, request = _egress(signing_scheme, tmp_path)
    wire = authority.mint(
        agent_id="agent-1",
        run_id="run-1",
        action="egress",
        arguments=request.to_arguments(),
    ).to_wire()
    response = egress.request(
        agent_id="agent-1", run_id="run-1", token_wire=wire, request=request
    )
    assert response.status == 200


def test_the_mediated_path_denies_a_tampered_asymmetric_token(signing_scheme, tmp_path):
    from asl.egress.errors import EgressTokenError

    authority, egress, request = _egress(signing_scheme, tmp_path)
    wire = authority.mint(
        agent_id="agent-1",
        run_id="run-1",
        action="egress",
        arguments=request.to_arguments(),
    ).to_wire()
    with pytest.raises(EgressTokenError):
        egress.request(
            agent_id="agent-1",
            run_id="run-1",
            token_wire=wire[:-1] + ("A" if wire[-1] != "A" else "B"),
            request=request,
        )


# ── key custody and the missing provider ───────────────────────────────────


def test_a_private_key_round_trips_and_must_be_owner_only(tmp_path, keypair):
    path = keypair.save_private(tmp_path / "token.key")
    loaded = MLDSA87KeyPair.load_private(path)
    assert loaded.seed == keypair.seed
    assert loaded.key_id == keypair.key_id
    if os.name != "nt":
        os.chmod(path, 0o644)
        with pytest.raises(PQCKeyError):
            MLDSA87KeyPair.load_private(path)


def test_the_public_keyring_round_trips_without_secrets(tmp_path, keypair, signing_scheme):
    path = PublicKeyRing().save(tmp_path / "ring.json")
    ring = PublicKeyRing()
    ring.trust(keypair)
    path = ring.save(tmp_path / "ring.json")
    restored = PublicKeyRing.load(path)
    assert restored.key_ids() == ring.key_ids()
    assert keypair.seed.hex() not in path.read_text(encoding="utf-8")


def test_a_missing_provider_fails_closed(monkeypatch, signing_scheme, authority, keypair):
    def unavailable():
        raise PQCDependencyError("provider missing")

    monkeypatch.setattr(mldsa87, "_provider", unavailable)
    with pytest.raises(PQCDependencyError):
        MLDSA87KeyPair.generate()
    # Verification returns False (a denial) rather than raising past the core.
    assert (
        signing_scheme.verify(b"body", "A" * mldsa87.SIGNATURE_CHARS, keypair.key_id) is False
    )
    with pytest.raises(TokenError):
        _mint(authority)

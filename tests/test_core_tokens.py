"""Capability tokens: one signed grant, single-use, verified fail-closed.

Guards invariants I1-I4 (see docs/invariants.md).
"""
import os
import sqlite3
import stat
import sys
import threading
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest

from asl.core.tokens import (
    MAX_FIELD_CHARS,
    BindingError,
    CapabilityToken,
    ClockRollbackError,
    ExpiredError,
    MalformedTokenError,
    NotYetValidError,
    ReplayError,
    RevokedError,
    SignatureError,
    SqliteConsumptionStore,
    StoreError,
    TokenAuthority,
    TokenError,
    core_key_path,
    core_state_dir,
    load_or_create_signing_key,
)

KEY = b"k" * 32
NOW = 1_000_000.0


def make_authority(tmp_path=None, *, with_store=True, clock=NOW):
    store = SqliteConsumptionStore(tmp_path / "consumed.db") if (with_store and tmp_path) else None
    return TokenAuthority(KEY, store=store, clock=lambda: clock), store


def mint(auth, **overrides):
    kwargs = dict(agent_id="agent-1", run_id="run-1", action="read_file",
                  arguments={"path": "/tmp/x"})
    kwargs.update(overrides)
    return auth.mint(**kwargs)


# ── happy path ──────────────────────────────────────────────────────────────

def test_mint_then_verify_and_consume_succeeds(tmp_path):
    auth, _ = make_authority(tmp_path)
    token = mint(auth)
    wire = token.to_wire()
    verified = auth.verify_and_consume(
        wire, agent_id="agent-1", run_id="run-1", action="read_file",
        arguments={"path": "/tmp/x"})
    assert verified.nonce == token.nonce
    assert verified.args_hash == token.args_hash


def test_token_round_trips_through_wire_form():
    auth, _ = make_authority()
    token = mint(auth)
    parsed = CapabilityToken.from_wire(token.to_wire())
    assert parsed.payload() == token.payload()
    assert parsed.signature == token.signature


def test_token_signed_fields_are_exactly_the_seven_required():
    auth, _ = make_authority()
    token = mint(auth)
    assert set(token.payload()) == {
        "agent_id", "run_id", "action", "args_hash",
        "issued_at", "expires_at", "nonce"}


# ── binding: wrong agent / run / action / arguments ─────────────────────────

def test_wrong_agent_is_denied():
    auth, _ = make_authority()
    token = mint(auth)
    with pytest.raises(BindingError):
        auth.verify(token.to_wire(), agent_id="agent-2", run_id="run-1",
                    action="read_file", arguments={"path": "/tmp/x"})


def test_wrong_run_is_denied():
    auth, _ = make_authority()
    token = mint(auth)
    with pytest.raises(BindingError):
        auth.verify(token.to_wire(), agent_id="agent-1", run_id="run-2",
                    action="read_file", arguments={"path": "/tmp/x"})


def test_wrong_action_is_denied():
    auth, _ = make_authority()
    token = mint(auth)
    with pytest.raises(BindingError):
        auth.verify(token.to_wire(), agent_id="agent-1", run_id="run-1",
                    action="delete_file", arguments={"path": "/tmp/x"})


def test_wrong_arguments_are_denied():
    auth, _ = make_authority()
    token = mint(auth)
    with pytest.raises(BindingError):
        auth.verify(token.to_wire(), agent_id="agent-1", run_id="run-1",
                    action="read_file", arguments={"path": "/etc/passwd"})


def test_uncanonicalisable_arguments_are_denied():
    auth, _ = make_authority()
    token = mint(auth)
    with pytest.raises(BindingError):
        auth.verify(token.to_wire(), agent_id="agent-1", run_id="run-1",
                    action="read_file", arguments={"path": float("nan")})


# ── signature ───────────────────────────────────────────────────────────────

def test_bad_signature_is_denied():
    auth, _ = make_authority()
    token = mint(auth)
    body, _sig = token.to_wire().split(".")
    forged = f"{body}.{'0' * 64}"
    with pytest.raises(SignatureError):
        auth.verify(forged, agent_id="agent-1", run_id="run-1",
                    action="read_file", arguments={"path": "/tmp/x"})


def test_another_authoritys_signature_does_not_verify():
    auth, _ = make_authority()
    other = TokenAuthority(b"j" * 32, clock=lambda: NOW)
    token = other.mint(agent_id="agent-1", run_id="run-1", action="read_file",
                       arguments={"path": "/tmp/x"})
    with pytest.raises(SignatureError):
        auth.verify(token.to_wire(), agent_id="agent-1", run_id="run-1",
                    action="read_file", arguments={"path": "/tmp/x"})


def test_an_agent_cannot_mint_and_widen_a_token():
    """Without the core key a widened payload has no valid signature."""
    auth, _ = make_authority()
    token = mint(auth)
    widened = dict(token.payload())
    widened["action"] = "delete_file"
    from asl.core.canonical import canonical_bytes
    import hmac
    import hashlib
    forged_sig = hmac.new(b"attacker-key", canonical_bytes(widened),
                          hashlib.sha256).hexdigest()
    import base64
    body = base64.urlsafe_b64encode(canonical_bytes(widened)).rstrip(b"=").decode()
    with pytest.raises(SignatureError):
        auth.verify(f"{body}.{forged_sig}", agent_id="agent-1", run_id="run-1",
                    action="delete_file", arguments={"path": "/tmp/x"})


# ── time ────────────────────────────────────────────────────────────────────

def test_expired_token_is_denied():
    auth, _ = make_authority()
    token = mint(auth, ttl_seconds=10.0)  # expires at NOW + 10
    with pytest.raises(ExpiredError):
        auth.verify(token.to_wire(), agent_id="agent-1", run_id="run-1",
                    action="read_file", arguments={"path": "/tmp/x"}, now=NOW + 10.0)


def test_not_yet_valid_token_is_denied():
    auth, _ = make_authority()
    token = mint(auth, issued_at=NOW + 50.0, ttl_seconds=100.0)
    with pytest.raises(NotYetValidError):
        auth.verify(token.to_wire(), agent_id="agent-1", run_id="run-1",
                    action="read_file", arguments={"path": "/tmp/x"}, now=NOW)


def test_clock_going_backwards_is_denied():
    auth, _ = make_authority()
    token = mint(auth, ttl_seconds=1000.0)
    auth.verify(token.to_wire(), agent_id="agent-1", run_id="run-1",
                action="read_file", arguments={"path": "/tmp/x"}, now=NOW + 10.0)
    with pytest.raises(ClockRollbackError):
        auth.verify(token.to_wire(), agent_id="agent-1", run_id="run-1",
                    action="read_file", arguments={"path": "/tmp/x"}, now=NOW + 5.0)


# ── malformed input ─────────────────────────────────────────────────────────

@pytest.mark.parametrize("wire", [
    "",
    "not-a-token",
    "onlyonepart",
    "a.b.c",
    "!!!.{}".format("0" * 64),
    "ZZZ." + "0" * 64,
    "a" * 40 + "." + "0" * 63,          # short signature
])
def test_malformed_wire_tokens_are_denied(wire):
    auth, _ = make_authority()
    with pytest.raises(MalformedTokenError):
        auth.verify(wire, agent_id="agent-1", run_id="run-1",
                    action="read_file", arguments={"path": "/tmp/x"})


def test_non_hex_signature_is_denied():
    """A 64-character signature that is not hex must fail closed."""
    auth, _ = make_authority()
    token = mint(auth)
    body, _sig = token.to_wire().split(".")
    with pytest.raises(TokenError):
        auth.verify(f"{body}.{'g' * 64}", agent_id="agent-1", run_id="run-1",
                    action="read_file", arguments={"path": "/tmp/x"})


def test_oversized_wire_token_is_denied():
    auth, _ = make_authority()
    with pytest.raises(MalformedTokenError):
        auth.verify("A" * 20000 + "." + "0" * 64, agent_id="agent-1", run_id="run-1",
                    action="read_file", arguments={"path": "/tmp/x"})


def test_non_json_payload_is_denied():
    import base64
    auth, _ = make_authority()
    body = base64.urlsafe_b64encode(b"not json at all").rstrip(b"=").decode()
    with pytest.raises(MalformedTokenError):
        auth.verify(f"{body}.{'0' * 64}", agent_id="agent-1", run_id="run-1",
                    action="read_file", arguments={"path": "/tmp/x"})


def test_payload_with_extra_fields_is_denied():
    import base64
    from asl.core.canonical import canonical_bytes
    auth, _ = make_authority()
    payload = mint(auth).payload()
    payload["extra"] = "smuggled"
    body = base64.urlsafe_b64encode(canonical_bytes(payload)).rstrip(b"=").decode()
    with pytest.raises(MalformedTokenError):
        auth.verify(f"{body}.{'0' * 64}", agent_id="agent-1", run_id="run-1",
                    action="read_file", arguments={"path": "/tmp/x"})


# ── single use ──────────────────────────────────────────────────────────────

def test_replay_is_denied(tmp_path):
    auth, _ = make_authority(tmp_path)
    wire = mint(auth).to_wire()
    auth.verify_and_consume(wire, agent_id="agent-1", run_id="run-1",
                            action="read_file", arguments={"path": "/tmp/x"})
    with pytest.raises(ReplayError):
        auth.verify_and_consume(wire, agent_id="agent-1", run_id="run-1",
                                action="read_file", arguments={"path": "/tmp/x"})


def test_consumption_is_recorded_atomically_under_concurrency(tmp_path):
    auth, _ = make_authority(tmp_path)
    wire = mint(auth).to_wire()
    barrier = threading.Barrier(16)

    def attempt(_):
        barrier.wait()
        try:
            auth.verify_and_consume(wire, agent_id="agent-1", run_id="run-1",
                                    action="read_file", arguments={"path": "/tmp/x"})
            return "ok"
        except ReplayError:
            return "replay"

    with ThreadPoolExecutor(max_workers=16) as pool:
        results = list(pool.map(attempt, range(16)))

    assert results.count("ok") == 1, results
    assert results.count("replay") == 15, results


def test_consumption_raises_replay_when_nonce_already_in_store(tmp_path):
    store = SqliteConsumptionStore(tmp_path / "consumed.db")
    store.consume("nonce-abc")
    with pytest.raises(ReplayError):
        store.consume("nonce-abc")


# ── store failure must deny ─────────────────────────────────────────────────

class _BrokenStore:
    def consume(self, nonce):
        raise sqlite3.OperationalError("disk I/O error")


class _ExplodingStore:
    def consume(self, nonce):
        raise RuntimeError("unexpected")


def test_database_error_during_consumption_denies(tmp_path):
    auth = TokenAuthority(KEY, store=_BrokenStore(), clock=lambda: NOW)
    with pytest.raises(StoreError):
        auth.verify_and_consume(mint(auth).to_wire(), agent_id="agent-1", run_id="run-1",
                                action="read_file", arguments={"path": "/tmp/x"})


def test_unexpected_store_error_denies(tmp_path):
    auth = TokenAuthority(KEY, store=_ExplodingStore(), clock=lambda: NOW)
    with pytest.raises(StoreError):
        auth.verify_and_consume(mint(auth).to_wire(), agent_id="agent-1", run_id="run-1",
                                action="read_file", arguments={"path": "/tmp/x"})


def test_no_store_configured_denies_consumption():
    auth = TokenAuthority(KEY, clock=lambda: NOW)
    with pytest.raises(StoreError):
        auth.verify_and_consume(mint(auth).to_wire(), agent_id="agent-1", run_id="run-1",
                                action="read_file", arguments={"path": "/tmp/x"})


# ── minting validation ──────────────────────────────────────────────────────

@pytest.mark.parametrize("field", ["agent_id", "run_id", "action"])
def test_mint_rejects_blank_identifiers(field):
    auth, _ = make_authority()
    with pytest.raises(TokenError):
        mint(auth, **{field: ""})


def test_mint_rejects_overlong_identifier():
    auth, _ = make_authority()
    with pytest.raises(TokenError):
        mint(auth, agent_id="a" * (MAX_FIELD_CHARS + 1))


def test_mint_rejects_non_positive_ttl():
    auth, _ = make_authority()
    with pytest.raises(TokenError):
        mint(auth, ttl_seconds=0)


def test_authority_rejects_short_key():
    with pytest.raises(TokenError):
        TokenAuthority(b"short")


# ── key material: outside the repo, 0600, never in repr ─────────────────────

def test_key_is_created_outside_the_repo_with_0600(tmp_path, monkeypatch):
    key_path = tmp_path / "state" / "core_signing.key"
    monkeypatch.setenv("ASL_CORE_KEY_PATH", str(key_path))
    key = load_or_create_signing_key()
    assert len(key) == 32
    assert key_path.exists()
    mode = stat.S_IMODE(key_path.stat().st_mode)
    if sys.platform != "win32":
        assert mode == 0o600
    repo_root = Path(__file__).resolve().parents[1]
    assert repo_root not in key_path.resolve().parents


def test_key_is_reused_not_regenerated(tmp_path, monkeypatch):
    key_path = tmp_path / "core_signing.key"
    monkeypatch.setenv("ASL_CORE_KEY_PATH", str(key_path))
    assert load_or_create_signing_key() == load_or_create_signing_key()


def test_key_file_never_prints_the_key(tmp_path, monkeypatch):
    key_path = tmp_path / "core_signing.key"
    monkeypatch.setenv("ASL_CORE_KEY_PATH", str(key_path))
    key = load_or_create_signing_key()
    text = key_path.read_text(encoding="ascii")
    assert key.hex() == text.strip()
    assert repr(key) == repr(bytes(key))
    assert key.hex() not in repr(key)


def test_key_path_defaults_to_the_state_dir(monkeypatch):
    monkeypatch.delenv("ASL_CORE_KEY_PATH", raising=False)
    monkeypatch.setenv("ASL_STATE_DIR", "/tmp/asl-state-xyz")
    assert core_key_path() == core_state_dir() / "core_signing.key"


def test_authority_repr_hides_the_key():
    auth, _ = make_authority()
    assert KEY.hex() not in repr(auth)
    assert "REDACTED" in repr(auth)


def test_signing_key_is_listed_in_gitignore():
    gitignore = Path(__file__).resolve().parents[1] / ".gitignore"
    text = gitignore.read_text(encoding="utf-8")
    assert "core_signing.key" in text


# ── revocation: the kill cascade's use of the core ──────────────────────────

def test_revoked_run_cannot_verify_or_consume(tmp_path):
    auth, _ = make_authority(tmp_path)
    token = mint(auth, run_id="run-kill")
    auth.revoke_run("run-kill", reason="budget")
    with pytest.raises(RevokedError):
        auth.verify(token.to_wire(), agent_id="agent-1", run_id="run-kill",
                    action="read_file", arguments={"path": "/tmp/x"})
    with pytest.raises(RevokedError):
        auth.verify_and_consume(token.to_wire(), agent_id="agent-1", run_id="run-kill",
                                action="read_file", arguments={"path": "/tmp/x"})


def test_revocation_is_scoped_to_one_run(tmp_path):
    auth, _ = make_authority(tmp_path)
    other = mint(auth, run_id="run-other")
    auth.revoke_run("run-kill")
    # A different run's token still verifies.
    auth.verify(other.to_wire(), agent_id="agent-1", run_id="run-other",
                action="read_file", arguments={"path": "/tmp/x"})


def test_revocation_survives_a_fresh_authority(tmp_path):
    """Revocation is durable: a new process reading the same store sees it."""
    auth, store = make_authority(tmp_path)
    auth.revoke_run("run-kill")
    revived = TokenAuthority(KEY, store=store, clock=lambda: NOW)
    token = CapabilityToken.from_wire(mint(auth, run_id="run-kill").to_wire())
    assert store.is_run_revoked("run-kill")
    with pytest.raises(RevokedError):
        revived.verify(token.to_wire(), agent_id="agent-1", run_id="run-kill",
                       action="read_file", arguments={"path": "/tmp/x"})


def test_revoke_without_a_store_fails_closed():
    auth, _ = make_authority()
    with pytest.raises(StoreError):
        auth.revoke_run("run-kill")


def test_a_revocation_store_read_error_denies(tmp_path, monkeypatch):
    auth, store = make_authority(tmp_path)
    token = mint(auth, run_id="run-kill")
    monkeypatch.setattr(store, "is_run_revoked", lambda run_id: (_ for _ in ()).throw(
        sqlite3.OperationalError("database is locked")))
    with pytest.raises(StoreError):
        auth.verify(token.to_wire(), agent_id="agent-1", run_id="run-kill",
                    action="read_file", arguments={"path": "/tmp/x"})


def test_is_run_revoked_treats_a_broken_store_as_revoked(tmp_path, monkeypatch):
    store = SqliteConsumptionStore(tmp_path / "consumed.db")
    monkeypatch.setattr(store, "_conn", lambda: (_ for _ in ()).throw(
        sqlite3.OperationalError("locked")))
    assert store.is_run_revoked("run-kill") is True


def test_revoke_requires_a_non_empty_run_id(tmp_path):
    auth, _ = make_authority(tmp_path)
    with pytest.raises(StoreError):
        auth.revoke_run("")


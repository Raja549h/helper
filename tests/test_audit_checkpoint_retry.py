"""Group 2, item 2.8 -- the audit checkpoint writer.

R1: every test here was written against the shipped code and failed before the
fix. On Windows an antivirus scan or a concurrent reader holds a file for a few
tens of milliseconds, and ``os.replace`` raises PermissionError for a write that
would have succeeded a moment later. A transient lock is not an audit failure,
but an unbounded retry is a hang and a swallowed error is a lost anchor.
"""

from __future__ import annotations

import contextlib
import os
import time
from pathlib import Path

import pytest

from asl.core import audit as core_audit
from asl.core.audit import AuditChain, _atomic_write

KEY = bytes.fromhex("00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff")


@pytest.fixture
def chain(tmp_path: Path) -> AuditChain:
    return AuditChain(tmp_path / "core_audit.jsonl", KEY, checkpoint_path=tmp_path / "cp.json")


def _head(chain: AuditChain) -> str:
    return chain.checkpoint_document()["checkpoint"]["head_hash"]


def test_a_transient_permission_error_on_replace_is_retried(monkeypatch, chain):
    """Two failed attempts then success must not be reported as an audit failure.

    The writer treated a Windows sharing violation as permanent, so the
    checkpoint anchor -- the defence against a truncated audit log -- silently
    stopped advancing.
    """
    real_replace = os.replace
    attempts = {"n": 0}

    def flaky(src, dst, *args, **kwargs):
        attempts["n"] += 1
        if attempts["n"] <= 2:
            raise PermissionError(5, "Access is denied (simulated scanner lock)")
        return real_replace(src, dst, *args, **kwargs)

    monkeypatch.setattr(os, "replace", flaky)
    chain.append("tool_call", n=1)

    assert attempts["n"] == 3
    assert chain.checkpoint_path.exists()
    assert core_audit.read_checkpoint(chain.checkpoint_path, KEY) == (1, _head(chain))


def test_a_persistent_permission_error_still_fails_closed(monkeypatch, chain):
    calls = {"n": 0}

    def always_denied(src, dst, *args, **kwargs):
        calls["n"] += 1
        raise PermissionError(5, "Access is denied")

    monkeypatch.setattr(os, "replace", always_denied)
    monkeypatch.setattr(time, "sleep", lambda *_: None)

    with pytest.raises(PermissionError):
        chain.append("tool_call", n=1)

    assert calls["n"] == 3, "retry must be bounded, not infinite"
    assert not chain.checkpoint_path.exists()
    leftovers = [p.name for p in chain.checkpoint_path.parent.glob(".asl-cp-*")]
    assert leftovers == [], f"temp file leaked: {leftovers}"


def test_retry_is_bounded_to_three_attempts_with_a_short_backoff(monkeypatch, chain):
    sleeps: list[float] = []
    calls = {"n": 0}

    def always_denied(src, dst, *args, **kwargs):
        calls["n"] += 1
        raise PermissionError(5, "Access is denied")

    monkeypatch.setattr(os, "replace", always_denied)
    monkeypatch.setattr(time, "sleep", lambda seconds: sleeps.append(seconds))

    with pytest.raises(PermissionError):
        chain.append("tool_call", n=1)

    assert calls["n"] == 3
    assert len(sleeps) == 2
    assert all(0 < s <= 0.2 for s in sleeps), sleeps
    assert sum(sleeps) <= 0.2


def test_other_os_errors_are_not_retried(monkeypatch, chain):
    """Only a sharing violation is transient; a full disk is not a race."""
    calls = {"n": 0}

    def always_enospc(src, dst, *args, **kwargs):
        calls["n"] += 1
        raise OSError(28, "No space left on device")

    monkeypatch.setattr(os, "replace", always_enospc)
    monkeypatch.setattr(time, "sleep", lambda *_: None)

    with pytest.raises(OSError):
        chain.append("tool_call", n=1)
    assert calls["n"] == 1


def test_a_permission_error_before_the_temp_file_exists_is_not_retried(
    monkeypatch, tmp_path: Path
):
    """Only the rename is a race; a denied directory is not, and must not spin."""
    calls = {"n": 0}

    def denied_mkstemp(*args, **kwargs):
        calls["n"] += 1
        raise PermissionError(5, "Access is denied")

    monkeypatch.setattr(core_audit.tempfile, "mkstemp", denied_mkstemp)
    monkeypatch.setattr(time, "sleep", lambda *_: None)

    with pytest.raises(PermissionError):
        _atomic_write(tmp_path / "cp.json", b"{}")
    assert calls["n"] == 1


def test_checkpoint_still_verifies_after_a_retried_write(monkeypatch, chain):
    real_replace = os.replace
    state = {"n": 0}

    def flaky(src, dst, *args, **kwargs):
        state["n"] += 1
        if state["n"] == 1:
            raise PermissionError(5, "simulated scanner lock")
        return real_replace(src, dst, *args, **kwargs)

    monkeypatch.setattr(os, "replace", flaky)
    for index in range(4):
        chain.append("tool_call", i=index)

    assert state["n"] == 5, "four checkpoint writes, one of them retried"
    status = chain.verify()
    assert status.ok is True, status.errors
    assert status.checkpoint_checked is True
    assert status.count == 4


@pytest.mark.parametrize("error_cls", [PermissionError, OSError])
def test_retry_never_leaves_a_partial_checkpoint(monkeypatch, tmp_path, error_cls):
    """The old checkpoint stays intact until the new one is fully on disk."""
    target = tmp_path / "cp.json"
    _atomic_write(target, b"original\n")
    original = target.read_bytes()

    def always_fail(src, dst, *args, **kwargs):
        raise error_cls(5, "denied")

    monkeypatch.setattr(os, "replace", always_fail)
    monkeypatch.setattr(time, "sleep", lambda *_: None)
    with contextlib.suppress(OSError):
        _atomic_write(target, b"replacement\n")

    assert target.read_bytes() == original
    assert list(tmp_path.glob(".asl-cp-*")) == []

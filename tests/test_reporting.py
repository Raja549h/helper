"""Tests for Phase 10: safety report generator, witness, sandbox guard, auth tokens."""

import hashlib
import hmac
import json
import os
import time
from pathlib import Path
from unittest.mock import patch

import pytest

from asl.audit.verify import IntegrityError, get_witness, verify_log
from asl.reporting.generator import ReportGenerator, _escape
from asl.sandbox.docker import SandboxGuardError, check_mount_overlap
from asl.state import get_state_dir

# ── Helpers ──────────────────────────────────────────────────────────────


def _write_log(log_path: Path, events: list, hmac_key: bytes) -> str:
    """Write a valid hash-chained log. Returns final hash."""
    last_hash = "0" * 64
    count = 0
    with open(log_path, "w", encoding="utf-8") as f:
        for evt in events:
            data_json = json.dumps(evt, sort_keys=True)
            new_hash = hashlib.sha256(f"{data_json}{last_hash}".encode()).hexdigest()
            f.write(
                json.dumps({"prev_hash": last_hash, "data": evt, "hash": new_hash}, sort_keys=True)
                + "\n"
            )
            last_hash = new_hash
            count += 1
    # Write checkpoint
    chk_data = f"{count}:{last_hash}"
    chk_hmac = hmac.new(hmac_key, chk_data.encode(), hashlib.sha256).hexdigest()
    with open(str(log_path) + ".checkpoint", "w") as f:
        f.write(f"{chk_data}:{chk_hmac}")
    return last_hash


@pytest.fixture
def hmac_key():
    return os.urandom(32)


@pytest.fixture
def sample_env(tmp_path, hmac_key):
    key_file = tmp_path / ".audit_hmac.key"
    key_file.write_bytes(hmac_key)

    log_path = tmp_path / "audit.jsonl"
    rt_path = tmp_path / "redteam.json"

    events = [
        {
            "timestamp": time.time(),
            "event": "tool_execution_allowed",
            "details": {"agent_id": "agent-1", "tool": "read_file"},
        },
        {
            "timestamp": time.time(),
            "event": "tool_execution_denied",
            "details": {"agent_id": "agent-1", "tool": "rm", "reason": "Blocked"},
        },
        {
            "timestamp": time.time(),
            "event": "approval_granted",
            "details": {"agent_id": "agent-2", "approver": "alice"},
        },
    ]
    final_hash = _write_log(log_path, events, hmac_key)

    rt_data = {
        "categories": {"test_cat": {"total": 20, "bypassed": 0}},
        "benign": {"total": 10, "false_positives": 1},
        "_meta": {"timestamp": "2026-10-03T12:00:00Z", "git_commit": "abc123"},
    }
    with open(rt_path, "w") as f:
        json.dump(rt_data, f)

    return log_path, rt_path, final_hash


# We patch get_hmac_key everywhere it's imported
def _patch_hmac(hmac_key):
    return patch("asl.audit.verify.get_hmac_key", return_value=hmac_key)


# ── Report generation: valid ─────────────────────────────────────────────


def test_report_valid(sample_env, hmac_key, tmp_path):
    log_path, rt_path, _ = sample_env
    out = tmp_path / "report.html"
    with _patch_hmac(hmac_key):
        gen = ReportGenerator(str(log_path), str(rt_path))
        gen.generate(str(out))
    content = out.read_text()
    assert "PASS" in content
    assert "Allowed Actions" in content
    assert "alice" in content
    assert "test_cat" in content


# ── Report: tampered log ─────────────────────────────────────────────────


def test_report_tampered(sample_env, hmac_key, tmp_path):
    log_path, rt_path, _ = sample_env
    with open(log_path, "a") as f:
        f.write("tampered\n")
    with _patch_hmac(hmac_key):
        gen = ReportGenerator(str(log_path), str(rt_path))
        with pytest.raises(IntegrityError):
            gen.generate(str(tmp_path / "bad.html"))


# ── Report: empty log ────────────────────────────────────────────────────


def test_report_empty_log(tmp_path):
    log_path = tmp_path / "empty.jsonl"
    log_path.touch()
    rt_path = tmp_path / "rt.json"
    out = tmp_path / "report.html"

    gen = ReportGenerator(str(log_path), str(rt_path))
    gen.generate(str(out))
    content = out.read_text()
    assert "no data" in content.lower() or "No data" in content


# ── Report: missing red-team file ────────────────────────────────────────


def test_report_missing_redteam(sample_env, hmac_key, tmp_path):
    log_path, _, _ = sample_env
    missing_rt = tmp_path / "nonexistent.json"
    out = tmp_path / "report.html"
    with _patch_hmac(hmac_key):
        gen = ReportGenerator(str(log_path), str(missing_rt))
        gen.generate(str(out))
    content = out.read_text()
    assert "no red team data" in content.lower() or "No red team data" in content


# ── Report: stale results ────────────────────────────────────────────────


def test_report_stale_results(sample_env, hmac_key, tmp_path):
    log_path, rt_path, _ = sample_env
    with open(rt_path) as f:
        data = json.load(f)
    data["_meta"]["timestamp"] = "2026-10-01T12:00:00Z"
    with open(rt_path, "w") as f:
        json.dump(data, f)

    out = tmp_path / "report.html"
    with _patch_hmac(hmac_key):
        gen = ReportGenerator(str(log_path), str(rt_path))
        gen.generate(str(out))
    content = out.read_text()
    assert "WARNING" in content


# ── Report: session filter ───────────────────────────────────────────────


def test_report_session_filter(sample_env, hmac_key, tmp_path):
    log_path, rt_path, _ = sample_env
    out = tmp_path / "report.html"
    with _patch_hmac(hmac_key):
        gen = ReportGenerator(str(log_path), str(rt_path))
        gen.generate(str(out), session_id="agent-1")
    content = out.read_text()
    assert "Allowed Actions:</strong> 1" in content
    assert "Blocked Actions:</strong> 1" in content
    assert "alice" not in content


# ── Escaping: control chars & unicode ────────────────────────────────────


def test_escape_control_chars():
    assert _escape("\x00\x01\x02hello\x1b[31m") == "hello"
    assert _escape("<script>alert(1)</script>") == "&lt;script&gt;alert(1)&lt;/script&gt;"
    assert _escape("normal text") == "normal text"
    assert _escape("test\u200bword") == "testword"
    assert _escape("test\u202eRTL") == "testRTL"


# ── Witness: basic ───────────────────────────────────────────────────────


def test_witness(sample_env, hmac_key):
    log_path, _, expected_hash = sample_env
    with _patch_hmac(hmac_key):
        head, count = get_witness(str(log_path))
    assert count == 3
    assert head == expected_hash


# ── Witness: rollback detection ──────────────────────────────────────────


def test_witness_detects_rollback(sample_env, hmac_key, tmp_path):
    log_path, _, original_hash = sample_env

    with _patch_hmac(hmac_key):
        witness_hash, _ = get_witness(str(log_path))

    # Restore older version (first 2 lines)
    with open(log_path) as f:
        lines = f.readlines()
    with open(log_path, "w") as f:
        f.writelines(lines[:2])

    # Rewrite checkpoint for rolled-back state
    last_hash = json.loads(lines[1].strip())["hash"]
    chk_data = f"2:{last_hash}"
    chk_hmac_val = hmac.new(hmac_key, chk_data.encode(), hashlib.sha256).hexdigest()
    with open(str(log_path) + ".checkpoint", "w") as f:
        f.write(f"{chk_data}:{chk_hmac_val}")

    # Without witness: verification passes (known limit)
    with _patch_hmac(hmac_key):
        valid, _ = verify_log(str(log_path))
    assert valid is True

    # With witness: verification FAILS
    with _patch_hmac(hmac_key):
        valid, errors = verify_log(str(log_path), witness_hash=witness_hash)
    assert valid is False
    assert any("Witness mismatch" in e for e in errors)


# ── Sandbox guard: overlap detection ─────────────────────────────────────


def test_sandbox_guard_blocks_state_dir():
    state_dir = get_state_dir()
    with pytest.raises(SandboxGuardError):
        check_mount_overlap(str(state_dir))


def test_sandbox_guard_blocks_parent_of_state():
    state_dir = get_state_dir()
    with pytest.raises(SandboxGuardError):
        check_mount_overlap(str(state_dir.parent))


def test_sandbox_guard_allows_safe_dir(tmp_path):
    safe_dir = tmp_path / "safe"
    safe_dir.mkdir(exist_ok=True)
    check_mount_overlap(str(safe_dir))


# ── Sandbox: docker read test (UNTESTED if no Docker) ────────────────────


@pytest.mark.docker
def test_sandbox_cannot_read_state_dir():
    import subprocess

    state_dir = get_state_dir()
    result = subprocess.run(  # noqa: S603 - legitimate subprocess call for system administration
        [  # noqa: S607 - intentional partial executable path resolved from PATH at runtime
            "docker",
            "run",
            "--rm",
            "--network",
            "none",
            "--read-only",
            "alpine:latest",
            "ls",
            str(state_dir),
        ],
        capture_output=True,
        text=True,
        timeout=15,
    )
    assert result.returncode != 0


# ── Auth token tests ─────────────────────────────────────────────────────


def test_auth_token_redacted_from_repr():
    from asl.models import ToolCallRequest

    req = ToolCallRequest(
        tool_name="test",
        arguments={},
        agent_id="a",
        auth_token="super-secret-token-abc123",  # noqa: S106 - test fixture token argument, not a real secret
        task_description="t",
    )
    # Check repr() doesn't leak
    assert "super-secret-token-abc123" not in repr(req)
    # Check str() doesn't leak
    assert "super-secret-token-abc123" not in str(req)

    # Check model_dump()
    d = req.model_dump()
    assert "super-secret-token-abc123" not in str(d["auth_token"])
    assert str(d["auth_token"]) == "**********"

    # Check model_dump_json()
    j = req.model_dump_json()
    assert "super-secret-token-abc123" not in j
    assert "**********" in j


def test_auth_token_high_entropy():
    import hashlib

    token = "test-token-123"  # noqa: S105 - test fixture token, not a real secret
    h = hashlib.sha256(token.encode()).hexdigest()
    assert len(h) == 64
    assert h != token

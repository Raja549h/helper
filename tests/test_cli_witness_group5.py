"""Regression tests for Group 5, item 5.1: cli.py witness-remote and witness --auto.

Defects fixed:
- user_host validated with ^[A-Za-z0-9._-]+@[A-Za-z0-9._-]+$ (no leading "-")
- remote path validated
- ssh uses BatchMode=yes, StrictHostKeyChecking=yes, shell=False, timeout
- remote path is shlex.quote'd (no injection via ; rm -rf etc.)
- extra colons in the path are tolerated (split on first colon only)
- the fetched remote anchor is *compared* with the local chain, rather than being
  printed beside "Local verification passed. (Not full audit comparison yet)" --
  an operator who read that line believed a check had run when none had
- failures echo a fixed reason, never ``str(e)``: an ssh exception's message
  carries the argv, and the argv carries the remote sink path
"""

import shlex
from unittest import mock

import pytest
from click.testing import CliRunner

from asl.cli import _parse_remote_anchor, _parse_remote_spec, _ssh_cmd, main


@pytest.fixture
def runner():
    return CliRunner()


def test_parse_remote_spec_valid():
    user_host, path = _parse_remote_spec("alice@backup.example.com:/var/log/asl/audit.jsonl")
    assert user_host == "alice@backup.example.com"
    assert path == "/var/log/asl/audit.jsonl"


def test_parse_remote_spec_tolerates_extra_colons_in_path():
    user_host, path = _parse_remote_spec("bob@host.example.com:/C:/Users/bob/logs/audit.jsonl")
    assert user_host == "bob@host.example.com"
    assert path == "/C:/Users/bob/logs/audit.jsonl"


def test_parse_remote_spec_rejects_leading_dash_user():
    # Leading dash on the user part is rejected first (before the regex),
    # because ssh would interpret it as an option.
    with pytest.raises(ValueError, match="must not start with '-'"):
        _parse_remote_spec("-oProxyCommand=evil@host.example.com:/path")


def test_parse_remote_spec_rejects_missing_path():
    with pytest.raises(ValueError, match="non-empty path"):
        _parse_remote_spec("alice@host.example.com:")


def test_parse_remote_spec_rejects_missing_colon():
    with pytest.raises(ValueError, match="include a :/path component"):
        _parse_remote_spec("alice@host.example.com")


def test_parse_remote_spec_rejects_empty():
    with pytest.raises(ValueError):
        _parse_remote_spec("")
    with pytest.raises(ValueError):
        _parse_remote_spec(None)


def test_ssh_cmd_uses_batchmode_and_strict_host_key():
    cmd = _ssh_cmd("alice@host.example.com", "/var/log/audit.jsonl", tail=True)
    assert "-o" in cmd
    assert "BatchMode=yes" in cmd
    assert "StrictHostKeyChecking=yes" in cmd
    assert "--" in cmd
    assert "alice@host.example.com" in cmd


def test_ssh_cmd_quotes_remote_path():
    cmd = _ssh_cmd("alice@host.example.com", "/var/log/audit; rm -rf /.jsonl", tail=False)
    quoted = shlex.quote("/var/log/audit; rm -rf /.jsonl")
    assert any(quoted in part for part in cmd)


def test_shlex_quote_prevents_injection():
    dangerous = "/var/log/audit.jsonl; rm -rf /"
    quoted = shlex.quote(dangerous)
    assert quoted == "'/var/log/audit.jsonl; rm -rf /'"


def test_witness_remote_rejects_leading_dash_user(runner):
    # Use --opt=value syntax so Click doesn't interpret the leading "-" as an option
    result = runner.invoke(main, ["verify", "--witness-remote=-oProxyCommand=evil@x:/path"], standalone_mode=False)
    assert result.exit_code != 0
    assert "must not start with" in str(result.output) or "must match user@host" in str(result.output)


# ── the anchor the sink holds ───────────────────────────────────────────────


def _head(count: int) -> str:
    """A 64-hex stand-in for a chain head, distinct per count."""
    return f"{count:064x}"


def test_parse_remote_anchor_reads_count_and_head():
    assert _parse_remote_anchor(f"7,{_head(7)}\n") == (7, _head(7))


def test_parse_remote_anchor_uses_the_last_line_of_the_sink():
    """A hand-appended sink holds every anchor; the newest one is the claim."""
    text = f"1,{_head(1)}\n2,{_head(2)}\n"
    assert _parse_remote_anchor(text) == (2, _head(2))


@pytest.mark.parametrize(
    "text",
    [
        "",
        "\n\n",
        "not-an-anchor",
        "7",
        f"{_head(7)},7",  # fields swapped: the count is not a number
        f"seven,{_head(7)}",
        f"-3,{_head(3)}",
        f"3,{_head(3)[:63]}",  # head too short to be a digest
        f"3,zz{_head(3)[2:]}",  # not hex
        f"3,{_head(3)},extra",
    ],
)
def test_parse_remote_anchor_rejects_anything_else(text):
    with pytest.raises(ValueError):
        _parse_remote_anchor(text)


# ── the fetched anchor is actually compared with the local chain ────────────


@pytest.fixture
def chain(tmp_path, monkeypatch):
    """A real keyed chain in a temp state dir; returns (path, {count: head})."""
    from asl.audit.chain import PayloadChain
    from asl.state import get_hmac_key

    state = tmp_path / "state"
    state.mkdir()
    monkeypatch.setenv("ASL_STATE_DIR", str(state))
    monkeypatch.setenv("ASL_INSECURE_KEYRING_FALLBACK", "1")
    log_path = state / "asl_audit.jsonl"
    built = PayloadChain(log_path, get_hmac_key())
    heads = {}
    for index in range(3):
        entry = built.append_payload(
            "gate_call",
            {"timestamp": 1730000000.0 + index, "event": "gate_call", "details": {"i": index}},
        )
        heads[index + 1] = entry["hash"]
    return log_path, heads


def test_a_stale_anchor_still_verifies_the_prefix_it_anchored(chain):
    """The sink holds the anchor as of the last ship; the log has grown since.

    Head equality would call that a mismatch and an operator would read it as
    tampering. The claim an anchor supports is "the first N entries are these",
    so that is what is checked.
    """
    from asl.audit.verify import verify_log

    log_path, heads = chain
    is_valid, messages = verify_log(log_path, witness_anchor=(2, heads[2]))
    assert is_valid, messages
    assert verify_log(log_path, witness_hash=heads[2])[0] is False, (
        "head-equality is the wrong test for a stale anchor; it must still fail "
        "so the two forms stay distinguishable"
    )


def test_an_anchor_over_rewritten_history_fails(chain):
    from asl.audit.verify import verify_log

    log_path, heads = chain
    tampered = "0" * 64
    is_valid, messages = verify_log(log_path, witness_anchor=(2, tampered))
    assert is_valid is False
    assert any("witness" in m.lower() for m in messages), messages


def test_an_anchor_longer_than_the_log_is_truncation(chain):
    from asl.audit.chain import GENESIS_HASH
    from asl.audit.verify import verify_log

    log_path, heads = chain
    is_valid, messages = verify_log(log_path, witness_anchor=(9, heads[3]))
    assert is_valid is False
    assert any("truncat" in m.lower() for m in messages), messages
    # the anchor is compared with a digest, so a genesis-shaped 0-entry anchor is
    # rejected rather than silently accepted
    assert verify_log(log_path, witness_anchor=(3, GENESIS_HASH))[0] is False


def _failing_run(exc):
    """Patch subprocess.run so it raises, and report what the CLI echoed."""
    with mock.patch("subprocess.run", side_effect=exc), mock.patch("asl.audit.verify.verify_log") as vl:
        result = CliRunner().invoke(
            main, ["verify", "--witness-remote", "alice@host.example.com:/var/log/a.jsonl"],
            standalone_mode=False,
        )
    assert vl.called is False, "a failed ssh must not be reported as a verified chain"
    return result


def test_verify_remote_does_not_echo_exception_detail():
    """R3: the ssh failure is named, its message is not repeated.

    ``subprocess`` exception messages contain the argv -- and the argv contains
    the remote sink path, which the operator may not have consented to disclose.
    """
    import subprocess as _sp

    secret_detail = "Permission denied for /home/alice/private/audit.jsonl from ssh"
    for exc in (
        _sp.CalledProcessError(255, ["ssh", "alice@host.example.com:/home/alice/private"]),
        _sp.TimeoutExpired("ssh", 10),
        OSError(secret_detail),
    ):
        if isinstance(exc, _sp.CalledProcessError):
            exc.stderr = secret_detail.encode()
            exc.output = secret_detail.encode()
        result = _failing_run(exc)
        assert result.exit_code == 1
        out = str(result.output)
        for fragment in ("alice@host.example.com", "/home/alice/private", secret_detail, "Traceback"):
            assert fragment not in out, (type(exc).__name__, out)
        assert "Failed" in out or "failed" in out, (type(exc).__name__, out)


def test_verify_remote_passes_the_fetched_anchor_to_the_verifier(chain, monkeypatch):
    from asl.audit.verify import verify_log as real_verify_log

    log_path, heads = chain
    monkeypatch.setattr("asl.audit.verify.resolve_log_path", lambda path=None: log_path)
    calls = []

    def spy(*args, **kwargs):
        calls.append((args, kwargs))
        return real_verify_log(*args, **kwargs)

    completed = mock.Mock(stdout=f"2,{heads[2]}\n", returncode=0)
    with mock.patch("subprocess.run", return_value=completed), mock.patch(
        "asl.audit.verify.verify_log", side_effect=spy
    ):
        result = CliRunner().invoke(
            main, ["verify", "--witness-remote", "alice@host.example.com:/var/log/a.jsonl"],
            standalone_mode=False,
        )
    assert result.exit_code == 0, result.output
    assert calls, "the fetched witness was never compared with anything"
    anchor = calls[0][1]["witness_anchor"]
    assert anchor == (2, heads[2]), calls
    assert "Not full audit comparison yet" not in result.output
    assert "2" in result.output


def test_verify_remote_fails_closed_when_the_anchor_disagrees(chain, monkeypatch):
    """The real verifier, over the real chain, with an anchor that does not fit.

    Nothing is stubbed here but ssh: an off-box anchor naming the wrong head at
    that count must end in a non-zero exit and the reason, not a green line.
    """
    log_path, heads = chain
    monkeypatch.setattr("asl.audit.verify.resolve_log_path", lambda path=None: log_path)
    completed = mock.Mock(stdout=f"2,{heads[1]}\n", returncode=0)
    with mock.patch("subprocess.run", return_value=completed):
        result = CliRunner().invoke(
            main, ["verify", "--witness-remote", "alice@host.example.com:/var/log/a.jsonl"],
            standalone_mode=False,
        )
    assert result.exit_code == 1, result.output
    assert "witness mismatch" in result.output.lower(), result.output


def test_verify_remote_agrees_with_an_anchor_over_a_grown_chain(chain, monkeypatch):
    log_path, heads = chain
    monkeypatch.setattr("asl.audit.verify.resolve_log_path", lambda path=None: log_path)
    completed = mock.Mock(stdout=f"3,{heads[3]}\n", returncode=0)
    with mock.patch("subprocess.run", return_value=completed):
        result = CliRunner().invoke(
            main, ["verify", "--witness-remote", "alice@host.example.com:/var/log/a.jsonl"],
            standalone_mode=False,
        )
    assert result.exit_code == 0, result.output
    assert "Witness agrees with the local chain" in result.output


def test_verify_remote_catches_a_log_cut_below_the_anchor(chain, monkeypatch):
    """Truncation the local checkpoint cannot see: the off-box anchor says more."""
    log_path, heads = chain
    monkeypatch.setattr("asl.audit.verify.resolve_log_path", lambda path=None: log_path)
    lines = log_path.read_text(encoding="utf-8").splitlines()[:2]
    log_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    # re-anchor the truncated prefix so the *checkpoint* is not what objects
    from asl.state import get_hmac_key

    (log_path.parent / "asl_audit.jsonl.checkpoint").write_text(
        _legacy_checkpoint(log_path, get_hmac_key(), 2), encoding="utf-8"
    )
    completed = mock.Mock(stdout=f"3,{heads[3]}\n", returncode=0)
    with mock.patch("subprocess.run", return_value=completed):
        result = CliRunner().invoke(
            main, ["verify", "--witness-remote", "alice@host.example.com:/var/log/a.jsonl"],
            standalone_mode=False,
        )
    assert result.exit_code == 1, result.output
    assert "truncat" in result.output.lower(), result.output


def _legacy_checkpoint(log_path, key, count):
    import hashlib
    import hmac as hmac_module
    import json

    head = str(json.loads(log_path.read_text(encoding="utf-8").splitlines()[count - 1])["hash"])
    mac = hmac_module.new(key, f"{count}:{head}".encode(), hashlib.sha256).hexdigest()
    return f"{count}:{head}:{mac}"


def test_verify_remote_rejects_a_garbage_sink_line_without_calling_the_verifier():
    completed = mock.Mock(stdout="0000not-a-chain-anchor\n", returncode=0)
    with mock.patch("subprocess.run", return_value=completed), mock.patch(
        "asl.audit.verify.verify_log"
    ) as vl:
        result = CliRunner().invoke(
            main, ["verify", "--witness-remote", "alice@host.example.com:/var/log/a.jsonl"],
            standalone_mode=False,
        )
    assert result.exit_code == 1, result.output
    assert vl.called is False, "an unparsable anchor must not be reported as a pass"


def test_a_refused_spec_never_starts_ssh():
    with mock.patch("subprocess.run") as run:
        result = CliRunner().invoke(
            main, ["verify", "--witness-remote", "-oProxyCommand=evil@x:/p"],
            standalone_mode=False,
        )
    assert result.exit_code == 1, result.output
    assert run.called is False


def test_ssh_is_called_without_a_shell_and_with_a_deadline():
    completed = mock.Mock(stdout=f"1,{_head(1)}\n", returncode=0)
    with mock.patch("subprocess.run", return_value=completed) as run, mock.patch(
        "asl.audit.verify.verify_log", return_value=(True, ["Verified 1 entries successfully."])
    ):
        CliRunner().invoke(
            main, ["verify", "--witness-remote", "alice@host.example.com:/var/log/a.jsonl"],
            standalone_mode=False,
        )
    assert run.called
    args, kwargs = run.call_args
    assert kwargs.get("shell") in (None, False)
    assert kwargs.get("timeout") == 10
    assert isinstance(args[0], list)


# ── witness --auto ships to a validated sink only ──────────────────────────


def _auto(state_path, sink, run_mock):
    from types import SimpleNamespace

    (state_path / "asl_audit.jsonl").write_text("", encoding="utf-8")
    with mock.patch("subprocess.run", run_mock), mock.patch(
        "asl.config.get_config", return_value=SimpleNamespace(witness_remote_sink=sink)
    ), mock.patch("asl.audit.verify.get_witness", return_value=("a" * 64, 3)):
        result = CliRunner().invoke(main, ["witness", "--auto"], standalone_mode=False)
    return result


def test_witness_auto_ships_count_and_head_over_stdin(tmp_path, monkeypatch):
    state = tmp_path / "state"
    state.mkdir()
    monkeypatch.setenv("ASL_STATE_DIR", str(state))
    captured = mock.Mock(return_value=mock.Mock(returncode=0))
    result = _auto(state, "alice@host.example.com:/var/log/a.jsonl", captured)
    assert result.exit_code == 0, result.output
    assert captured.called
    args, kwargs = captured.call_args
    assert kwargs.get("input") == b"3," + b"a" * 64 + b"\n", kwargs
    assert kwargs.get("shell") in (None, False)
    assert kwargs.get("timeout") == 10
    assert any(part.endswith("cat >> /var/log/a.jsonl") for part in args[0])


def test_witness_auto_refuses_an_unvalidated_sink(tmp_path, monkeypatch):
    state = tmp_path / "state"
    state.mkdir()
    monkeypatch.setenv("ASL_STATE_DIR", str(state))
    calls = []
    result = _auto(state, "-oProxyCommand=evil@x:/p", lambda *a, **k: calls.append(a))
    assert result.exit_code == 1, result.output
    assert calls == []


def test_witness_auto_does_not_echo_the_failure_detail(tmp_path, monkeypatch):
    import subprocess as _sp

    state = tmp_path / "state"
    state.mkdir()
    monkeypatch.setenv("ASL_STATE_DIR", str(state))

    # What ssh would have quoted back: an identity file and a sink path that is
    # not the configured one. Neither belongs in the operator's terminal.
    def boom(*args, **kwargs):
        raise _sp.TimeoutExpired(
            "ssh -i /home/operator/.ssh/id_ed25519 alice@host.example.com:/srv/witness/a.jsonl", 10
        )

    result = _auto(state, "alice@host.example.com:/var/log/a.jsonl", boom)
    assert result.exit_code == 1, result.output
    assert "id_ed25519" not in result.output
    assert "/srv/witness" not in result.output
    assert "Traceback" not in result.output

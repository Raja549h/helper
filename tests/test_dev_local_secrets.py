"""Group 3 (R1, #27): the dev secrets file is private, atomic and race-safe.

Defects fixed:
* ``.dev_secrets.env`` sat directly in the state dir, next to the audit log, so
  anything that reads or exports the audit trail reads the HMAC key too.
* it was created with a plain ``open(..., "w")`` (umask mode, world-readable
  until a chmod that nobody checks) and rewritten in place, so a crash mid-write
  loses every stored secret.
* ``contextlib.suppress(Exception)`` around the chmod meant a failed hardening
  was invisible.
* two processes starting together both found no key, both generated one, and
  the last writer won -- the first process keeps signing with a key that no
  longer exists on disk.
"""

import os
import re
import stat
import threading
from pathlib import Path

import pytest

from asl.adapters.secrets.dev_local import DevLocalSecretsBackend

IS_WINDOWS = os.name == "nt"


@pytest.fixture
def backend(tmp_path, monkeypatch):
    state = tmp_path / "state"
    state.mkdir()
    monkeypatch.setenv("ASL_STATE_DIR", str(state))
    return DevLocalSecretsBackend(state_dir=state)


def test_secrets_do_not_live_next_to_the_audit_log(backend, tmp_path):
    state = tmp_path / "state"
    assert backend.secrets_file.parent != state, (
        "the secrets file is in the same directory as the audit log"
    )
    assert state in backend.secrets_file.parents
    assert backend.secrets_dir == backend.secrets_file.parent


def test_secrets_directory_is_owner_only(backend):
    backend.secrets_dir.mkdir(parents=True, exist_ok=True)
    if IS_WINDOWS:
        pytest.skip("directory mode 0700 is a POSIX concept; Windows uses ACLs (icacls)")
    mode = stat.S_IMODE(os.stat(backend.secrets_dir).st_mode)
    assert mode == 0o700, f"secrets dir is {oct(mode)}, expected 0700"


def test_secrets_file_is_owner_only(backend):
    if IS_WINDOWS:
        pytest.skip("file mode 0600 is a POSIX concept; Windows uses ACLs (icacls)")
    backend.set_secret_sync("global", "audit_hmac_key", "ab" * 32)
    mode = stat.S_IMODE(os.stat(backend.secrets_file).st_mode)
    assert mode == 0o600, f"secrets file is {oct(mode)}, expected 0600"


def test_created_exclusively_and_written_atomically(backend, monkeypatch):
    opened_with = []
    real_open = os.open

    def recording_open(path, flags, *args, **kwargs):
        opened_with.append(flags)
        return real_open(path, flags, *args, **kwargs)

    replaced = []
    real_replace = os.replace

    def recording_replace(src, dst):
        replaced.append((Path(src).name, Path(dst).name))
        return real_replace(src, dst)

    monkeypatch.setattr(os, "open", recording_open)
    monkeypatch.setattr(os, "replace", recording_replace)

    backend.set_secret_sync("global", "audit_hmac_key", "ab" * 32)

    assert any(flags & os.O_CREAT and flags & os.O_EXCL for flags in opened_with), (
        "the private file is not created with O_CREAT|O_EXCL"
    )
    assert replaced, "the secrets file is rewritten in place instead of replaced"
    assert backend.get_secret_sync("global", "audit_hmac_key") == "ab" * 32


def test_no_temp_files_are_left_behind(backend):
    backend.set_secret_sync("global", "audit_hmac_key", "ab" * 32)
    backend.set_secret_sync("global", "another", "cd" * 32)
    stragglers = [p.name for p in backend.secrets_dir.iterdir() if re.search(r"\.tmp|\.asl-", p.name)]
    assert stragglers == []


def test_concurrent_writes_do_not_lose_secrets(backend):
    """Read-modify-write without a lock drops whichever secret landed first."""
    errors = []

    def writer(index):
        try:
            backend.set_secret_sync("tenant", f"key_{index}", f"value_{index}")
        except Exception as exc:  # pragma: no cover - surfaced by the assertion below
            errors.append(exc)

    threads = [threading.Thread(target=writer, args=(index,)) for index in range(8)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()

    assert errors == []
    for index in range(8):
        assert backend.get_secret_sync("tenant", f"key_{index}") == f"value_{index}"


def test_a_failed_hardening_is_not_suppressed(backend, monkeypatch, tmp_path):
    """POSIX: a chmod that fails must raise, not vanish into a suppress()."""
    if IS_WINDOWS:
        pytest.skip("icacls best-effort path is covered by test_windows_hardening_is_attempted")

    def refuse(*args, **kwargs):
        raise PermissionError(1, "chmod refused")

    target = backend.secrets_file.parent
    target.mkdir(parents=True, exist_ok=True)
    monkeypatch.setattr(os, "chmod", refuse)
    with pytest.raises(OSError):
        backend.set_secret_sync("global", "audit_hmac_key", "ab" * 32)


def test_windows_hardening_is_attempted(backend, monkeypatch):
    """Windows has no chmod: the documented path is a best-effort icacls grant."""
    import subprocess

    if not IS_WINDOWS:
        pytest.skip("icacls only exists on Windows")

    calls = []
    real_run = subprocess.run

    def recording_run(cmd, *args, **kwargs):
        calls.append(cmd)
        return real_run(cmd, *args, **kwargs)

    monkeypatch.setattr(subprocess, "run", recording_run)
    backend.set_secret_sync("global", "audit_hmac_key", "ab" * 32)
    assert any("icacls" in " ".join(map(str, cmd)) for cmd in calls), (
        "the Windows path must attempt an ACL grant, not skip hardening silently"
    )


# ---------------------------------------------------------------------------
# the first-start key race in state.get_hmac_key
# ---------------------------------------------------------------------------


def test_hmac_key_race_converges_on_one_key(tmp_path, monkeypatch):
    from asl import state

    monkeypatch.setenv("ASL_STATE_DIR", str(tmp_path))
    for name in ("_hmac_key_cache", "_HMAC_KEY_CACHE"):
        if hasattr(state, name):
            monkeypatch.delattr(state, name, raising=False)

    counter = itertools_count()

    def fake_urandom(size):
        index = next(counter)
        return bytes([index % 251]) * size

    monkeypatch.setattr(os, "urandom", fake_urandom)

    results = []
    errors = []

    def worker():
        try:
            results.append(state.get_hmac_key())
        except Exception as exc:  # pragma: no cover - surfaced below
            errors.append(exc)

    threads = [threading.Thread(target=worker) for _ in range(6)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()

    assert errors == []
    assert len(set(results)) == 1, f"each process minted its own key: {len(set(results))} keys"


def test_hmac_key_is_stable_across_calls(tmp_path, monkeypatch):
    from asl import state

    monkeypatch.setenv("ASL_STATE_DIR", str(tmp_path))
    first = state.get_hmac_key()
    second = state.get_hmac_key()
    assert first == second
    assert len(first) == 32


def itertools_count():
    import itertools

    return itertools.count(1)

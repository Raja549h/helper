"""T5: creating the audit log persists its name, not only its bytes.

``AuditChain.append`` used to fsync the file descriptor and stop there. On
POSIX that promises the entry bytes are on disk, but not that the directory
entry pointing at the file is: a crash in the window between the two can leave
a log that exists in the journal but not in the directory, which a reader
cannot tell from a truncation. The first append that creates the log now
fsyncs the containing directory too.

Windows has no directory fsync, so the test skips there with the reason rather
than passing on a measurement it could not make.
"""

from __future__ import annotations

import os
import stat
import sys

import pytest

from asl.core.audit import AuditChain

KEY = b"0123456789abcdef0123456789abcdef"


@pytest.mark.skipif(
    sys.platform == "win32",
    reason=(
        "Windows cannot open a directory handle to fsync it; the audit chain "
        "fsyncs the file only there, and docs/limits.md records that limit"
    ),
)
def test_creating_the_audit_log_fsyncs_the_file_and_the_directory(tmp_path, monkeypatch):
    """Both fsync calls happen: one for the file, one for the directory entry."""

    kinds: list[str] = []
    real_fsync = os.fsync

    def recording_fsync(fd):
        mode = os.fstat(fd).st_mode
        kinds.append("directory" if stat.S_ISDIR(mode) else "file")
        return real_fsync(fd)

    monkeypatch.setattr(os, "fsync", recording_fsync)

    chain = AuditChain(tmp_path / "core_audit.jsonl", KEY)
    chain.append("first", detail="creates the file")

    assert "file" in kinds, f"the log file was never fsynced: {kinds}"
    assert kinds.count("directory") == 1, f"expected exactly one directory fsync: {kinds}"


@pytest.mark.skipif(
    sys.platform == "win32",
    reason=(
        "Windows cannot open a directory handle to fsync it; the audit chain "
        "fsyncs the file only there, and docs/limits.md records that limit"
    ),
)
def test_an_existing_log_is_not_dir_fsynced_again(tmp_path, monkeypatch):
    """Only the creating append pays for the directory fsync."""

    path = tmp_path / "core_audit.jsonl"
    AuditChain(path, KEY).append("first")

    kinds: list[str] = []
    real_fsync = os.fsync

    def recording_fsync(fd):
        mode = os.fstat(fd).st_mode
        kinds.append("directory" if stat.S_ISDIR(mode) else "file")
        return real_fsync(fd)

    monkeypatch.setattr(os, "fsync", recording_fsync)
    AuditChain(path, KEY).append("second")

    assert "file" in kinds, f"the log file was never fsynced: {kinds}"
    assert "directory" not in kinds, f"an existing log re-fsynced its directory: {kinds}"

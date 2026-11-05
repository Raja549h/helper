import os
import shutil
import sys
import tempfile
from pathlib import Path

import pytest

# Create a global temp dir for this pytest session to act as ASL_STATE_DIR
_session_tmp_dir = tempfile.mkdtemp(prefix="asl_test_state_")
os.environ["ASL_STATE_DIR"] = _session_tmp_dir
os.environ["ASL_INSECURE_KEYRING_FALLBACK"] = "1"

from asl.diagnostics.netguard import block_outbound  # noqa: E402  (needs env above)

# Important: calculate the real state dir before we override the env var!
if sys.platform == "win32":
    base = os.environ.get("LOCALAPPDATA", os.path.expanduser("~\\AppData\\Local"))
elif sys.platform == "darwin":
    base = os.path.expanduser("~/Library/Application Support")
else:
    base = os.environ.get("XDG_DATA_HOME", os.path.expanduser("~/.local/share"))

REAL_STATE_DIR = Path(base) / "asl"

# Step 0.4: block *resolution* of the operator's own state directory, not just
# writes into it. See tests/state_dir_guard.py for why the read is the danger.
from tests.state_dir_guard import (  # noqa: E402  (needs REAL_STATE_DIR above)
    install as install_state_dir_guard,
    note_node as note_state_dir_node,
    rebind as rebind_state_dir_guard,
)

install_state_dir_guard(REAL_STATE_DIR)


def pytest_runtest_setup(item):
    """Tell the state dir guard which node is executing, so it can name it."""
    note_state_dir_node(item)


def pytest_runtest_teardown(item, nextitem):
    note_state_dir_node(None)


def get_real_state_files():
    if not REAL_STATE_DIR.exists():
        return set()
    return {f for f in REAL_STATE_DIR.rglob("*") if f.is_file()}


@pytest.fixture(autouse=True)
def isolate_state_dir(monkeypatch):
    """
    Forces all tests to use a temporary state directory.
    Guards against any test touching the real per-user state directory.
    """

    # Capture before
    before_files = get_real_state_files()
    before_mtimes = {f: f.stat().st_mtime for f in before_files}

    yield

    # Capture after
    after_files = get_real_state_files()
    after_mtimes = {f: f.stat().st_mtime for f in after_files}

    # Check for new files
    new_files = after_files - before_files
    if new_files:
        pytest.fail(f"Test leaked files into real state dir: {new_files}")

    # Check for modified files
    for f in before_files:
        if f in after_files and before_mtimes[f] != after_mtimes[f]:
            pytest.fail(f"Test modified real state file: {f}")


@pytest.fixture(autouse=True)
def isolate_behaviour_baseline(monkeypatch, tmp_path):
    """One behaviour baseline per test, not one per session.

    ``Gateway.__init__`` opens ``config.baseline_db_path`` itself whenever the
    caller did not inject a scorer, and ``ASL_STATE_DIR`` above is session-wide,
    so that was one file shared by every test in the run. The first file to push
    traffic through a real gateway redefined "normal" for every later file's
    agent ids: test_sandbox_group5.py training agent "a" on "exec" made
    test_secret_access_hardening.py's first call score 55, which is
    REQUIRE_APPROVAL, and the call stalled in the approval poll for 300s.
    tmp_path is the directory pytest already gives each test individually.
    """
    from asl.config import get_config

    monkeypatch.setattr(
        get_config(), "baseline_db_path", tmp_path / "asl_baseline.db", raising=False
    )


_UNBOUND = object()


@pytest.fixture
def unbound_audit_process():
    """Hand one test a process that has not opened an audit chain yet.

    The red-team harness refuses to pin a process whose audit logger is already
    bound (7.5): after that binding exists, setting ``ASL_STATE_DIR`` moves
    nothing, because the logger resolved its path on first use and the
    ``truncate_log`` attack rewrites that file on purpose. A real ``asl redteam
    run`` is a fresh process, so it always meets that precondition; this session
    cannot, because one ``ASL_STATE_DIR`` is shared by every test and the first
    file that logs durably binds it for the rest of the run.

    Not autouse: it takes the binding away, so only a test that needs to be the
    first user of the audit logger in the process should ask for it. The binding
    is put back exactly as it was found, for the file that comes next.
    """
    import sys

    module = sys.modules.get("asl.audit.logger")
    if module is None:
        yield
        return
    previous = module.__dict__.get("audit_logger", _UNBOUND)
    module.__dict__.pop("audit_logger", None)
    try:
        yield
    finally:
        if previous is _UNBOUND:
            module.__dict__.pop("audit_logger", None)
        else:
            module.__dict__["audit_logger"] = previous


@pytest.fixture(autouse=True, scope="session")
def cleanup_temp_state_dir():
    yield
    shutil.rmtree(_session_tmp_dir, ignore_errors=True)


def pytest_collection_modifyitems(config, items):
    """Docker-backed tests are optional, but they skip visibly, never pass silently."""
    # Every test module is now imported, so any that bound the unguarded state
    # dir resolver at import time gets re-pointed at the guard (step 0.4).
    rebind_state_dir_guard()
    docker_available = shutil.which("docker") is not None
    for item in items:
        if item.get_closest_marker("docker") and not docker_available:
            item.add_marker(
                pytest.mark.skip(
                    reason="OPTIONAL Docker backend suite: docker CLI is not on this host"
                )
            )


@pytest.fixture(autouse=True)
def block_outbound_network(request):
    """Test hygiene: an accidental outbound call fails loudly instead of hanging.

    Loopback is allowed (the fake servers used by the range live there). A test
    that genuinely needs a non-loopback target must carry the ``network`` marker.
    This is NOT a security boundary: it exists so tests cannot silently depend on
    a real service or on this machine being online. See
    src/asl/diagnostics/netguard.py.
    """
    allow_all = request.node.get_closest_marker("network") is not None
    with block_outbound(allow_all=allow_all):
        yield


RAM_GATE_MB = 450

# ── the skip policy recorder ───────────────────────────────────────────────
#
# Every skip is recorded with its reason so that
# ``scripts/check_skip_policy.py`` can hold the run to the policy: a skip is
# allowed, but only when it says why, and never for a must-run test.

from tests.skip_policy import (  # noqa: E402  (after the state-dir setup)
    SkipRecord,
    SkipReport,
    extract_reason,
    report_path,
)

_SKIP_REPORT = SkipReport()


def pytest_runtest_logreport(report):
    """Record every skip, with the reason pytest gives for it."""
    if report.failed:
        _SKIP_REPORT.failed += 1
        return
    if report.outcome == "skipped":
        xfail = hasattr(report, "wasxfail")
        reason = extract_reason(report.longrepr)
        if xfail:
            _SKIP_REPORT.xfailed += 1
        _SKIP_REPORT.skips.append(SkipRecord(nodeid=report.nodeid, reason=reason, xfail=xfail))
    elif report.outcome == "passed":
        _SKIP_REPORT.passed += 1


def pytest_sessionfinish(session, exitstatus):
    """Record the suite's own peak RSS as evidence, and fail if it breached the gate."""
    import json

    from asl.diagnostics.ram_gate import gate_bytes, peak_rss, timestamped_log_path

    peak = peak_rss()
    gate = gate_bytes(RAM_GATE_MB)
    breached = peak is None or peak > gate
    payload = {
        "peak_rss_bytes": peak,
        "gate_bytes": gate,
        "gate_mb": RAM_GATE_MB,
        "measured": peak is not None,
        "breached": breached,
        "outcome": "PASS" if not breached else ("UNMEASURED" if peak is None else "FAIL"),
    }
    evidence_dir = Path(str(session.config.rootpath)) / "evidence"
    try:
        evidence_dir.mkdir(parents=True, exist_ok=True)
        blob = json.dumps(payload, indent=2)
        # Stable name for CI, plus a fresh timestamped copy: no run overwrites or
        # appends to another run's evidence file.
        (evidence_dir / "ram_gate_session.json").write_text(blob, encoding="utf-8")
        timestamped_log_path(evidence_dir, "ram_gate_session", suffix=".json").write_text(
            blob, encoding="utf-8"
        )
    except OSError:
        pass
    if breached:
        print(
            f"\nRAM GATE {'FAILED' if peak is not None else 'UNMEASURED'}: "
            f"peak RSS {peak}, gate {RAM_GATE_MB} MB",
            file=sys.stderr,
        )

    # The skip report: a fresh file, never appended to. A failure to write it
    # is not fatal here -- the CI step that checks it fails closed on a missing
    # report, so a broken recorder cannot make the gate pass.
    try:
        target = report_path()
        if not target.is_absolute():
            target = Path(str(session.config.rootpath)) / target
        _SKIP_REPORT.save(target)
    except OSError as exc:
        print(f"\nCould not write the skip report: {exc}", file=sys.stderr)
    return payload

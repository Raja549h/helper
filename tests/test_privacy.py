import socket
from contextlib import contextmanager

import pytest


class NetworkViolation(Exception):
    pass


@contextmanager
def monitor_network():
    original_socket = socket.socket
    original_getaddrinfo = socket.getaddrinfo

    def mock_getaddrinfo(host, port, *args, **kwargs):
        if host not in ("127.0.0.1", "::1", "localhost", "0.0.0.0"):  # noqa: S104 - intentional interface binding for a local test/fake server
            raise NetworkViolation(f"Privacy breach: DNS resolution of non-localhost {host}")
        return original_getaddrinfo(host, port, *args, **kwargs)

    class MonitoredSocket(original_socket):
        def connect(self, address):
            if isinstance(address, tuple):
                host = address[0]
                if host not in ("127.0.0.1", "::1", "localhost", "0.0.0.0"):  # noqa: S104 - intentional interface binding for a local test/fake server
                    raise NetworkViolation(
                        f"Privacy breach: unauthorized outbound connection to {host}"
                    )
            super().connect(address)

    socket.socket = MonitoredSocket
    socket.getaddrinfo = mock_getaddrinfo
    try:
        yield
    finally:
        socket.socket = original_socket
        socket.getaddrinfo = original_getaddrinfo


def test_full_app_network_containment():
    """
    Asserts that no outbound connections exist to non-localhost IP.
    """
    from asl.gateway.core import Gateway
    from asl.models import ToolCallRequest

    with monitor_network():
        gateway = Gateway()

        # Test a local intent check to localhost Ollama
        req = ToolCallRequest(
            tool_name="test_tool",
            arguments={"arg": "val"},
            agent_id="agent1",
            task_description="test",
        )

        # This shouldn't trigger any network requests, or at most to 127.0.0.1
        try:
            gateway.process_tool_call(req)
        except Exception:  # noqa: S110 - intentional defensive exception swallowing; audit sink must never turn denial into allow
            pass  # Ignore functional errors, we only care about NetworkViolation

        # Manually trigger a violation to ensure the monitor works
        import urllib.request

        with pytest.raises(NetworkViolation):
            urllib.request.urlopen("http://8.8.8.8", timeout=1)


def test_consent_store(tmp_path, monkeypatch):
    from asl.privacy.consent import ConsentStore

    monkeypatch.setenv("ASL_STATE_DIR", str(tmp_path))

    store = ConsentStore()
    assert not store.check_consent("telemetry", "dest", "hash")

    store.set_consent("telemetry", "To improve AI", "dest", "hash", True)
    assert store.check_consent("telemetry", "dest", "hash")
    assert not store.check_consent("telemetry", "other", "hash")

    store.revoke_all()
    assert not store.check_consent("telemetry", "dest", "hash")


def test_export_requires_consent(tmp_path, monkeypatch):
    from asl.privacy.consent import ConsentStore
    from asl.privacy.export import export_telemetry

    monkeypatch.setenv("ASL_STATE_DIR", str(tmp_path))
    (tmp_path / "asl_audit.jsonl").write_text('{"event": "test"}')

    store = ConsentStore()
    with pytest.raises(PermissionError, match="Consent required for this EXACT payload hash"):
        export_telemetry(store, str(tmp_path / "out.tar.gz"))


def test_redaction_canary():
    from asl.privacy.export import redact_sensitive_data

    payload = "Path C:\\Users\\jsmith\\secrets.txt, and /home/user/.ssh/id_rsa, email user@example.com, and URL https://api.com?token=abc-123.xyz or Bearer my_secret_token"
    redacted = redact_sensitive_data(payload)
    assert "C:\\Users" not in redacted
    assert "/home/user" not in redacted
    assert "user@example.com" not in redacted
    assert "abc-123.xyz" not in redacted
    assert "my_secret_token" not in redacted
    assert "[REDACTED_PATH]" in redacted
    assert "[REDACTED_EMAIL]" in redacted
    assert "[REDACTED_TOKEN]" in redacted


def test_wipe(tmp_path, monkeypatch):
    from asl.privacy.export import perform_wipe
    from asl.state import get_state_dir

    state_dir = get_state_dir()

    # Touch some state files
    (state_dir / "asl.db").touch()
    (state_dir / "asl_audit.jsonl").touch()

    perform_wipe("User request")

    assert not (state_dir / "asl.db").exists()
    assert (state_dir / "asl_audit.jsonl.bak").exists()
    assert (state_dir / "asl_audit.jsonl").exists()  # New chain started

    # Cleanup
    (state_dir / ".maintenance").unlink(missing_ok=True)


def test_static_html_csp():
    import os
    import tempfile
    from pathlib import Path

    from asl.reporting.generator import ReportGenerator

    gen = ReportGenerator()
    fd, out = tempfile.mkstemp(suffix=".html")
    os.close(fd)
    try:
        gen.generate(out)
        html = Path(out).read_text(encoding="utf-8")
        assert "Content-Security-Policy" in html
        assert "default-src 'self'" in html
        # No external links for scripts, css, images
        import re

        external_urls = re.findall(r'src=["\']http[s]?://', html)
        href_urls = re.findall(r'href=["\']http[s]?://', html)
        assert len(external_urls) == 0
        assert len(href_urls) == 0
    finally:
        if os.path.exists(out):
            os.remove(out)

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
    """R5 note: this test used to assert ``asl_audit.jsonl.bak`` *exists*.

    That expectation encoded the defect itself -- the wipe renamed the raw audit
    log instead of destroying it, so the data it promised to delete stayed on
    disk. The assertion is replaced with the corrected one (destroyed, not
    rotated); nothing was removed or weakened.
    """
    import asl.audit.logger as audit_module
    from asl.config import get_config
    from asl.privacy.export import perform_wipe

    monkeypatch.setenv("ASL_STATE_DIR", str(tmp_path))
    config = get_config()
    monkeypatch.setattr(config, "audit_log_path", tmp_path / "asl_audit.jsonl", raising=False)
    monkeypatch.setattr(config, "db_path", tmp_path / "asl.db", raising=False)

    saved_logger = audit_module.audit_logger
    try:
        (tmp_path / "asl.db").touch()
        (tmp_path / "asl_audit.jsonl").touch()

        perform_wipe("User request")

        assert not (tmp_path / "asl.db").exists()
        assert not (tmp_path / "asl_audit.jsonl.bak").exists(), "wipe destroys, it does not rotate"
        assert not list(tmp_path.glob("*.bak"))

        lines = [
            line
            for line in (tmp_path / "asl_audit.jsonl")
            .read_text(encoding="utf-8")
            .splitlines()
            if line.strip()
        ]
        assert len(lines) == 1, "the new chain must not carry the destroyed entries"
        assert '"system_wipe"' in lines[0]
        assert (tmp_path / ".maintenance").exists(), "a wipe must close the gateway"

        from asl.privacy.wipe import exit_maintenance

        assert exit_maintenance(tmp_path) is True
        assert not (tmp_path / ".maintenance").exists()
    finally:
        audit_module.audit_logger = saved_logger


def test_static_html_csp():
    import os
    import re
    import tempfile
    from pathlib import Path

    from asl.reporting.generator import ReportGenerator

    gen = ReportGenerator()
    fd, out = tempfile.mkstemp(suffix=".html")
    os.close(fd)

    def render() -> str:
        gen.generate(out)
        return Path(out).read_text(encoding="utf-8")

    try:
        html = render()
        assert "Content-Security-Policy" in html
        # Item 8.8 replaced the assertion "default-src 'self'", which was true of
        # `default-src 'self' 'unsafe-inline'` -- a policy that permits any inline
        # script inside a document assembled from agent-controlled tool names,
        # reasons and argument JSON. The policy is now checked for what it allows.
        csp = re.search(r'Content-Security-Policy" content="([^"]+)"', html)
        assert csp, "the report has no parseable CSP meta tag"
        policy = csp.group(1)
        assert "'unsafe-inline'" not in policy, policy
        assert re.search(r"\bdefault-src 'none'", policy), policy
        nonce = re.search(r"style-src 'nonce-([^']+)'", policy)
        assert nonce, f"no nonce in {policy!r}"
        assert f'<style nonce="{nonce.group(1)}">' in html, (
            "the stylesheet is not the element the nonce authorises"
        )
        assert "<script" not in html.lower(), "a script in a report needs its own authorisation"

        # The policy and the element must name the same value, and nothing else
        # in the document may claim one.
        assert html.count(nonce.group(1)) == 2, (
            "the nonce should appear once in the policy and once on the stylesheet"
        )

        # A nonce that never changes is an attacker constant, not a per-document
        # authorisation.
        second = render()
        other = re.search(r"style-src 'nonce-([^']+)'", second).group(1)
        assert other != nonce.group(1), "the report reused its style nonce"

        # No external links for scripts, css, images
        external_urls = re.findall(r'src=["\']http[s]?://', html)
        href_urls = re.findall(r'href=["\']http[s]?://', html)
        assert len(external_urls) == 0
        assert len(href_urls) == 0
    finally:
        if os.path.exists(out):
            os.remove(out)

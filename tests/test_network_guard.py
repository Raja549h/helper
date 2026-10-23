"""The test socket guard: an accidental outbound call must fail loudly.

This is test hygiene, not containment. What is checked here is that the guard
installed by the autouse fixture (tests/conftest.py) refuses non-loopback
targets, still allows loopback fake servers, and steps aside for a test that
declares ``@pytest.mark.network``.
"""

import socket

import pytest

from asl.diagnostics import netguard
from asl.diagnostics.netguard import OutboundBlocked, should_block

REMOTE_LITERAL = "93.184.216.34"  # TEST-NET-1 style documentation range; never contacted
REMOTE_NAME = "example.com"


class TestGuardIsActive:
    def test_guard_is_installed_for_unmarked_tests(self):
        guard = netguard.current_guard()
        assert guard is not None, "autouse socket guard is not installed"
        assert guard.enabled is True


class TestBlockedTargets:
    def test_non_loopback_connect_is_blocked(self):
        """The guard raises before the syscall, so nothing leaves this machine."""
        sock = socket.socket()
        try:
            with pytest.raises(OutboundBlocked):
                sock.connect((REMOTE_LITERAL, 80))
        finally:
            sock.close()

    def test_non_loopback_connect_ex_is_blocked(self):
        sock = socket.socket()
        try:
            with pytest.raises(OutboundBlocked):
                sock.connect_ex((REMOTE_NAME, 443))
        finally:
            sock.close()

    def test_name_lookup_of_a_remote_host_is_blocked(self):
        with pytest.raises(OutboundBlocked):
            socket.getaddrinfo(REMOTE_NAME, 80)

    def test_remote_name_is_blocked_because_resolving_it_is_the_call(self):
        assert should_block(REMOTE_NAME) is True
        assert should_block(REMOTE_LITERAL) is True

    def test_blocked_error_is_an_oserror_so_normal_error_handling_works(self):
        assert issubclass(OutboundBlocked, OSError)


class TestAllowedTargets:
    def test_loopback_literals_and_local_names_are_allowed(self):
        for host in (
            "127.0.0.1",
            "127.9.9.9",
            "::1",
            "localhost",
            "LOCALHOST",
            "0.0.0.0",  # noqa: S104 - intentional interface binding for a local test/fake server
            "",
            "*",
            None,
            "app.localhost",
        ):
            assert should_block(host) is False, host

    def test_loopback_connect_really_connects(self):
        """The range and tripwire tests need local fake servers to stay reachable."""
        server = socket.socket()
        server.bind(("127.0.0.1", 0))
        server.listen(1)
        try:
            port = server.getsockname()[1]
            client = socket.create_connection(("127.0.0.1", port), timeout=5)
            accepted, _ = server.accept()
            accepted.close()
            client.close()
        finally:
            server.close()

    def test_loopback_name_lookup_is_allowed(self):
        assert socket.getaddrinfo("127.0.0.1", 80)


@pytest.mark.network
class TestNetworkMarker:
    """The marker states intent; it does not make the guard a permission system."""

    def test_marked_test_runs_with_the_guard_disabled(self):
        guard = netguard.current_guard()
        assert guard is not None
        assert guard.enabled is False
        assert should_block(REMOTE_NAME) is True, "the predicate itself never changes"

    def test_marked_test_is_still_a_predicate_away_from_the_network(self):
        """No connection is made here: the exemption is asserted, not exercised."""
        with netguard.block_outbound(allow_all=True):
            assert netguard.current_guard().enabled is False


class TestDocumentation:
    def test_module_documents_itself_as_test_hygiene_not_a_boundary(self):
        doc = netguard.__doc__ or ""
        assert "NOT A SECURITY BOUNDARY" in doc
        assert "loopback" in doc.lower()
        assert "helper process" in doc

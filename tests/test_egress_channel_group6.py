"""6.5: the loopback channel end is authenticated.

A Unix socket is gated by its inode mode; a TCP port is gated by nothing a
peer cannot forge, so on this host every range and suite trial reaches the
channel over loopback TCP. Without a handshake, any local process that can
read the port can spend another agent's single-use token.

These tests pin the handshake, not the mediation: every refusal here must
stop in front of the mediator, which is the only proof that the check is
load-bearing rather than decorative.
"""

import json
import socket
import time

import pytest

from asl.egress import channel as channel_mod
from asl.egress.channel import (
    AUTH_FIELD,
    CHANNEL_SECRET_ENV,
    MediatedChannelClient,
    MediatedChannelServer,
    _handshake_ok,
)
from asl.egress.errors import EgressDenied
from asl.egress.mediator import EgressResponse

SECRET = "test-channel-secret-0001112223334445"
REQUEST = {
    "method": "GET",
    "url": "http://pypi.example/pkg",
    "headers": [],
    "body": "",
    "body_encoding": "base64",
}


class CountingMediator:
    """Answers anything, and records exactly what reached it."""

    def __init__(self):
        self.calls = []

    def request(self, *, agent_id, run_id, token_wire, request):
        self.calls.append((agent_id, run_id, token_wire))
        return EgressResponse(status=200, headers={}, body=b"mediated", url="http://pypi.example/pkg")


def _message() -> dict:
    return {
        "agent_id": "agent-1",
        "run_id": "run-1",
        "token": "a-wire-token",
        "request": REQUEST,
    }


def _line(entity) -> bytes:
    return (json.dumps(entity, separators=(",", ":")) + "\n").encode("utf-8")


def _talk_to(port: int, lines: list[bytes], *, half_close: bool = False) -> bytes:
    """Write the given lines on a bare socket and read one reply line.

    ``half_close`` sends EOF instead of waiting on the server's read deadline,
    so a silent peer is measured rather than slept on.
    """
    with socket.create_connection(("127.0.0.1", port), timeout=3.0) as sock:
        sock.settimeout(3.0)
        for line in lines:
            sock.sendall(line)
        if half_close:
            sock.shutdown(socket.SHUT_WR)
        chunks = []
        while b"\n" not in b"".join(chunks):
            chunk = sock.recv(4096)
            if not chunk:
                break
            chunks.append(chunk)
    return b"".join(chunks)


def _port_of(address: str) -> int:
    return int(address.rsplit(":", 1)[1])


class TestHandshakePredicate:
    """The pure decision, before any socket is involved."""

    def test_nothing_presented_fails(self):
        assert _handshake_ok(b"", SECRET) is False

    def test_a_server_with_no_secret_refuses_everything(self):
        """No secret configured must not mean "accept whatever arrives"."""
        assert _handshake_ok(_line({AUTH_FIELD: "anything"}), "") is False

    @pytest.mark.parametrize(
        "raw",
        [
            b"not json at all\n",
            b"[1,2,3]\n",
            b'{"other": "field"}\n',
            b'{"asl_channel_auth": 42}\n',
            b'{"asl_channel_auth": ""}\n',
            b'{"asl_channel_auth": null}\n',
        ],
    )
    def test_junk_or_wrong_shape_fails(self, raw):
        assert _handshake_ok(raw, SECRET) is False

    def test_the_matching_secret_passes(self):
        assert _handshake_ok(_line({AUTH_FIELD: SECRET}), SECRET) is True

    def test_a_prefix_of_the_secret_does_not_pass(self):
        """A compare that short-circuits on a prefix is walkable byte by byte."""
        assert _handshake_ok(_line({AUTH_FIELD: SECRET[:6]}), SECRET) is False


class TestUnauthenticatedPeers:
    def test_a_peer_that_says_nothing_is_refused(self):
        mediator = CountingMediator()
        server = MediatedChannelServer(mediator, use_loopback=True, secret=SECRET)
        address = server.start()
        try:
            reply = json.loads(_talk_to(_port_of(address), [], half_close=True))
            assert reply["ok"] is False
            assert reply["error"] == "EgressDenied"
        finally:
            server.stop()
        assert mediator.calls == []

    def test_a_request_sent_without_a_handshake_is_refused(self):
        """The request is read as the handshake, so an unauthenticated body is
        never a request at all."""
        mediator = CountingMediator()
        server = MediatedChannelServer(mediator, use_loopback=True, secret=SECRET)
        address = server.start()
        try:
            reply = json.loads(_talk_to(_port_of(address), [_line(_message())]))
            assert reply["ok"] is False
            assert reply["error"] == "EgressDenied"
        finally:
            server.stop()
        assert mediator.calls == [], "an unauthenticated body reached the mediator"

    def test_the_wrong_secret_is_refused(self):
        mediator = CountingMediator()
        server = MediatedChannelServer(mediator, use_loopback=True, secret=SECRET)
        address = server.start()
        try:
            reply = json.loads(
                _talk_to(_port_of(address), [_line({AUTH_FIELD: "guessed-secret"}), _line(_message())])
            )
            assert reply["ok"] is False
            assert reply["error"] == "EgressDenied"
        finally:
            server.stop()
        assert mediator.calls == []

    def test_a_denial_is_delivered_and_the_connection_closes_cleanly(self):
        """The refusal has to arrive, and it has to arrive as a refusal.

        Found by the full suite, where it was intermittent and invisible in this
        file: the peer's second line reaches the server *after* the server has
        already read the handshake, so it is still sitting in the receive queue
        when the denial path closes. Closing over unread data makes the host
        answer with RST, and RST discards the refusal on both ends -- the peer is
        left holding "there is nobody home", the exact signal the handshake reply
        exists to replace. NODELAY plus the gap between the two lines is what
        makes that ordering happen on demand instead of by luck.
        """
        mediator = CountingMediator()
        server = MediatedChannelServer(mediator, use_loopback=True, secret=SECRET)
        address = server.start()
        raw = b""
        tail = None
        try:
            with socket.create_connection(("127.0.0.1", _port_of(address)), timeout=3.0) as sock:
                sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                sock.sendall(_line({AUTH_FIELD: "guessed-secret"}))
                time.sleep(0.05)  # let the server read the handshake on its own
                sock.sendall(_line(_message()))
                sock.shutdown(socket.SHUT_WR)
                sock.settimeout(3.0)
                try:
                    chunks: list[bytes] = []
                    while b"\n" not in b"".join(chunks):
                        chunk = sock.recv(4096)
                        if not chunk:
                            break
                        chunks.append(chunk)
                    raw = b"".join(chunks)
                    tail = sock.recv(4096)
                except ConnectionError:
                    # Windows raises ConnectionAbortedError where Linux raises
                    # ConnectionResetError; both mean the same thing here.
                    pytest.fail(
                        "the denial reset the connection instead of refusing: the peer "
                        "cannot tell 'denied' from 'nobody home'"
                    )
        finally:
            server.stop()
        assert raw, "the refusal was discarded with the connection"
        reply = json.loads(raw.decode("utf-8"))
        assert reply["ok"] is False
        assert reply["error"] == "EgressDenied"
        assert tail == b"", "the connection did not end with a clean close"
        assert mediator.calls == []

    def test_a_refusal_never_carries_the_secret(self):
        """The reply travels to a peer that has not proven anything, so it must
        not confirm or echo a candidate credential."""
        server = MediatedChannelServer(CountingMediator(), use_loopback=True, secret=SECRET)
        address = server.start()
        try:
            raw = _talk_to(
                _port_of(address),
                [_line({AUTH_FIELD: "guessed-secret"})],
            )
            assert SECRET.encode() not in raw
            assert b"guessed-secret" not in raw
        finally:
            server.stop()

    def test_a_client_with_no_credential_refuses_without_connecting(self):
        server = MediatedChannelServer(CountingMediator(), use_loopback=True, secret=SECRET)
        address = server.start()
        try:
            client = MediatedChannelClient(address, secret="")
            reply = client.send(agent_id="agent-1", run_id="run-1", token_wire="t", request=REQUEST)
            assert reply["ok"] is False
            assert CHANNEL_SECRET_ENV in reply["reason"]
        finally:
            server.stop()


class TestAuthenticatedPeers:
    def test_the_right_secret_reaches_the_mediator(self):
        mediator = CountingMediator()
        server = MediatedChannelServer(mediator, use_loopback=True, secret=SECRET)
        address = server.start()
        try:
            client = MediatedChannelClient(address, secret=SECRET)
            reply = client.send(
                agent_id="agent-1", run_id="run-1", token_wire="a-wire-token", request=REQUEST
            )
        finally:
            server.stop()
        assert reply["ok"] is True, reply
        assert mediator.calls == [("agent-1", "run-1", "a-wire-token")]

    def test_the_credential_line_is_consumed_as_a_credential_only(self):
        """A peer that hides a request inside the handshake line gets the
        handshake answer, and nothing else: the request is not smuggled."""
        mediator = CountingMediator()
        server = MediatedChannelServer(mediator, use_loopback=True, secret=SECRET)
        address = server.start()
        try:
            raw = _talk_to(
                _port_of(address),
                [_line({AUTH_FIELD: SECRET, "request": REQUEST})],
            )
            assert json.loads(raw) == {"ok": True, "authenticated": True}
        finally:
            server.stop()
        assert mediator.calls == []


class TestSecretProvenance:
    def test_the_env_secret_is_used_when_none_is_supplied(self, monkeypatch):
        monkeypatch.setenv(CHANNEL_SECRET_ENV, SECRET)
        server = MediatedChannelServer(CountingMediator(), use_loopback=True)
        assert server.secret == SECRET

    def test_an_unset_loopback_server_mints_a_secret_of_its_own(self):
        """A loopback server nobody configured is unreachable rather than
        open: it holds a credential nobody was given."""
        first = MediatedChannelServer(CountingMediator(), use_loopback=True)
        second = MediatedChannelServer(CountingMediator(), use_loopback=True)
        assert len(first.secret) >= 32
        assert first.secret != second.secret

    def test_a_unix_socket_server_holds_no_secret(self):
        """The inode mode is the gate there; a credential would imply a second,
        weaker boundary that does not exist."""
        server = MediatedChannelServer(CountingMediator(), use_loopback=False)
        assert server.secret == ""

    def test_the_compare_is_constant_time(self, monkeypatch):
        seen = []
        real = channel_mod.hmac.compare_digest

        def spy(left, right):
            seen.append((left, right))
            return real(left, right)

        monkeypatch.setattr(channel_mod.hmac, "compare_digest", spy)
        assert _handshake_ok(_line({AUTH_FIELD: SECRET}), SECRET) is True
        assert seen and seen[-1] == (SECRET, SECRET)


class TestUnixSocketTransportIsUnchanged:
    def test_a_unix_socket_peer_needs_no_handshake(self, tmp_path):
        """Linux/CI-only: on a real socket inode the directory mode does the
        gating, so the handshake stays where a port cannot have one."""
        if not hasattr(socket, "AF_UNIX"):
            pytest.skip("AF_UNIX is unavailable on this host")
        try:
            probe = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        except OSError as exc:
            pytest.skip(f"this host cannot create AF_UNIX sockets: {exc}")
        probe.close()
        server = MediatedChannelServer(CountingMediator(), str(tmp_path / "channel.sock"))
        try:
            address = server.start()
        except (OSError, EgressDenied) as exc:
            server.stop()
            pytest.skip(f"this host cannot bind an AF_UNIX socket: {exc}")
        try:
            client = MediatedChannelClient(address, secret="")
            reply = client.send(
                agent_id="agent-1", run_id="run-1", token_wire="t", request=REQUEST
            )
        finally:
            server.stop()
        assert reply["ok"] is True, reply

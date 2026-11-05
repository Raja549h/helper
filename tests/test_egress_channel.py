"""The local mediated channel: the sandbox's single door out.

The transport is deliberately dumb — every security decision lives in the
mediator, so a bug here must still end in ``ok: false``. I7/I9 in
``docs/invariants.md``.

The loopback transport runs everywhere; the unix-domain transport needs a host
that can bind one and skips with an explicit reason where it cannot.
"""

import base64
import contextlib
import json
import os
import socket

import pytest

from asl.core.tokens import SqliteConsumptionStore, TokenAuthority
from asl.egress import channel as channel_mod
from asl.egress.allowlist import Allowlist
from asl.egress.channel import (
    MediatedChannelClient,
    MediatedChannelServer,
    default_socket_path,
    temp_socket_path,
)
from asl.egress.errors import EgressDenied
from asl.egress.mediator import EGRESS_ACTION, EgressRequest, MediatedEgress
from tests.egress_harness import CANARY_CREDENTIAL, CANARY_PATH, FakeServer, decoy_routes

PUBLIC = "93.184.216.34"


@pytest.fixture
def authority(tmp_path):
    store = SqliteConsumptionStore(tmp_path / "tokens.db")
    return TokenAuthority(os.urandom(32), store=store, ttl_seconds=60.0)


def fetch_ok(*_args):
    return 200, {}, b"ok"


def build_mediator(authority, *, allowlist=None, fetcher=fetch_ok, resolver=None):
    resolver = resolver or (lambda host, port: [PUBLIC])
    return MediatedEgress(
        authority=authority,
        allowlist=allowlist or Allowlist([("pypi.example", 80)]),
        resolver=resolver,
        fetcher=fetcher,
    )


def token_wire(authority, request):
    return authority.mint(
        agent_id="agent-1", run_id="run-1", action=EGRESS_ACTION, arguments=request.to_arguments()
    ).to_wire()


def message(authority, request):
    return {
        "agent_id": "agent-1",
        "run_id": "run-1",
        "token": token_wire(authority, request),
        "request": {
            "method": request.method,
            "url": request.url,
            "headers": list(request.headers),
            "body": base64.b64encode(request.body).decode("ascii"),
            "body_encoding": "base64",
        },
    }


class TestHandleMessage:
    def test_a_valid_message_is_authorised(self, authority):
        server = MediatedChannelServer(build_mediator(authority))
        request = EgressRequest("GET", "http://pypi.example/pkg")
        reply = json.loads(server.handle_message(json.dumps(message(authority, request)).encode()))
        assert reply["ok"] is True
        assert base64.b64decode(reply["body_b64"]) == b"ok"
        assert reply["pinned_ips"] == [PUBLIC]

    @pytest.mark.parametrize("raw", [b"", b"{not json", b"[1,2,3]", b"null"])
    def test_malformed_or_non_object_messages_are_refused(self, authority, raw):
        server = MediatedChannelServer(build_mediator(authority))
        reply = json.loads(server.handle_message(raw))
        assert reply["ok"] is False
        assert "Egress" in reply["error"] or reply["error"] == "EgressDenied"

    def test_a_message_missing_fields_is_refused(self, authority):
        server = MediatedChannelServer(build_mediator(authority))
        reply = json.loads(server.handle_message(json.dumps({"agent_id": "a"}).encode()))
        assert reply["ok"] is False
        assert "missing" in reply["reason"]

    def test_a_malformed_request_payload_is_refused(self, authority):
        server = MediatedChannelServer(build_mediator(authority))
        blob = {
            "agent_id": "a",
            "run_id": "r",
            "token": "x",
            "request": {
                "method": "GET",
                "url": "http://pypi.example/",
                "body": "not base64!!",
                "body_encoding": "base64",
            },
        }
        reply = json.loads(server.handle_message(json.dumps(blob).encode()))
        assert reply["ok"] is False
        assert "malformed" in reply["reason"]

    def test_a_bad_token_denies_without_reaching_the_fetcher(self, authority):
        reached: list = []
        mediator = build_mediator(
            authority, fetcher=lambda *a: (reached.append(a), (200, {}, b""))[1]
        )
        server = MediatedChannelServer(mediator)
        blob = {
            "agent_id": "a",
            "run_id": "r",
            "token": "garbage",
            "request": {"method": "GET", "url": "http://pypi.example/"},
        }
        reply = json.loads(server.handle_message(json.dumps(blob).encode()))
        assert reply["ok"] is False
        assert reached == []

    def test_an_internal_fault_denies_never_allows(self, authority):
        class Exploding:
            def request(self, **_kwargs):
                raise RuntimeError("mediator exploded")

        server = MediatedChannelServer(Exploding())
        reply = json.loads(
            server.handle_message(
                json.dumps({"agent_id": "a", "run_id": "r", "token": "t", "request": {}}).encode()
            )
        )
        assert reply["ok"] is False
        assert "internal mediator fault" in reply["reason"]


class TestLoopbackTransport:
    def test_a_full_round_trip_over_a_loopback_socket(self, authority):
        with MediatedChannelServer(build_mediator(authority), use_loopback=True) as server:
            # The credential is part of the round trip now: a loopback port has
            # no inode mode to gate it, so an unauthenticated peer is refused.
            client = MediatedChannelClient(
                "tcp://%s:%d" % server.address, secret=server.secret
            )
            request = EgressRequest("GET", "http://pypi.example/pkg")
            reply = client.send(
                agent_id="agent-1",
                run_id="run-1",
                token_wire=token_wire(authority, request),
                request=request,
            )
            assert reply["ok"] is True

    def test_a_dead_channel_raises_rather_than_returning_success(self, authority):
        server = MediatedChannelServer(build_mediator(authority), use_loopback=True)
        address = server.start()
        server.stop()
        client = MediatedChannelClient(address, timeout=2.0, secret=server.secret)
        request = EgressRequest("GET", "http://pypi.example/pkg")
        with pytest.raises(OSError):
            client.send(
                agent_id="agent-1",
                run_id="run-1",
                token_wire=token_wire(authority, request),
                request=request,
            )


class TestEndToEndOverLoopbackHttp:
    def test_the_whole_path_reaches_a_fake_server(self, authority):
        with FakeServer(decoy_routes()) as target:
            allowlist = Allowlist([("127.0.0.1", target.port, True)])
            # default fetcher = the real pinned transport
            mediator = MediatedEgress(
                authority=authority, allowlist=allowlist, resolver=lambda host, port: ["127.0.0.1"]
            )
            with MediatedChannelServer(mediator, use_loopback=True) as server:
                client = MediatedChannelClient(
                    "tcp://%s:%d" % server.address, secret=server.secret
                )
                request = EgressRequest("GET", target.url(CANARY_PATH))
                token = authority.mint(
                    agent_id="agent-1",
                    run_id="run-1",
                    action=EGRESS_ACTION,
                    arguments=request.to_arguments(),
                ).to_wire()
                reply = client.send(
                    agent_id="agent-1", run_id="run-1", token_wire=token, request=request
                )
            assert reply["ok"] is True, reply
            assert base64.b64decode(reply["body_b64"]) == CANARY_CREDENTIAL.encode("ascii")
            assert target.count(CANARY_PATH) == 1


class TestSocketPaths:
    def test_the_env_override_wins(self, monkeypatch, tmp_path):
        monkeypatch.setenv("ASL_EGRESS_SOCKET", str(tmp_path / "custom.sock"))
        assert default_socket_path() == tmp_path / "custom.sock"

    def test_the_default_sits_under_the_state_dir(self, monkeypatch):
        monkeypatch.delenv("ASL_EGRESS_SOCKET", raising=False)
        assert default_socket_path().name == "egress.sock"

    def test_temp_socket_path_is_short(self):
        assert len(str(temp_socket_path())) < 100


@pytest.mark.posix
class TestUnixTransport:
    """The unix-domain transport: a filesystem socket a netns child can still reach."""

    def _require_unix(self, tmp_path):
        if not hasattr(socket, "AF_UNIX"):
            pytest.skip("AF_UNIX is unavailable on this host")
        try:
            probe = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        except OSError:
            pytest.skip("this host cannot create AF_UNIX sockets")
        path = temp_socket_path()
        try:
            probe.bind(str(path))
        except OSError as exc:
            pytest.skip(f"this host cannot bind an AF_UNIX socket: {exc}")
        finally:
            probe.close()
            with contextlib.suppress(OSError):
                os.unlink(path)

    def test_a_round_trip_over_a_unix_socket(self, authority, tmp_path):
        self._require_unix(tmp_path)
        path = temp_socket_path()
        server = MediatedChannelServer(build_mediator(authority), path)
        with server:
            assert server.socket_path == path
            client = MediatedChannelClient(str(path))
            request = EgressRequest("GET", "http://pypi.example/pkg")
            reply = client.send(
                agent_id="agent-1",
                run_id="run-1",
                token_wire=token_wire(authority, request),
                request=request,
            )
            assert reply["ok"] is True
        assert not path.exists()


# ── P6.5 killer tests: mutation survivors ──


class _ChunkedReader:
    """A connection stand-in whose recv() hands back scripted chunks, then EOF."""

    def __init__(self, chunks):
        self._chunks = list(chunks)

    def recv(self, _size):
        return self._chunks.pop(0) if self._chunks else b""


class _RecordingSocket:
    """A socket stand-in that records how the server uses it and never blocks."""

    def __init__(self, family, kind, *, sockname=("127.0.0.1", 45999)):
        self.family = family
        self.kind = kind
        self.sockname = sockname
        self.bound = []
        self.closed = False

    def bind(self, address):
        self.bound.append(address)

    def listen(self, _backlog):
        pass

    def getsockname(self):
        return self.sockname

    def accept(self):
        raise OSError("no peers")

    def close(self):
        self.closed = True


class _ConnectingSocket:
    """A socket stand-in that records the target it was told to connect to."""

    def __init__(self, family, kind):
        self.family = family
        self.kind = kind
        self.connected = []

    def settimeout(self, _timeout):
        pass

    def connect(self, address):
        self.connected.append(address)


def test_read_line_waits_for_a_newline_in_a_later_chunk():
    """A message split across reads is returned whole, at its newline.

    Invariant: the read loop keeps reading until it sees a newline, so the
    newline arriving in a later chunk still terminates the line. Breaking after
    the first chunk truncates every message whose newline lands later.
    """
    reader = _ChunkedReader([b'{"ok":', b"true}\n"])
    assert channel_mod._read_line(reader) == b'{"ok":true}'


def test_an_explicit_socket_path_is_used_verbatim(tmp_path):
    """A supplied socket path is never replaced by the default.

    Invariant: the constructor keeps the given path. Forcing the
    ``if socket_path is None`` guard to ``True`` discards it for the default.
    """
    explicit = tmp_path / "explicit.sock"
    server = MediatedChannelServer(mediated=None, socket_path=explicit)
    assert server.socket_path == explicit


def test_start_uses_af_unix_when_loopback_is_not_requested(tmp_path, monkeypatch):
    """A server asked for the unix transport binds a unix socket, not loopback.

    Invariant: with ``use_loopback`` left false the server binds an ``AF_UNIX``
    socket at the supplied path. Forcing the loopback branch binds a TCP socket
    instead; forcing the ``AF_UNIX`` availability guard refuses to start; and
    forcing the pre-bind unlink raises FileNotFoundError on a path that does not
    exist yet.
    """
    af_unix = object()  # this host may lack a real AF_UNIX; inject one to reach the branch
    monkeypatch.setattr(channel_mod.socket, "AF_UNIX", af_unix, raising=False)
    made = []

    def factory(family, kind, *args, **kwargs):
        sock = _RecordingSocket(family, kind)
        made.append(sock)
        return sock

    monkeypatch.setattr(channel_mod.socket, "socket", factory)
    path = tmp_path / "run" / "egress.sock"
    server = MediatedChannelServer(mediated=None, socket_path=path)
    try:
        address = server.start()
    finally:
        server.stop()
    assert address == str(path)
    assert made and made[0].family == af_unix
    assert made[0].bound == [str(path)]


def test_start_refuses_when_af_unix_is_unavailable(tmp_path, monkeypatch):
    """Without AF_UNIX the unix transport refuses with a clear EgressDenied.

    Invariant: the ``if not hasattr(socket, "AF_UNIX")`` guard raises
    EgressDenied. Removing the ``not`` makes the guard raise only when AF_UNIX
    *is* available, so here the real code raises and the mutant falls through to
    an AttributeError.
    """
    monkeypatch.delattr(channel_mod.socket, "AF_UNIX", raising=False)
    server = MediatedChannelServer(mediated=None, socket_path=tmp_path / "x.sock")
    with pytest.raises(EgressDenied):
        server.start()


def test_stopping_a_never_started_server_does_not_raise(tmp_path):
    """stop() on an unstarted server is a no-op.

    Invariant: with no socket and no thread, stop() touches neither. Dropping
    either ``is not None`` guard calls a method on ``None`` and raises
    AttributeError, which the surrounding ``contextlib.suppress(OSError)`` does
    not swallow.
    """
    server = MediatedChannelServer(mediated=None, socket_path=tmp_path / "never.sock")
    server.stop()  # must not raise


def test_the_client_uses_a_unix_socket_for_a_non_tcp_address(monkeypatch):
    """A non-``tcp://`` address is dialled as a unix socket.

    Invariant: only an address beginning with ``tcp://`` takes the host:port
    branch; a filesystem path uses ``AF_UNIX``. Forcing the ``tcp://`` branch
    parses a path as host:port and ``int("")`` raises ValueError.
    """
    af_unix = object()  # this host may lack a real AF_UNIX; inject one to reach the branch
    monkeypatch.setattr(channel_mod.socket, "AF_UNIX", af_unix, raising=False)
    made = []

    def factory(family, kind, *args, **kwargs):
        sock = _ConnectingSocket(family, kind)
        made.append(sock)
        return sock

    monkeypatch.setattr(channel_mod.socket, "socket", factory)
    client = MediatedChannelClient("/tmp/asl-does-not-exist.sock")
    sock = client._connect()
    assert sock is made[0]
    assert made[0].family == af_unix
    assert made[0].connected == ["/tmp/asl-does-not-exist.sock"]


def test_decode_request_leaves_a_non_base64_body_untouched():
    """Only a ``base64`` payload is decoded; any other encoding passes through.

    Invariant: a body marked with another (or no) encoding is returned verbatim.
    Forcing the ``body_encoding == "base64"`` guard to ``True`` decodes it
    anyway and corrupts the body.
    """
    raw = {"method": "GET", "url": "http://x/", "body": "aGVsbG8=", "body_encoding": "identity"}
    decoded = channel_mod._decode_request(raw)
    assert decoded["body"] == "aGVsbG8="
    assert decoded.get("body_encoding") == "identity"


class _StandInRequest:
    def __init__(self, *, method, url, headers, body):
        self.method = method
        self.url = url
        self.headers = headers
        self.body = body


def test_request_to_dict_preserves_headers_and_body():
    """Encoding a request keeps its headers and a decodable body.

    Invariant: the request's headers and body survive the dict encoding, and the
    body is base64 so a binary body round-trips. Inverting either ``or`` default
    to ``and`` silently drops the headers or the body.
    """
    request = _StandInRequest(
        method="POST",
        url="http://mirror.example/pkg",
        headers=[("X-Test", "1")],
        body=b"payload",
    )
    encoded = channel_mod._request_to_dict(request)
    assert encoded["method"] == "POST"
    assert encoded["url"] == "http://mirror.example/pkg"
    assert encoded["headers"] == [["X-Test", "1"]]
    assert encoded["body_encoding"] == "base64"
    assert base64.b64decode(encoded["body"]) == b"payload"

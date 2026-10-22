"""The local mediated channel: the sandbox's single door out.

The transport is deliberately dumb — every security decision lives in the
mediator, so a bug here must still end in ``ok: false``. I7/I9 in
``docs/invariants.md``.

The loopback transport runs everywhere; the unix-domain transport needs a host
that can bind one and skips with an explicit reason where it cannot.
"""

import base64
import json
import os
import socket

import pytest

from asl.core.tokens import SqliteConsumptionStore, TokenAuthority
from asl.egress.allowlist import Allowlist
from asl.egress.channel import (
    MediatedChannelClient,
    MediatedChannelServer,
    default_socket_path,
    temp_socket_path,
)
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
            client = MediatedChannelClient("tcp://%s:%d" % server.address)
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
        client = MediatedChannelClient(address, timeout=2.0)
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
                client = MediatedChannelClient("tcp://%s:%d" % server.address)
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
            try:
                os.unlink(path)
            except OSError:
                pass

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

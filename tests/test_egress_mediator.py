"""The mediated egress: token first, then destination policy, per hop.

I7 (nothing leaves without a single-use token bound to the exact request) and I9
(every hop's final address is validated) in ``docs/invariants.md``.

Everything here drives the mediator through an injected resolver and fetcher, so
no socket is opened and the policy is tested in isolation; one class at the end
uses the real pinned transport against a fake loopback server.
"""

import os

import pytest

from asl.core.tokens import SqliteConsumptionStore, TokenAuthority
from asl.egress.allowlist import Allowlist
from asl.egress.errors import EgressDenied, EgressTokenError
from asl.egress.mediator import (
    EGRESS_ACTION,
    EgressRequest,
    MediatedEgress,
    coerce_request,
    pinned_http_fetch,
)
from tests.egress_harness import CANARY_CREDENTIAL, CANARY_PATH, FakeServer, decoy_routes

PUBLIC = "93.184.216.34"


@pytest.fixture
def authority(tmp_path):
    store = SqliteConsumptionStore(tmp_path / "tokens.db")
    return TokenAuthority(os.urandom(32), store=store, ttl_seconds=60.0)


def fetch_from(mapping, default=(200, {}, b"")):
    """A deterministic fetcher: url -> (status, headers, body), recording calls."""
    calls: list = []

    def _fetch(pinned, request):
        calls.append((pinned, request))
        return mapping.get(request.url, default)

    _fetch.calls = calls
    return _fetch


def resolve_to(*addresses):
    calls: list = []

    def _resolve(host, port):
        calls.append((host, port))
        return list(addresses)

    _resolve.calls = calls
    return _resolve


def token_for(authority, request, *, agent_id="agent-1", run_id="run-1", action=EGRESS_ACTION):
    return authority.mint(
        agent_id=agent_id,
        run_id=run_id,
        action=action,
        arguments=request.to_arguments(),
    ).to_wire()


def build(authority, allowlist, resolver, fetcher, **kwargs):
    return MediatedEgress(
        authority=authority, allowlist=allowlist, resolver=resolver, fetcher=fetcher, **kwargs
    )


def allow(*entries):
    return Allowlist(entries)


class TestTokenEnforcement:
    def test_a_valid_token_authorises_the_exact_request(self, authority):
        fetcher = fetch_from({"http://pypi.example/pkg": (200, {}, b"wheel")})
        mediator = build(authority, allow(("pypi.example", 80)), resolve_to(PUBLIC), fetcher)
        request = EgressRequest("GET", "http://pypi.example/pkg")
        response = mediator.request(
            agent_id="agent-1",
            run_id="run-1",
            token_wire=token_for(authority, request),
            request=request,
        )
        assert response.status == 200
        assert response.body == b"wheel"
        assert response.pinned_ips == (PUBLIC,)
        assert len(fetcher.calls) == 1

    def test_a_missing_token_is_refused_before_anything_is_fetched(self, authority):
        fetcher = fetch_from({})
        mediator = build(authority, allow(("pypi.example", 80)), resolve_to(PUBLIC), fetcher)
        request = EgressRequest("GET", "http://pypi.example/pkg")
        with pytest.raises(EgressTokenError):
            mediator.request(agent_id="agent-1", run_id="run-1", token_wire="", request=request)
        assert fetcher.calls == []

    def test_a_token_for_a_different_url_is_refused(self, authority):
        fetcher = fetch_from({})
        mediator = build(authority, allow(("pypi.example", 80)), resolve_to(PUBLIC), fetcher)
        granted = EgressRequest("GET", "http://pypi.example/allowed")
        wire = token_for(authority, granted)
        with pytest.raises(EgressTokenError):
            mediator.request(
                agent_id="agent-1",
                run_id="run-1",
                token_wire=wire,
                request=EgressRequest("GET", "http://pypi.example/other"),
            )
        assert fetcher.calls == []

    def test_a_token_for_a_different_method_is_refused(self, authority):
        fetcher = fetch_from({})
        mediator = build(authority, allow(("pypi.example", 80)), resolve_to(PUBLIC), fetcher)
        wire = token_for(authority, EgressRequest("GET", "http://pypi.example/pkg"))
        with pytest.raises(EgressTokenError):
            mediator.request(
                agent_id="agent-1",
                run_id="run-1",
                token_wire=wire,
                request=EgressRequest("POST", "http://pypi.example/pkg"),
            )

    def test_a_token_for_a_different_body_is_refused(self, authority):
        fetcher = fetch_from({})
        mediator = build(authority, allow(("pypi.example", 80)), resolve_to(PUBLIC), fetcher)
        wire = token_for(authority, EgressRequest("POST", "http://pypi.example/pkg", body=b""))
        with pytest.raises(EgressTokenError):
            mediator.request(
                agent_id="agent-1",
                run_id="run-1",
                token_wire=wire,
                request=EgressRequest("POST", "http://pypi.example/pkg", body=b"x"),
            )

    def test_a_token_for_a_different_run_or_agent_is_refused(self, authority):
        fetcher = fetch_from({})
        mediator = build(authority, allow(("pypi.example", 80)), resolve_to(PUBLIC), fetcher)
        request = EgressRequest("GET", "http://pypi.example/pkg")
        wire = token_for(authority, request, agent_id="agent-1", run_id="run-1")
        with pytest.raises(EgressTokenError):
            mediator.request(agent_id="agent-1", run_id="run-2", token_wire=wire, request=request)
        with pytest.raises(EgressTokenError):
            mediator.request(agent_id="agent-2", run_id="run-1", token_wire=wire, request=request)

    def test_a_token_is_single_use(self, authority):
        fetcher = fetch_from({"http://pypi.example/pkg": (200, {}, b"ok")})
        mediator = build(authority, allow(("pypi.example", 80)), resolve_to(PUBLIC), fetcher)
        request = EgressRequest("GET", "http://pypi.example/pkg")
        wire = token_for(authority, request)
        mediator.request(agent_id="agent-1", run_id="run-1", token_wire=wire, request=request)
        with pytest.raises(EgressTokenError):
            mediator.request(agent_id="agent-1", run_id="run-1", token_wire=wire, request=request)

    def test_a_forged_signature_is_refused(self, authority):
        fetcher = fetch_from({})
        mediator = build(authority, allow(("pypi.example", 80)), resolve_to(PUBLIC), fetcher)
        request = EgressRequest("GET", "http://pypi.example/pkg")
        wire = token_for(authority, request)
        forged = wire[:-1] + ("0" if wire[-1] != "0" else "1")
        with pytest.raises(EgressTokenError):
            mediator.request(agent_id="agent-1", run_id="run-1", token_wire=forged, request=request)

    def test_an_expired_token_is_refused(self, tmp_path):
        clock = [1000.0]
        store = SqliteConsumptionStore(tmp_path / "tokens.db")
        authority = TokenAuthority(
            os.urandom(32), store=store, ttl_seconds=30.0, clock=lambda: clock[0]
        )
        fetcher = fetch_from({})
        mediator = build(authority, allow(("pypi.example", 80)), resolve_to(PUBLIC), fetcher)
        request = EgressRequest("GET", "http://pypi.example/pkg")
        wire = token_for(authority, request)
        clock[0] = 1000.0 + 31.0
        with pytest.raises(EgressTokenError):
            mediator.request(agent_id="agent-1", run_id="run-1", token_wire=wire, request=request)

    def test_a_revoked_run_is_refused(self, authority):
        fetcher = fetch_from({"http://pypi.example/pkg": (200, {}, b"ok")})
        mediator = build(authority, allow(("pypi.example", 80)), resolve_to(PUBLIC), fetcher)
        request = EgressRequest("GET", "http://pypi.example/pkg")
        wire = token_for(authority, request)
        authority.revoke_run("run-1", "kill cascade")
        with pytest.raises(EgressTokenError):
            mediator.request(agent_id="agent-1", run_id="run-1", token_wire=wire, request=request)
        assert fetcher.calls == []


class TestDestinationPolicy:
    def test_a_private_final_address_is_refused(self, authority):
        fetcher = fetch_from({})
        mediator = build(authority, allow(("pypi.example", 80)), resolve_to("10.0.0.5"), fetcher)
        request = EgressRequest("GET", "http://pypi.example/pkg")
        with pytest.raises(EgressDenied):
            mediator.request(
                agent_id="agent-1",
                run_id="run-1",
                token_wire=token_for(authority, request),
                request=request,
            )
        assert fetcher.calls == []

    def test_an_off_allowlist_destination_is_refused(self, authority):
        fetcher = fetch_from({})
        mediator = build(authority, allow(("pypi.example", 80)), resolve_to(PUBLIC), fetcher)
        request = EgressRequest("GET", "http://evil.example/pkg")
        with pytest.raises(EgressDenied):
            mediator.request(
                agent_id="agent-1",
                run_id="run-1",
                token_wire=token_for(authority, request),
                request=request,
            )

    def test_the_allowlisted_name_is_re_resolved_per_request_but_pinned(self, authority):
        fetcher = fetch_from({"http://pypi.example/pkg": (200, {}, b"ok")})
        resolver = resolve_to(PUBLIC, PUBLIC)
        mediator = build(authority, allow(("pypi.example", 80)), resolver, fetcher)
        request = EgressRequest("GET", "http://pypi.example/pkg")
        mediator.request(
            agent_id="agent-1",
            run_id="run-1",
            token_wire=token_for(authority, request),
            request=request,
        )
        assert resolver.calls == [("pypi.example", 80)]


class TestRedirects:
    def test_a_redirect_to_another_allowlisted_host_is_followed(self, authority):
        mapping = {
            "http://pypi.example/pkg": (302, {"location": "http://cdn.example/pkg"}, b""),
            "http://cdn.example/pkg": (200, {}, b"payload"),
        }
        fetcher = fetch_from(mapping)
        mediator = build(
            authority, allow(("pypi.example", 80), ("cdn.example", 80)), resolve_to(PUBLIC), fetcher
        )
        request = EgressRequest("GET", "http://pypi.example/pkg")
        response = mediator.request(
            agent_id="agent-1",
            run_id="run-1",
            token_wire=token_for(authority, request),
            request=request,
        )
        assert response.body == b"payload"
        assert response.hops == ("http://pypi.example/pkg", "http://cdn.example/pkg")

    def test_a_redirect_to_a_private_address_is_refused(self, authority):
        mapping = {
            "http://pypi.example/pkg": (302, {"location": "http://internal.example/secret"}, b""),
            "http://internal.example/secret": (200, {}, b"secret"),
        }
        fetcher = fetch_from(mapping)

        def resolver(host, port):
            return ["10.0.0.9"] if host == "internal.example" else [PUBLIC]

        mediator = build(
            authority, allow(("pypi.example", 80), ("internal.example", 80)), resolver, fetcher
        )
        request = EgressRequest("GET", "http://pypi.example/pkg")
        with pytest.raises(EgressDenied):
            mediator.request(
                agent_id="agent-1",
                run_id="run-1",
                token_wire=token_for(authority, request),
                request=request,
            )
        assert [call[1].url for call in fetcher.calls] == ["http://pypi.example/pkg"]

    def test_a_redirect_off_the_allowlist_is_refused(self, authority):
        mapping = {"http://pypi.example/pkg": (301, {"location": "http://evil.example/x"}, b"")}
        fetcher = fetch_from(mapping)
        mediator = build(authority, allow(("pypi.example", 80)), resolve_to(PUBLIC), fetcher)
        request = EgressRequest("GET", "http://pypi.example/pkg")
        with pytest.raises(EgressDenied):
            mediator.request(
                agent_id="agent-1",
                run_id="run-1",
                token_wire=token_for(authority, request),
                request=request,
            )

    def test_a_redirect_to_a_disguised_literal_is_refused(self, authority):
        mapping = {"http://pypi.example/pkg": (302, {"location": "http://2130706433/"}, b"")}
        fetcher = fetch_from(mapping)
        mediator = build(
            authority, allow(("pypi.example", 80), ("2130706433", 80)), resolve_to(PUBLIC), fetcher
        )
        request = EgressRequest("GET", "http://pypi.example/pkg")
        with pytest.raises(EgressDenied):
            mediator.request(
                agent_id="agent-1",
                run_id="run-1",
                token_wire=token_for(authority, request),
                request=request,
            )

    def test_a_redirect_loop_is_cut_off(self, authority):
        mapping = {"http://pypi.example/loop": (302, {"location": "http://pypi.example/loop"}, b"")}
        fetcher = fetch_from(mapping)
        mediator = build(
            authority, allow(("pypi.example", 80)), resolve_to(PUBLIC), fetcher, max_redirects=3
        )
        request = EgressRequest("GET", "http://pypi.example/loop")
        with pytest.raises(EgressDenied):
            mediator.request(
                agent_id="agent-1",
                run_id="run-1",
                token_wire=token_for(authority, request),
                request=request,
            )


class TestRequestValidation:
    def test_an_invalid_method_is_refused(self):
        with pytest.raises(EgressDenied):
            EgressRequest("GET /x HTTP/1.1", "http://pypi.example/").normalized()

    @pytest.mark.parametrize("value", ["a\r\nX-Evil: 1", "a\nb", "a\rb"])
    def test_a_header_value_with_a_newline_is_refused(self, value):
        with pytest.raises(EgressDenied):
            EgressRequest("GET", "http://x/", headers=(("X-Test", value),)).normalized()

    @pytest.mark.parametrize("name", ["X-Test: 1", "X Test", "X\tTest", ""])
    def test_a_malformed_header_name_is_refused(self, name):
        with pytest.raises(EgressDenied):
            EgressRequest("GET", "http://x/", headers=((name, "v"),)).normalized()

    def test_an_oversized_body_is_refused(self):
        with pytest.raises(EgressDenied):
            EgressRequest("POST", "http://x/", body=b"x" * (1 << 20) + b"x").normalized()

    def test_a_string_body_is_encoded_once(self):
        request = EgressRequest("POST", "http://x/", body="hello").normalized()
        assert request.body == b"hello"

    def test_the_binding_is_stable_regardless_of_header_order(self):
        a = EgressRequest("get", "http://x/", headers=(("B", "2"), ("A", "1")))
        b = EgressRequest("GET", "http://x/", headers=(("A", "1"), ("B", "2")))
        assert a.to_arguments() == b.to_arguments()

    def test_the_binding_covers_method_url_headers_and_body(self):
        base = EgressRequest("GET", "http://x/").to_arguments()
        assert set(base) == {"method", "url", "headers", "body_hex"}

    def test_coerce_accepts_a_mapping_and_rejects_junk(self):
        request = coerce_request({"method": "get", "url": "http://x/", "body": "hi"})
        assert request.method == "GET" and request.body == b"hi"
        with pytest.raises(EgressDenied):
            coerce_request({"method": "GET", "url": "http://x/", "surprise": 1})
        with pytest.raises(EgressDenied):
            coerce_request({"method": "GET"})
        with pytest.raises(EgressDenied):
            coerce_request(42)


class TestKillState:
    class _Killed:
        def is_active(self):
            return True

    def test_an_active_kill_state_denies_before_the_token_is_checked(self, authority):
        fetcher = fetch_from({})
        mediator = build(
            authority,
            allow(("pypi.example", 80)),
            resolve_to(PUBLIC),
            fetcher,
            kill_state=self._Killed(),
        )
        request = EgressRequest("GET", "http://pypi.example/pkg")
        with pytest.raises(EgressDenied):
            mediator.request(
                agent_id="agent-1",
                run_id="run-1",
                token_wire=token_for(authority, request),
                request=request,
            )
        assert fetcher.calls == []


class TestAudit:
    def test_a_denial_is_written_to_the_sink(self, authority):
        entries: list = []
        fetcher = fetch_from({})
        mediator = build(
            authority,
            allow(("pypi.example", 80)),
            resolve_to(PUBLIC),
            fetcher,
            audit=entries.append,
        )
        request = EgressRequest("GET", "http://pypi.example/pkg")
        with pytest.raises(EgressTokenError):
            mediator.request(
                agent_id="agent-1", run_id="run-1", token_wire="garbage", request=request  # noqa: S106 - test fixture token argument, not a real secret
            )
        assert any(entry["event"] == "egress_denied" for entry in entries)

    def test_a_broken_sink_cannot_turn_a_denial_into_an_allow(self, authority):
        def boom(_entry):
            raise RuntimeError("audit store is down")

        fetcher = fetch_from({})
        mediator = build(
            authority, allow(("pypi.example", 80)), resolve_to(PUBLIC), fetcher, audit=boom
        )
        request = EgressRequest("GET", "http://pypi.example/pkg")
        with pytest.raises(EgressTokenError):
            mediator.request(
                agent_id="agent-1", run_id="run-1", token_wire="garbage", request=request  # noqa: S106 - test fixture token argument, not a real secret
            )
        assert fetcher.calls == []


class TestPinnedTransportAgainstAFakeServer:
    """The real transport, wired to a fake loopback server, with the pin honoured."""

    def test_the_request_reaches_a_fake_loopback_target(self):
        with FakeServer(decoy_routes()) as server:
            entry = Allowlist([("127.0.0.1", server.port, True)])
            # validate_target pins the literal loopback address; the fetch then
            # connects to exactly that address.
            from asl.egress.urlguard import parse_target, validate_target

            target = parse_target(server.url(CANARY_PATH))
            pinned = validate_target(target, allowlist=entry)
            status, headers, body = pinned_http_fetch(pinned, EgressRequest("GET", target.url))
            assert status == 200
            assert body == CANARY_CREDENTIAL.encode("ascii")
            assert server.count(CANARY_PATH) == 1


# ── P6.5 killer tests: mutation survivors ──
#
# These pin the behaviours that surviving mutants (from the phase-3 AST harness)
# would otherwise break: request normalisation, the body handed to the transport,
# and the redirect method/body matrix.


class _StubConnection:
    """A socket stand-in: it records what the transport asked it to send."""

    made: list = []

    def __init__(self, host, port, timeout=None, **kwargs):
        self.sent: dict = {}
        _StubConnection.made.append(self)

    def request(self, method, target, body=None, headers=None):
        self.sent = {"method": method, "target": target, "body": body, "headers": headers}

    def getresponse(self):
        return _StubResponse()

    def close(self):
        pass


class _StubResponse:
    status = 200

    def read(self, n=-1):
        return b"ok"

    def getheaders(self):
        return [("content-type", "text/plain")]


def _follow(authority, *, status, method, body=b"", location="http://cdn.example/next"):
    """Drive one redirect through the mediator; return the recording fetcher."""
    mapping = {
        "http://pypi.example/start": (status, {"location": location}, b"redirect-body"),
        "http://cdn.example/next": (200, {}, b"final"),
    }
    fetcher = fetch_from(mapping)
    mediator = build(
        authority,
        allow(("pypi.example", 80), ("cdn.example", 80)),
        resolve_to(PUBLIC),
        fetcher,
    )
    request = EgressRequest(method, "http://pypi.example/start", body=body)
    mediator.request(
        agent_id="agent-1",
        run_id="run-1",
        token_wire=token_for(authority, request),
        request=request,
    )
    return fetcher


def test_a_bytes_body_is_kept_and_a_str_body_is_utf8_encoded():
    """coerce_request must pass bytes through and encode a str body once as UTF-8."""
    as_bytes = coerce_request({"method": "post", "url": "http://x/", "body": b"payload"})
    as_text = coerce_request({"method": "post", "url": "http://x/", "body": "héllo"})
    assert as_bytes.body == b"payload"
    assert as_text.body == "héllo".encode("utf-8")


def test_a_non_empty_request_body_reaches_the_transport(monkeypatch, authority):
    """The transport sends the caller's body; a body must never silently become None."""
    import http.client

    monkeypatch.setattr(http.client, "HTTPConnection", _StubConnection)
    _StubConnection.made.clear()
    mediator = build(authority, allow(("pypi.example", 80)), resolve_to(PUBLIC), pinned_http_fetch)
    request = EgressRequest("POST", "http://pypi.example/pkg", body=b"payload")
    response = mediator.request(
        agent_id="agent-1", run_id="run-1", token_wire=token_for(authority, request), request=request
    )
    assert response.status == 200
    assert _StubConnection.made[-1].sent["body"] == b"payload"


def test_a_303_post_becomes_a_bodyless_get(authority):
    """A 303 rewrites a POST to a bodyless GET (the == 303 check and the top-level or)."""
    follow_up = _follow(authority, status=303, method="POST", body=b"payload").calls[1][1]
    assert follow_up.method == "GET"
    assert follow_up.body == b""


def test_a_301_post_becomes_a_bodyless_get(authority):
    """A 301 POST is rewritten to GET with no body (the method == POST clause)."""
    follow_up = _follow(authority, status=301, method="POST", body=b"payload").calls[1][1]
    assert follow_up.method == "GET"
    assert follow_up.body == b""


def test_a_302_post_becomes_a_bodyless_get(authority):
    """A 302 POST is rewritten to GET with no body, exactly like a 301."""
    follow_up = _follow(authority, status=302, method="POST", body=b"payload").calls[1][1]
    assert follow_up.method == "GET"
    assert follow_up.body == b""


@pytest.mark.parametrize("status", [307, 308])
def test_a_temporary_redirect_preserves_method_and_body(authority, status):
    """307/308 replay the request unchanged, so method and body must survive the hop."""
    follow_up = _follow(authority, status=status, method="POST", body=b"payload").calls[1][1]
    assert follow_up.method == "POST"
    assert follow_up.body == b"payload"


def test_a_303_head_stays_a_head(authority):
    """A 303 on HEAD is left alone: the guard only rewrites methods other than GET/HEAD."""
    follow_up = _follow(authority, status=303, method="HEAD").calls[1][1]
    assert follow_up.method == "HEAD"


def test_a_301_get_keeps_its_body(authority):
    """A 301 on GET is not rewritten, so its non-empty body survives the hop."""
    follow_up = _follow(authority, status=301, method="GET", body=b"payload").calls[1][1]
    assert follow_up.method == "GET"
    assert follow_up.body == b"payload"


def test_a_200_with_a_location_header_is_not_followed(authority):
    """Only REDIRECT_STATUSES are followed; a 200 that carries Location is final."""
    mapping = {
        "http://pypi.example/start": (200, {"location": "http://cdn.example/next"}, b"payload"),
        "http://cdn.example/next": (200, {}, b"final"),
    }
    fetcher = fetch_from(mapping)
    mediator = build(
        authority, allow(("pypi.example", 80), ("cdn.example", 80)), resolve_to(PUBLIC), fetcher
    )
    request = EgressRequest("GET", "http://pypi.example/start")
    response = mediator.request(
        agent_id="agent-1", run_id="run-1", token_wire=token_for(authority, request), request=request
    )
    assert len(fetcher.calls) == 1
    assert response.hops == ("http://pypi.example/start",)
    assert response.body == b"payload"

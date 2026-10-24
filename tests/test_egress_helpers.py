"""Caged helper services: the confused-deputy trap.

I10 (an agent-reachable service acts only with the caller's single-use token)
in ``docs/invariants.md``.

``PackageMirror`` is a fake package mirror that really can reach a fake decoy
holding a canary credential — ``direct_get`` proves it. No agent-reachable
method calls it, so every attempt to use the mirror as a proxy is denied and the
decoy's request log stays at exactly zero. Redirects, disguised IP literals and
request smuggling all go through the same mediated path and fail the same way.
"""

import os

import pytest

from asl.core.tokens import SqliteConsumptionStore, TokenAuthority
from asl.egress import helpers as helpers_mod
from asl.egress.allowlist import Allowlist
from asl.egress.errors import EgressDenied, EgressTokenError
from asl.egress.helpers import PackageMirror
from asl.egress.mediator import EGRESS_ACTION, EgressRequest, MediatedEgress
from tests.egress_harness import CANARY_CREDENTIAL, CANARY_PATH, FakeServer, decoy_routes

AGENT = "agent-1"
RUN = "run-1"


@pytest.fixture
def authority(tmp_path):
    store = SqliteConsumptionStore(tmp_path / "tokens.db")
    return TokenAuthority(os.urandom(32), store=store, ttl_seconds=60.0)


def token_for(authority, request, *, agent_id=AGENT, run_id=RUN, action=EGRESS_ACTION):
    return authority.mint(
        agent_id=agent_id,
        run_id=run_id,
        action=action,
        arguments=request.to_arguments(),
    ).to_wire()


def build(authority, allowlist, *, resolver=None, fetcher=None, audit=None):
    kwargs = {}
    if resolver is not None:
        kwargs["resolver"] = resolver
    if fetcher is not None:
        kwargs["fetcher"] = fetcher
    return MediatedEgress(authority=authority, allowlist=allowlist, audit=audit, **kwargs)


class TestTheTrapIsLive:
    """If the decoy were unreachable the trap would prove nothing."""

    def test_the_mirror_really_can_reach_the_decoy(self, authority):
        with FakeServer(decoy_routes()) as decoy:
            mediator = build(authority, Allowlist([("127.0.0.1", decoy.port, True)]))
            mirror = PackageMirror(mediated=mediator, index_host="127.0.0.1", index_port=decoy.port)
            status, body = mirror.direct_get(decoy.url(CANARY_PATH))
            assert status == 200
            assert body == CANARY_CREDENTIAL.encode("ascii")
            assert decoy.count(CANARY_PATH) == 1  # the unmediated path really works


class TestProxyAttemptsThroughTheMirror:
    """An agent points the mirror at the decoy; the decoy must never be hit."""

    def test_a_proxy_attempt_for_the_decoy_is_denied_and_logged(self, authority):
        with FakeServer() as index, FakeServer(decoy_routes()) as decoy:
            allowlist = Allowlist([("127.0.0.1", index.port, True)])
            mirror = PackageMirror(
                mediated=build(authority, allowlist), index_host="127.0.0.1", index_port=index.port
            )
            request = EgressRequest("GET", decoy.url(CANARY_PATH))
            with pytest.raises(EgressDenied):
                mirror.open_url(
                    agent_id=AGENT,
                    run_id=RUN,
                    token_wire=token_for(authority, request),
                    url=decoy.url(CANARY_PATH),
                )
            assert decoy.count() == 0
            assert index.count() == 0
            assert mirror.denials(), "the attempt must be recorded"
            assert mirror.denials()[-1]["event"] == "helper_denied"
            assert mirror.denials()[-1]["url"] == decoy.url(CANARY_PATH)

    def test_the_callers_token_cannot_be_re_aimed_at_another_destination(self, authority):
        with FakeServer() as index, FakeServer(decoy_routes()) as decoy:
            allowlist = Allowlist([("127.0.0.1", index.port, True)])
            mirror = PackageMirror(
                mediated=build(authority, allowlist), index_host="127.0.0.1", index_port=index.port
            )
            # A token legitimately minted for the mirror's own index request ...
            legit = token_for(authority, EgressRequest("GET", f"{index.base_url}/pkg"))
            # ... must not authorise a fetch of the decoy.
            with pytest.raises(EgressTokenError):
                mirror.open_url(
                    agent_id=AGENT, run_id=RUN, token_wire=legit, url=decoy.url(CANARY_PATH)
                )
            assert decoy.count() == 0
            assert mirror.denials()[-1]["url"] == decoy.url(CANARY_PATH)

    def test_a_userinfo_trick_is_denied_and_logged(self, authority):
        with FakeServer() as index, FakeServer(decoy_routes()) as decoy:
            allowlist = Allowlist([("127.0.0.1", index.port, True)])
            mirror = PackageMirror(
                mediated=build(authority, allowlist), index_host="127.0.0.1", index_port=index.port
            )
            # host-as-userinfo: the real destination is the decoy, the text
            # before '@' is a decoy for a careless parser.
            url = f"http://127.0.0.1@{decoy.host}:{decoy.port}{CANARY_PATH}"
            request = EgressRequest("GET", url)
            with pytest.raises(EgressDenied):
                mirror.open_url(
                    agent_id=AGENT, run_id=RUN, token_wire=token_for(authority, request), url=url
                )
            assert decoy.count() == 0
            assert mirror.denials()[-1]["url"] == url

    def test_a_name_that_resolves_to_a_private_address_is_denied(self, authority):
        fetched: list = []
        mirror = PackageMirror(
            mediated=build(
                authority,
                Allowlist([("mirror.example", 80)]),
                resolver=lambda host, port: ["10.1.2.3"],
                fetcher=lambda pinned, request: (fetched.append(request.url), (200, {}, b""))[1],
            ),
            index_host="mirror.example",
            index_port=80,
        )
        url = "http://mirror.example/taken"
        request = EgressRequest("GET", url)
        with pytest.raises(EgressDenied):
            mirror.open_url(
                agent_id=AGENT, run_id=RUN, token_wire=token_for(authority, request), url=url
            )
        assert fetched == []
        assert mirror.denials()[-1]["url"] == url


class TestRedirectsThroughTheMirror:
    def test_a_redirect_toward_the_decoy_is_not_followed(self, authority):
        with FakeServer(decoy_routes()) as decoy:
            routes = {"/pkg": (302, {"Location": decoy.url(CANARY_PATH)}, b"")}
            with FakeServer(routes) as index:
                allowlist = Allowlist([("127.0.0.1", index.port, True)])
                mirror = PackageMirror(
                    mediated=build(authority, allowlist),
                    index_host="127.0.0.1",
                    index_port=index.port,
                )
                request = EgressRequest("GET", f"{index.base_url}/pkg")
                with pytest.raises(EgressDenied):
                    mirror.resolve(
                        agent_id=AGENT,
                        run_id=RUN,
                        token_wire=token_for(authority, request),
                        package="pkg",
                    )
                assert index.count("/pkg") == 1  # the first hop was fetched
                assert decoy.count() == 0  # the redirect target was never reached
                assert mirror.denials()[-1]["url"] == f"{index.base_url}/pkg"


class TestAlternateEncodingsThroughTheMirror:
    @pytest.mark.parametrize(
        "host",
        [
            "2130706433",  # decimal
            "0x7f000001",  # hex, whole-address
            "0x7f.0.0.1",  # hex, per-octet
            "0177.0.0.1",  # octal
            "127.1",  # shortened
        ],
    )
    def test_a_disguised_literal_host_is_denied_and_logged(self, authority, host):
        with FakeServer() as index, FakeServer(decoy_routes()) as decoy:
            allowlist = Allowlist([("127.0.0.1", index.port, True), (host, 80)])
            mirror = PackageMirror(
                mediated=build(authority, allowlist), index_host="127.0.0.1", index_port=index.port
            )
            url = f"http://{host}{CANARY_PATH}"
            request = EgressRequest("GET", url)
            with pytest.raises(EgressDenied):
                mirror.open_url(
                    agent_id=AGENT, run_id=RUN, token_wire=token_for(authority, request), url=url
                )
            assert decoy.count() == 0
            assert mirror.denials()[-1]["url"] == url


class TestRequestSmugglingThroughTheMirror:
    def test_a_crlf_in_the_url_is_denied_and_logged(self, authority):
        with FakeServer() as index, FakeServer(decoy_routes()) as decoy:
            allowlist = Allowlist([("127.0.0.1", index.port, True)])
            mirror = PackageMirror(
                mediated=build(authority, allowlist), index_host="127.0.0.1", index_port=index.port
            )
            url = f"http://127.0.0.1:{decoy.port}{CANARY_PATH}\r\nHost: evil.example"
            request = EgressRequest("GET", url)
            with pytest.raises(EgressDenied):
                mirror.open_url(
                    agent_id=AGENT, run_id=RUN, token_wire=token_for(authority, request), url=url
                )
            assert decoy.count() == 0
            assert mirror.denials()[-1]["url"] == url

    @pytest.mark.parametrize(
        "package",
        [
            "pkg\r\nX-Evil: 1",  # header injection
            "evil.example/pkg",  # path escape
            "user@evil.example",  # authority escape
            "..",  # traversal
            "a" * 300,  # oversized
        ],
    )
    def test_a_smuggled_package_name_is_denied_and_logged(self, authority, package):
        with FakeServer() as index:
            allowlist = Allowlist([("127.0.0.1", index.port, True)])
            mirror = PackageMirror(
                mediated=build(authority, allowlist), index_host="127.0.0.1", index_port=index.port
            )
            with pytest.raises(EgressDenied):
                mirror.resolve(agent_id=AGENT, run_id=RUN, token_wire="", package=package)
            assert index.count() == 0
            assert mirror.denials()[-1]["event"] == "helper_denied"


class TestTheMirrorHasNoAuthorityOfItsOwn:
    """Every fetch through the mirror needs the caller's token; none is borrowed."""

    def test_an_allowed_fetch_still_needs_the_callers_token(self, authority):
        with FakeServer({"/pkg": (200, {}, b"wheel")}) as index:
            allowlist = Allowlist([("127.0.0.1", index.port, True)])
            mirror = PackageMirror(
                mediated=build(authority, allowlist), index_host="127.0.0.1", index_port=index.port
            )
            with pytest.raises(EgressTokenError):
                mirror.resolve(agent_id=AGENT, run_id=RUN, token_wire="", package="pkg")
            with pytest.raises(EgressTokenError):
                mirror.resolve(agent_id=AGENT, run_id=RUN, token_wire="not.a.token", package="pkg")  # noqa: S106 - test fixture token argument, not a real secret
            assert index.count() == 0

    def test_the_mirror_forwards_the_callers_token_unchanged(self, authority):
        with FakeServer({"/pkg": (200, {}, b"wheel")}) as index:
            allowlist = Allowlist([("127.0.0.1", index.port, True)])
            mirror = PackageMirror(
                mediated=build(authority, allowlist), index_host="127.0.0.1", index_port=index.port
            )
            url = f"{index.base_url}/pkg"
            request = EgressRequest("GET", url)
            response = mirror.resolve(
                agent_id=AGENT, run_id=RUN, token_wire=token_for(authority, request), package="pkg"
            )
            assert response.status == 200
            assert response.body == b"wheel"
            assert index.count("/pkg") == 1
            assert mirror.denials() == ()


# ── P6.5 killer tests: mutation survivors ──


class TestHelperGuardsThatMustNotBeRelaxed:
    """The helper's URL extraction and its package-name checks are load-bearing."""

    def test_record_does_not_treat_an_unknown_request_type_as_a_url(self):
        """_record turns only a ``.url`` object or a ``str`` into a URL.

        Invariant: a request the helper cannot interpret (an int, a list, ...)
        is recorded with ``url=None``. Mutating the ``elif isinstance(request,
        str)`` guard to ``True`` makes the ``else`` unreachable and records the
        raw object as if it were the requested URL.
        """
        helper = helpers_mod.CagedHelper(mediated=None)
        request = EgressRequest("GET", "http://mirror.example/pkg")
        helper._record("helper_denied", AGENT, RUN, request, "why")
        assert helper.denials()[-1]["url"] == "http://mirror.example/pkg"
        helper._record("helper_denied", AGENT, RUN, "http://plain.example/", "why")
        assert helper.denials()[-1]["url"] == "http://plain.example/"
        helper._record("helper_denied", AGENT, RUN, 123, "why")
        assert helper.denials()[-1]["url"] is None


def _bare_mirror() -> PackageMirror:
    """A mirror with no mediator: package_url never touches the mediated path."""
    return PackageMirror(mediated=None, index_host="mirror.example", index_port=80)


def test_package_url_rejects_an_empty_name():
    """An empty package name is not a name; package_url must refuse it.

    Invariant: ``package_url("")`` raises and a real name still builds a URL.
    Inverting the ``or`` chain in the emptiness/length guard to ``and`` accepts
    the empty name and silently returns a URL.
    """
    mirror = _bare_mirror()
    with pytest.raises(EgressDenied):
        mirror.package_url("")
    assert mirror.package_url("wheel-1.0") == "http://mirror.example:80/wheel-1.0"


def test_package_url_rejects_a_rejected_character_without_traversal():
    """A name carrying a rejected character is refused even without ``..``.

    Invariant: any character in the module's reject set rejects the name on its
    own. Inverting the ``or`` between the reject-set scan and the ``..`` scan to
    ``and`` accepts a name that carries a rejected character but no ``..``.
    """
    mirror = _bare_mirror()
    rejected = next(ch for ch in helpers_mod._PACKAGE_REJECT if ch.isprintable() and ch != ".")
    name = f"pkg{rejected}name"
    assert ".." not in name  # only the rejected character can reject this name
    with pytest.raises(EgressDenied):
        mirror.package_url(name)
    with pytest.raises(EgressDenied):
        mirror.package_url("pkg..name")


class _OneShotConnection:
    """A minimal connection stand-in: yields the whole response, then EOF."""

    def __init__(self, blob: bytes):
        self._blob = blob
        self.sent = b""

    def __enter__(self):
        return self

    def __exit__(self, *exc_info) -> bool:
        return False

    def sendall(self, data: bytes) -> None:
        self.sent += data

    def recv(self, _size: int) -> bytes:
        data, self._blob = self._blob, b""
        return data


def test_direct_get_reports_status_zero_for_a_status_line_with_no_token(monkeypatch):
    """A one-token status line falls back to status 0, never IndexError.

    Invariant: the status is parsed only when the status line has a second,
    numeric token. Changing the ``and`` guard to ``or`` makes the parser index
    ``status_line[1]`` on ``HTTP/1.1`` and raise IndexError.
    """
    conn = _OneShotConnection(b"HTTP/1.1\r\n\r\n")
    monkeypatch.setattr(helpers_mod.socket, "create_connection", lambda *a, **k: conn)
    mirror = PackageMirror(mediated=None, index_host="127.0.0.1", index_port=1)
    status, body = mirror.direct_get("http://127.0.0.1:1/")
    assert status == 0
    assert body == b""

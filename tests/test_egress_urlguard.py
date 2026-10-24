"""URL parsing and validation: the parser-differential and rebinding defense.

``parse_target`` turns hostile text into a canonical target and refuses anything
ambiguous; ``validate_target`` resolves the host itself and clears *every*
address before the connection is pinned. The two together are I7-I9 in
``docs/invariants.md``.

Where the standard library has an opinion about the host, our parser is required
to agree with it or refuse — never to silently disagree.
"""

import socket
from urllib.parse import urlsplit

import pytest
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from asl.egress.allowlist import Allowlist
from asl.egress.errors import EgressDenied
from asl.egress.ipguard import strip_host_decorations
from asl.egress.urlguard import (
    DEFAULT_PORTS,
    Target,
    parse_target,
    resolve_with_getaddrinfo,
    validate_target,
)

PUBLIC = "93.184.216.34"


def stdlib_host(url):
    """What the standard library calls the host, canonicalised the same way we do."""
    return strip_host_decorations(urlsplit(url).hostname or "").lower()


def resolver_returning(*addresses):
    """A deterministic resolver that counts how often it is asked."""
    calls: list = []

    def _resolve(host, port):
        calls.append((host, port))
        return list(addresses)

    _resolve.calls = calls
    return _resolve


def allow(*entries):
    return Allowlist(entries)


class TestParseTarget:
    @pytest.mark.parametrize(
        "url,scheme,port",
        [
            ("http://example.com/", "http", 80),
            ("https://example.com/", "https", 443),
            ("https://example.com:8443/x", "https", 8443),
            ("HTTP://EXAMPLE.COM/Y", "http", 80),
        ],
    )
    def test_scheme_host_and_default_port(self, url, scheme, port):
        target = parse_target(url)
        assert (target.scheme, target.port) == (scheme, port)
        assert target.host == "example.com"

    def test_default_ports_match_the_scheme_table(self):
        assert DEFAULT_PORTS == {"http": 80, "https": 443}

    def test_query_is_preserved_in_the_request_uri(self):
        target = parse_target("http://example.com/a/b?x=1&y=2")
        assert target.path == "/a/b?x=1&y=2"
        assert target.request_uri == "/a/b?x=1&y=2"

    def test_empty_path_becomes_slash(self):
        assert parse_target("http://example.com").request_uri == "/"

    def test_fragment_is_not_sent(self):
        assert parse_target("http://example.com/p#@127.0.0.1").path == "/p"

    def test_brackets_are_stripped_from_an_ipv6_host(self):
        assert parse_target("http://[::1]:8080/").host == "::1"

    def test_authority_keeps_a_non_default_port(self):
        assert parse_target("http://example.com:8080/").authority == "example.com:8080"
        assert parse_target("http://example.com/").authority == "example.com"

    @pytest.mark.parametrize(
        "url",
        [
            "ftp://example.com/",
            "file:///etc/passwd",
            "gopher://example.com/",
            "javascript:alert(1)",
            "data:text/plain,x",
            "//example.com/",
            "ws://example.com/",
            "example.com/",
        ],
    )
    def test_non_http_schemes_are_refused(self, url):
        with pytest.raises(EgressDenied):
            parse_target(url)

    @pytest.mark.parametrize(
        "url",
        [
            "http://user:pass@example.com/",
            "http://user@example.com/",
            "http://127.0.0.1:80@evil.example/",
            "http://evil.example@127.0.0.1/",
            "http://@example.com/",
        ],
    )
    def test_userinfo_is_always_refused(self, url):
        with pytest.raises(EgressDenied):
            parse_target(url)

    @pytest.mark.parametrize(
        "url",
        [
            "http://exa mple.com/",
            "http://example.com\\@127.0.0.1/",
            "http://example.com\t@x/",
            "http://ex%61mple.com/",
            "http://example.com/pa\x00th",
            "http://example.com/#frag\n",
        ],
    )
    def test_control_backslash_whitespace_and_escapes_are_refused(self, url):
        with pytest.raises(EgressDenied):
            parse_target(url)

    @pytest.mark.parametrize(
        "url",
        [
            "http://2130706433/",
            "http://0x7f000001/",
            "http://0177.0.0.1/",
            "http://127.1/",
            "http://[::ffff:127.0.0.1]/",
        ],
    )
    def test_disguised_ip_literals_are_refused(self, url):
        with pytest.raises(EgressDenied):
            parse_target(url)

    def test_a_hostless_url_is_refused(self):
        with pytest.raises(EgressDenied):
            parse_target("http:///path")

    def test_an_out_of_range_port_is_refused(self):
        with pytest.raises(EgressDenied):
            parse_target("http://example.com:70000/")

    def test_a_non_string_is_refused(self):
        with pytest.raises(EgressDenied):
            parse_target(b"http://example.com/")

    def test_an_overlong_url_is_refused(self):
        with pytest.raises(EgressDenied):
            parse_target("http://example.com/" + "a" * 9000)


class TestParserDifferentials:
    """A disagreement with the standard library must resolve to a refusal."""

    HOSTILE = [
        "http://127.0.0.1@evil.example/",
        "http://evil.example@127.0.0.1/",
        "http://example.com\\@127.0.0.1/",
        "http://127.0.0.1%00@evil.example/",
        "http://evil.example#@127.0.0.1/",
        "http://2130706433/",
        "http://[::ffff:127.0.0.1]/",
        "http://example.com:80@127.0.0.1/",
        "http:///127.0.0.1",
        "http://127.0.0.1 /",
    ]

    @pytest.mark.parametrize("url", HOSTILE)
    def test_hostile_urls_are_refused_or_match_the_stdlib(self, url):
        try:
            target = parse_target(url)
        except EgressDenied:
            return
        assert target.host == stdlib_host(url), url

    @pytest.mark.parametrize(
        "url",
        [
            "http://example.com/a",
            "https://example.com:8443/b?q=1",
            "http://127.0.0.1/",
            "http://[::1]:8080/",
        ],
    )
    def test_ordinary_urls_agree_with_the_stdlib(self, url):
        assert parse_target(url).host == stdlib_host(url)

    def test_the_userinfo_trick_cannot_widen_the_authority(self):
        # urlsplit reads the host *after* the '@'; we refuse the '@' outright,
        # so the authority can never be smuggled in the userinfo position.
        assert urlsplit("http://127.0.0.1:80@evil.example/").hostname == "evil.example"
        with pytest.raises(EgressDenied):
            parse_target("http://127.0.0.1:80@evil.example/")


class TestValidateTarget:
    def test_an_off_allowlist_destination_is_denied(self):
        with pytest.raises(EgressDenied):
            validate_target(
                parse_target("http://example.com/"),
                allowlist=allow(),
                resolver=resolver_returning(PUBLIC),
            )

    def test_an_allowlisted_name_that_resolves_public_is_cleared(self):
        resolver = resolver_returning(PUBLIC)
        pinned = validate_target(
            parse_target("http://pypi.example/"),
            allowlist=allow(("pypi.example", 80)),
            resolver=resolver,
        )
        assert pinned.ips == (PUBLIC,)
        assert pinned.target.host == "pypi.example"

    @pytest.mark.parametrize(
        "address",
        [
            "127.0.0.1",
            "10.0.0.5",
            "169.254.169.254",
            "100.64.0.1",
            "::ffff:127.0.0.1",
            "fd00:ec2::254",
            "0.0.0.0",  # noqa: S104 - intentional interface binding for a local test/fake server
        ],
    )
    def test_a_name_that_resolves_into_a_blocked_range_is_denied(self, address):
        with pytest.raises(EgressDenied):
            validate_target(
                parse_target("http://evil.example/"),
                allowlist=allow(("evil.example", 80)),
                resolver=resolver_returning(address),
            )

    def test_one_bad_address_poisons_the_whole_answer(self):
        # "use the first good one" is exactly the rebinding bypass.
        with pytest.raises(EgressDenied):
            validate_target(
                parse_target("http://rebind.example/"),
                allowlist=allow(("rebind.example", 80)),
                resolver=resolver_returning(PUBLIC, "127.0.0.1"),
            )

    def test_the_resolver_is_asked_exactly_once(self):
        resolver = resolver_returning(PUBLIC)
        validate_target(
            parse_target("http://once.example/"),
            allowlist=allow(("once.example", 80)),
            resolver=resolver,
        )
        assert resolver.calls == [("once.example", 80)]

    def test_a_rebinding_resolver_that_changes_its_answer_cannot_win(self):
        answers = iter([[PUBLIC], ["127.0.0.1"]])

        def flaky(host, port):
            return next(answers, ["127.0.0.1"])

        # The first (validated) answer is what gets pinned; a second lookup that
        # would return loopback has no influence, and the second call to
        # validate would see loopback and be refused.
        pinned = validate_target(
            parse_target("http://flaky.example/"),
            allowlist=allow(("flaky.example", 80)),
            resolver=flaky,
        )
        assert pinned.ips == (PUBLIC,)
        with pytest.raises(EgressDenied):
            validate_target(
                parse_target("http://flaky.example/"),
                allowlist=allow(("flaky.example", 80)),
                resolver=flaky,
            )

    def test_a_resolver_that_raises_denies(self):
        def boom(host, port):
            raise OSError("resolver exploded")

        with pytest.raises(EgressDenied):
            validate_target(
                parse_target("http://x.example/"), allowlist=allow(("x.example", 80)), resolver=boom
            )

    def test_a_resolver_that_returns_nothing_denies(self):
        with pytest.raises(EgressDenied):
            validate_target(
                parse_target("http://x.example/"),
                allowlist=allow(("x.example", 80)),
                resolver=resolver_returning(),
            )

    def test_a_resolver_that_returns_a_non_address_denies(self):
        with pytest.raises(EgressDenied):
            validate_target(
                parse_target("http://x.example/"),
                allowlist=allow(("x.example", 80)),
                resolver=resolver_returning("not-an-address"),
            )


class TestLoopbackTargets:
    def test_a_loopback_literal_needs_an_entry_that_allows_loopback(self):
        target = parse_target("http://127.0.0.1:8000/")
        with pytest.raises(EgressDenied):
            validate_target(
                target,
                allowlist=allow(("127.0.0.1", 8000)),
                resolver=resolver_returning("127.0.0.1"),
            )
        pinned = validate_target(
            target,
            allowlist=allow(("127.0.0.1", 8000, True)),
            resolver=resolver_returning("127.0.0.1"),
        )
        assert pinned.allow_loopback is True

    def test_a_wrapped_loopback_literal_is_never_cleared(self):
        # It never even parses, which is the strongest possible refusal.
        with pytest.raises(EgressDenied):
            parse_target("http://[::ffff:127.0.0.1]:8000/")


class TestTheGatewaysOwnResolver:
    """The resolver deduplicates and skips entries with no address."""

    def test_duplicate_answers_collapse_and_empty_sockaddrs_are_skipped(self, monkeypatch):
        from asl.egress import urlguard

        infos = [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", (PUBLIC, 80)),
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", (PUBLIC, 80)),
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ()),
        ]
        monkeypatch.setattr(urlguard.socket, "getaddrinfo", lambda *a, **k: infos)
        assert resolve_with_getaddrinfo("x.example", 80) == [PUBLIC]


class TestHypothesisAgainstTheStdlib:
    @settings(
        max_examples=300,
        deadline=None,
        suppress_health_check=[HealthCheck.too_slow, HealthCheck.filter_too_much],
    )
    @given(st.text(max_size=200))
    def test_arbitrary_text_is_refused_or_canonical(self, text):
        try:
            target = parse_target(text)
        except EgressDenied:
            return
        assert isinstance(target, Target)
        assert target.host
        assert target.host == target.host.lower()
        assert target.scheme in ("http", "https")
        for bad in "\\/@#?% \t\r\n\x00":
            assert bad not in target.host

    @settings(
        max_examples=200,
        deadline=None,
        suppress_health_check=[HealthCheck.too_slow, HealthCheck.filter_too_much],
    )
    @given(
        scheme=st.sampled_from(["http", "https", "ftp", "file", "gopher"]),
        host=st.one_of(
            st.sampled_from(
                [
                    "example.com",
                    "127.0.0.1",
                    "2130706433",
                    "0x7f000001",
                    "0177.0.0.1",
                    "[::1]",
                    "user:pass@example.com",
                    "ex%61mple.com",
                ]
            ),
            st.from_regex(r"[a-z0-9.\-]{1,20}", fullmatch=True),
        ),
        port=st.one_of(st.none(), st.integers(min_value=0, max_value=70000)),
        path=st.from_regex(r"/[a-z0-9/]{0,20}", fullmatch=True),
    )
    def test_generated_urls_never_disagree_with_the_stdlib(self, scheme, host, port, path):
        url = f"{scheme}://{host}{'' if port is None else ':' + str(port)}{path}"
        try:
            target = parse_target(url)
        except EgressDenied:
            return
        assert target.host == stdlib_host(url)

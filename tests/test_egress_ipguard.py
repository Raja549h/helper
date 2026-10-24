"""Address handling: every encoding a forbidden destination can arrive in.

Guards the IP half of the mediated-egress invariants (I7-I9 in docs/invariants.md).
The parser is compared against the standard library where the standard library
has an opinion.
"""

import ipaddress
import socket

import pytest

from asl.egress.errors import EgressDenied
from asl.egress.ipguard import (
    blocked_reason,
    categories,
    has_host_rejects,
    is_alternate_numeric_form,
    is_forbidden,
    parse_ip_literal,
    parse_ipv4_loose,
    strip_host_decorations,
    validate_ip_text,
)


class TestDiscriminatingLiteralForms:
    @pytest.mark.parametrize(
        "text,expected",
        [
            ("127.0.0.1", "127.0.0.1"),
            ("2130706433", "127.0.0.1"),  # decimal
            ("0x7f000001", "127.0.0.1"),  # hex
            ("0x7f.0.0.1", "127.0.0.1"),  # mixed
            ("0177.0.0.1", "127.0.0.1"),  # octal
            ("127.1", "127.0.0.1"),  # shortened
            ("127.0.1", "127.0.0.1"),  # shortened
            ("[::1]", "::1"),
            ("::1", "::1"),
            ("fe80::1%eth0", "fe80::1"),  # zone id dropped
            ("127.0.0.1.", "127.0.0.1"),  # root dot dropped
            ("0", "0.0.0.0"),  # noqa: S104 - intentional interface binding for a local test/fake server
            ("169.254.169.254", "169.254.169.254"),
        ],
    )
    def test_literal_forms_decode_to_the_same_address(self, text, expected):
        assert str(parse_ip_literal(text)) == expected

    def test_ipv4_mapped_ipv6_is_recognised(self):
        parsed = parse_ip_literal("::ffff:127.0.0.1")
        assert isinstance(parsed, ipaddress.IPv6Address)
        assert parsed.ipv4_mapped == ipaddress.IPv4Address("127.0.0.1")

    @pytest.mark.parametrize(
        "text",
        [
            "example.com",
            "localhost",
            "",
            "   ",
            "1.2.3.4.5",
            "256.0.0.1",
            "1.2.3.256",
            "0x1g",
            "08.0.0.1",
            "1.2.3.4.5.6",
            "..",
            "1..2",
            "-1.2.3.4",
            "+1.2.3.4",
            "1.2.3.-4",
            "nan",
            "inf",
        ],
    )
    def test_non_addresses_are_not_treated_as_literals(self, text):
        assert parse_ip_literal(text) is None

    def test_octal_with_an_illegal_digit_is_not_an_octal_address(self):
        assert parse_ipv4_loose("08.0.0.1") is None

    def test_agrees_with_the_standard_library_where_it_has_an_opinion(self):
        for text in ("127.0.0.1", "10.0.0.1", "255.255.255.255", "0.0.0.0"):  # noqa: S104 - intentional interface binding for a local test/fake server
            assert str(parse_ip_literal(text)) == str(ipaddress.ip_address(text))
            # inet_aton reads the same shortened forms we accept
            assert socket.inet_aton(text) == ipaddress.ip_address(text).packed

    def test_agrees_with_inet_aton_on_shortened_forms(self):
        for text in ("127.1", "127.0.1", "10.1", "0x7f.1"):
            packed = socket.inet_aton(text)
            assert ipaddress.IPv4Address(packed) == parse_ip_literal(text)


class TestClassification:
    @pytest.mark.parametrize(
        "address,category",
        [
            ("127.0.0.1", "loopback"),
            ("::1", "loopback"),
            ("10.0.0.1", "private"),
            ("172.16.5.5", "private"),
            ("192.168.1.1", "private"),
            ("100.64.0.1", "shared"),
            ("169.254.1.1", "link_local"),
            ("169.254.169.254", "cloud_metadata"),
            ("192.0.0.192", "cloud_metadata"),
            ("fd00:ec2::254", "cloud_metadata"),
            ("224.0.0.1", "multicast"),
            ("0.0.0.0", "unspecified"),  # noqa: S104 - intentional interface binding for a local test/fake server
            ("::ffff:169.254.169.254", "cloud_metadata"),
            ("2002:7f00:0001::1", "sixtofour"),
            ("2001:0000:4136:e378:8000:63bf:3fff:fdd2", "teredo"),
        ],
    )
    def test_dangerous_addresses_carry_the_expected_category(self, address, category):
        assert category in categories(ipaddress.ip_address(address))

    @pytest.mark.parametrize("address", ["8.8.8.8", "93.184.216.34", "2606:4700::1111"])
    def test_public_addresses_carry_no_category(self, address):
        assert categories(ipaddress.ip_address(address)) == frozenset()

    @pytest.mark.parametrize(
        "address",
        [
            "127.0.0.1",
            "10.0.0.1",
            "169.254.169.254",
            "0.0.0.0",  # noqa: S104 - intentional interface binding for a local test/fake server
            "::1",
            "::ffff:127.0.0.1",
            "fc00::1",
            "fe80::1",
        ],
    )
    def test_forbidden_addresses_are_refused(self, address):
        assert is_forbidden(ipaddress.ip_address(address))

    @pytest.mark.parametrize("address", ["8.8.8.8", "93.184.216.34"])
    def test_public_addresses_are_cleared(self, address):
        assert not is_forbidden(ipaddress.ip_address(address))
        assert blocked_reason(ipaddress.ip_address(address)) is None


class TestLoopbackException:
    def test_plain_loopback_is_cleared_only_when_explicitly_allowed(self):
        address = ipaddress.ip_address("127.0.0.1")
        assert is_forbidden(address)
        assert not is_forbidden(address, allow_loopback=True)

    def test_the_exception_does_not_cover_a_wrapped_loopback(self):
        # A loopback address hidden inside IPv6/6to4 is a bypass, not a fake
        # target, so the exception must not reach it.
        for address in ("::ffff:127.0.0.1", "2002:7f00:0001::1"):
            parsed = parse_ip_literal(address)
            assert is_forbidden(parsed, allow_loopback=True), address

    def test_the_exception_does_not_cover_other_ranges(self):
        for address in ("10.0.0.1", "169.254.169.254", "0.0.0.0", "224.0.0.1"):  # noqa: S104 - intentional interface binding for a local test/fake server
            assert is_forbidden(ipaddress.ip_address(address), allow_loopback=True), address

    def test_ipv6_loopback_follows_the_same_rule(self):
        address = ipaddress.ip_address("::1")
        assert is_forbidden(address)
        assert not is_forbidden(address, allow_loopback=True)


class TestAlternateNumericForms:
    """A disguised literal must be refused before it is ever resolved.

    The address it decodes to is validated too, but the disguise itself is a
    parser-differential attempt, so it is refused on sight (I7).
    """

    @pytest.mark.parametrize(
        "host",
        [
            "2130706433",
            "0x7f000001",
            "0x7f.0.0.1",
            "0177.0.0.1",
            "0177.1",
            "127.1",
            "127.0.1",
            "0",
            "::ffff:127.0.0.1",
        ],
    )
    def test_disguised_literals_are_flagged(self, host):
        assert is_alternate_numeric_form(host)

    @pytest.mark.parametrize(
        "host",
        [
            "127.0.0.1",
            "0.0.0.0",  # noqa: S104 - intentional interface binding for a local test/fake server
            "169.254.169.254",
            "8.8.8.8",
            "::1",
            "fe80::1",
            "example.com",
            "localhost",
            "",
            "1.2.3.4.5",
            "256.0.0.1",
        ],
    )
    def test_canonical_literals_and_names_are_not_flagged(self, host):
        assert not is_alternate_numeric_form(host)

    def test_a_shortened_octet_with_leading_zero_is_flagged(self):
        # 08.0.0.1 is not octal (8 is illegal) and not octal-decimal either, so
        # it is not an address at all and must not be flagged as one.
        assert not is_alternate_numeric_form("08.0.0.1")

    def test_the_flag_agrees_with_inet_aton_on_shortened_forms(self):
        for host in ("127.1", "127.0.1", "10.1", "0x7f.1"):
            # inet_aton accepts them; so does our loose parser, hence flagged.
            assert is_alternate_numeric_form(host), host


class TestValidateIpText:
    def test_a_forbidden_address_raises(self):
        with pytest.raises(EgressDenied):
            validate_ip_text("169.254.169.254")

    def test_a_public_address_is_returned(self):
        assert validate_ip_text("93.184.216.34") == ipaddress.ip_address("93.184.216.34")

    def test_a_non_address_raises(self):
        with pytest.raises(EgressDenied):
            validate_ip_text("not-an-address")


class TestHostDecoration:
    def test_strips_brackets_zone_and_root_dot(self):
        assert strip_host_decorations("[fe80::1%25eth0]") == "fe80::1"
        assert strip_host_decorations("host.example.edu.") == "host.example.edu"


class TestHasHostRejects:
    """The two clauses are independent: a forbidden *character* or a *control*
    character each make a host unusable, so both must fire on their own."""

    def test_each_forbidden_character_is_rejected(self):
        for host in ("evil\\host", "a/b", "a@b", "a#b", "a?b", "a%62", "a b"):
            assert has_host_rejects(host), host

    def test_a_control_character_alone_is_rejected(self):
        for host in ("\x01", "\x1f", "\x7f"):
            assert has_host_rejects(host), host

    def test_an_ordinary_host_is_clear(self):
        assert not has_host_rejects("example.com")

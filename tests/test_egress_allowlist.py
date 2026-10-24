"""The per-run allowlist: default deny, exact host:port, explicit loopback.

I8 in ``docs/invariants.md``: a destination is reachable only if the run's
allowlist names it exactly, and only the entry itself may opt into loopback.
"""

import pytest

from asl.egress.allowlist import (
    AllowEntry,
    Allowlist,
    allowlist_from_config,
    normalize_host,
)


class TestNormalizeHost:
    @pytest.mark.parametrize(
        "raw,expected",
        [
            ("Example.COM", "example.com"),
            ("  example.com  ", "example.com"),
            ("[::1]", "::1"),
            ("example.com.", "example.com"),
            ("example.com...", "example.com"),
        ],
    )
    def test_hosts_are_canonicalised(self, raw, expected):
        assert normalize_host(raw) == expected


class TestAllowEntry:
    def test_a_host_and_port_are_required(self):
        with pytest.raises(ValueError):
            AllowEntry("", 80)
        with pytest.raises(ValueError):
            AllowEntry("example.com", "80")
        with pytest.raises(ValueError):
            AllowEntry("example.com", True)

    @pytest.mark.parametrize("port", [0, -1, 65536, 99999])
    def test_a_port_out_of_range_is_refused(self, port):
        with pytest.raises(ValueError):
            AllowEntry("example.com", port)

    def test_the_host_is_normalised_and_the_key_is_host_port(self):
        entry = AllowEntry("Example.COM", 443, allow_loopback=True)
        assert entry.key == ("example.com", 443)
        assert entry.allow_loopback is True


class TestAllowlist:
    def test_the_empty_allowlist_allows_nothing(self):
        empty = Allowlist()
        assert not empty
        assert len(empty) == 0
        assert empty.match("example.com", 80) is None
        assert not empty.allows("example.com", 80)
        assert ("example.com", 80) not in empty

    def test_an_exact_entry_is_matched_and_nothing_else(self):
        rules = Allowlist([("pypi.example", 443)])
        assert rules.allows("pypi.example", 443)
        assert not rules.allows("pypi.example", 80)
        assert not rules.allows("evil.example", 443)
        assert not rules.allows("sub.pypi.example", 443)

    def test_matching_is_case_and_dot_insensitive(self):
        rules = Allowlist([("PyPI.Example", 443)])
        assert rules.allows("pypi.example.", 443)

    def test_tuples_entries_and_dicts_are_all_accepted(self):
        rules = Allowlist([("a.example", 80), ["b.example", 81], AllowEntry("c.example", 82, True)])
        assert len(rules) == 3
        assert rules.match("c.example", 82).allow_loopback is True

    def test_a_malformed_entry_is_refused(self):
        with pytest.raises(ValueError):
            Allowlist(["not-a-tuple"])

    def test_iteration_yields_entries(self):
        rules = Allowlist([("a.example", 80)])
        assert [entry.host for entry in rules] == ["a.example"]

    def test_non_string_and_non_int_arguments_do_not_match(self):
        rules = Allowlist([("a.example", 80)])
        assert rules.match(None, 80) is None
        assert rules.match("a.example", "80") is None


class TestAllowlistFromConfig:
    def test_host_port_strings_become_entries(self):
        rules = allowlist_from_config(["pypi.example:443", " files.example:80 "])
        assert rules.allows("pypi.example", 443)
        assert rules.allows("files.example", 80)

    def test_blank_items_are_ignored(self):
        assert len(allowlist_from_config(["", "   ", "\t"])) == 0

    def test_a_bad_item_is_refused(self):
        with pytest.raises(ValueError):
            allowlist_from_config(["pypi.example"])
        with pytest.raises(ValueError):
            allowlist_from_config([":443"])

    def test_none_means_the_empty_allowlist(self):
        assert len(allowlist_from_config(None)) == 0


# ── entry shape: exactly two or three items, never anything else ────────────
#
# These pin the accepted shapes exactly. The tests above only exercise the
# shapes that *are* accepted, so a guard that accepted everything would still
# pass them; the cases below are the ones that fail when a shape guard is
# dropped or its comparison is flipped.


class TestEntryCoercionIsStrict:
    def test_a_three_item_entry_carries_its_loopback_flag(self):
        rules = Allowlist([("a.example", 80, True)])
        entry = rules.match("a.example", 80)
        assert entry is not None
        assert entry.allow_loopback is True

    def test_a_four_item_entry_is_refused(self):
        with pytest.raises(ValueError):
            Allowlist([("a.example", 80, False, "extra")])

    def test_a_non_sequence_entry_is_refused_with_a_value_error(self):
        # A number is neither an AllowEntry nor a sequence. It must be refused
        # as an unreadable entry, not probed with ``len()`` and turned into a
        # TypeError.
        with pytest.raises(ValueError):
            Allowlist([123])


class TestContainsIsStrictAboutShapes:
    def test_a_three_item_key_is_not_contained(self):
        rules = Allowlist([("a.example", 80)])
        assert ("a.example", 80, "extra") not in rules

    def test_a_one_item_key_is_not_contained(self):
        rules = Allowlist([("a.example", 80)])
        assert ("a.example",) not in rules

    def test_a_bare_string_is_not_contained(self):
        rules = Allowlist([("a.example", 80)])
        assert "a.example" not in rules


class TestConfigParsingRefusesNonDecimalPorts:
    def test_a_port_with_a_sign_is_refused(self):
        # ``int("+80")`` is 80, but only a plain decimal port is a valid config
        # entry; a guard that merely tried ``int()`` would let this through.
        with pytest.raises(ValueError):
            allowlist_from_config(["a.example:+80"])

"""Group 2, item 2.3 -- the argument sanitizer.

R1: every test here was written against the shipped code and failed before the
fix. A sanitizer that only walks one level is not a sanitizer: the encoder a
policy author forgets is the one the attacker remembers.
"""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from asl.policy.sanitize import MAX_DECODE_ITERATIONS
from asl.policy.sanitize import SecuritySanitizer as S


# ── recursion ────────────────────────────────────────────────────────────────


def test_recurses_into_dicts_inside_lists():
    args = {"files": [{"path": "/safe/%2e%2e/secret"}]}
    assert S.sanitize_arguments(args) == {"files": [{"path": "/safe/../secret"}]}


def test_recurses_into_nested_lists():
    args = {"matrix": [["%252e%252e", "plain"], ["x"]]}
    assert S.sanitize_arguments(args) == {"matrix": [["..", "plain"], ["x"]]}


def test_sanitizes_keys_as_well_as_values():
    args = {"%2e%2e": "value", "a%20b": {"c\td": "%21"}}
    assert S.sanitize_arguments(args) == {"..": "value", "a b": {"c\td": "!"}}


def test_repeated_url_and_unicode_decoding_reaches_a_fixed_point():
    """Full-width percent decodes to '%', which then decodes to '!'.

    One NFKC pass followed by one URL pass stops halfway and hands the policy a
    string that still contains an encoding layer.
    """
    args = {"cmd": "%25ef%25bc%2581"}
    assert S.sanitize_arguments(args) == {"cmd": "!"}


def test_sanitizing_is_idempotent():
    for value in ["%252e%252e", "/safe/\uff0eg\uff45", "https%3A//github.com", "plain"]:
        once = S.sanitize_arguments({"v": value})["v"]
        assert S.sanitize_arguments({"v": once})["v"] == once, value


def test_alternating_encodings_terminate_within_the_iteration_bound():
    """A decoder with no bound is a hang; a bound with no fixed point is a lie."""
    hostile = "%25" * 400 + "n"
    out = S.sanitize_arguments({"v": hostile})["v"]
    assert S.sanitize_arguments({"v": out})["v"] == out
    assert MAX_DECODE_ITERATIONS >= 4


def test_deeply_nested_containers_do_not_blow_the_recursion_guard():
    node: dict = {"leaf": "%2e%2e"}
    for _ in range(60):
        node = {"child": [node]}
    out = S.sanitize_arguments({"root": node})
    probe = out["root"]
    for _ in range(60):
        probe = probe["child"][0]
    assert probe["leaf"] == ".."


def test_input_arguments_are_never_mutated():
    raw = {"items": [{"url": "https%3A//github.com"}]}
    snapshot = {"items": [{"url": "https%3A//github.com"}]}
    S.sanitize_arguments(raw)
    assert raw == snapshot


def test_output_is_a_deep_copy():
    raw = {"opts": {"target": "safe"}}
    out = S.sanitize_arguments(raw)
    out["opts"]["target"] = "mutated"
    assert raw["opts"]["target"] == "safe"


def test_non_string_scalars_survive_untouched():
    args = {"n": 5, "f": 1.5, "b": True, "none": None}
    assert S.sanitize_arguments(args) == args


# ── Windows reserved names and trailing dot/space, per component ────────────


@pytest.mark.parametrize(
    "attack",
    [
        "C:\\dir\\CONIN$.dat",
        "C:\\dir\\CONOUT$.dat",
        "C:\\dir\\nul \\x",
        "C:\\dir\\COM1.\x20\x20y",
        "C:\\aux\\x",
    ],
    ids=["conin$", "conout$", "nul-with-trailing-space", "com1-dotted-padded", "aux-interior"],
)
def test_reserved_device_names_are_rejected_in_any_component(attack):
    with pytest.raises(ValueError, match="Reserved Windows device name"):
        S.canonicalize_path(attack)


def test_interior_trailing_dots_and_spaces_are_stripped_not_misread():
    """'data.  ' and 'data' are the same directory to Win32.

    Leaving the trailing bytes in place made the canonical path differ from the
    one the filesystem actually opens, so a prefix rule could be satisfied by a
    path the tool resolves somewhere else.
    """
    equal = S.canonicalize_path("C:\\data. \\x.txt")
    assert equal == S.canonicalize_path("C:\\data\\x.txt")
    assert " " not in equal


def test_every_component_is_stripped():
    a = S.canonicalize_path("C:\\one.\\two \\three.x")
    b = S.canonicalize_path("C:\\one\\two\\three.x")
    assert a == b


def test_a_component_that_strips_to_nothing_is_rejected():
    with pytest.raises(ValueError):
        S.canonicalize_path("C:\\dir\\...\\x.txt")


def test_stripping_does_not_open_a_device_prefix_bypass():
    with pytest.raises(ValueError, match="UNC device prefix"):
        S.canonicalize_path("\\\\?\\C:\\data. \\x")


@pytest.mark.skipif(os.name == "nt", reason="Win32 strips trailing dots from every component")
def test_posix_shaped_paths_keep_their_own_dots():
    """'data.' is an ordinary POSIX directory; stripping is a Windows rule."""
    assert "data." in S.canonicalize_path("/srv/data./x.txt")


# ── canonicalization of paths that do not exist yet ─────────────────────────


def test_nonexistent_leaf_resolves_through_its_existing_parent(tmp_path):
    real = tmp_path / "real"
    real.mkdir()
    link = tmp_path / "link"
    try:
        os.symlink(real, link, target_is_directory=True)
    except (OSError, NotImplementedError) as exc:
        pytest.skip(f"symlink creation unavailable on this host: {type(exc).__name__}")
    canonical = S.canonicalize_path(str(link / "ghost.txt"))
    assert "link" not in Path(canonical).parts
    assert canonical == S.canonicalize_path(str(real / "ghost.txt"))


def test_nonexistent_parent_chain_still_canonicalizes_without_raising(tmp_path):
    deep = tmp_path / "no" / "deeper" / "file.txt"
    canonical = S.canonicalize_path(str(deep))
    assert os.path.isabs(canonical)
    assert canonical.replace("/", os.sep).lower().endswith("file.txt")


def test_canonicalization_rejects_null_and_traversal_as_before():
    with pytest.raises(ValueError, match="Null byte"):
        S.canonicalize_path("/a\0b")
    with pytest.raises(ValueError, match="Path traversal"):
        S.canonicalize_path("/a/../b")


def test_canonicalize_is_idempotent():
    for value in ["/etc/passwd", "C:\\data\\sub\\x.txt", "relative/path.txt"]:
        once = S.canonicalize_path(value)
        assert S.canonicalize_path(once) == once, value

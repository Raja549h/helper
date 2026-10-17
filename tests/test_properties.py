import os
import pytest
from hypothesis import given, strategies as st
from asl.policy.sanitize import SecuritySanitizer

@given(st.text())
def test_normalize_string_properties(s):
    # Property 1: Normalization shouldn't crash
    # Property 2: Idempotence
    normalized = SecuritySanitizer.normalize_string(s)
    assert SecuritySanitizer.normalize_string(normalized) == normalized

@given(st.text(alphabet=st.characters(blacklist_categories=('Cs',))))
def test_decode_url_properties(s):
    # Property 1: Shouldn't crash
    # Property 2: Idempotence (double decoding doesn't change it)
    decoded = SecuritySanitizer.decode_url(s)
    assert SecuritySanitizer.decode_url(decoded) == decoded

# Basic path fragments for Windows
path_chars = st.characters(whitelist_categories=('Lu', 'Ll', 'Nd'), whitelist_characters='_-.:\\')

@given(st.lists(st.text(alphabet=path_chars, min_size=1), min_size=1))
def test_canonicalize_path_properties(parts):
    # Construct a path
    raw_path = "\\".join(parts)
    # Reject null bytes for the test
    if '\0' in raw_path:
        return
        
    try:
        can = SecuritySanitizer.canonicalize_path(raw_path, resolve_symlinks=False)
        # Property: Canonical path should be absolute
        assert os.path.isabs(can)
        # Property: Canonical path should not contain un-resolved traversals
        assert "\\..\\" not in can
        
        # Property: Idempotence
        can2 = SecuritySanitizer.canonicalize_path(can, resolve_symlinks=False)
        assert can == can2
    except ValueError:
        # Expected for reserved names or invalid paths
        pass

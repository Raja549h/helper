"""The gitleaks allowlist must cover exactly the fake material, and no more.

The repository holds secret-*shaped* material on purpose: a FAKE conformance
key, a FAKE heartbeat key and frame vectors, a FAKE canary credential, and
two deliberately invalid tokens. The secret scanner has to be told about
them, and the exemption has to stay narrow: this test checks that every fake
value in the tree is covered by an allowlist entry, and that the allowlist
does not contain a blanket exemption that would hide a real secret.
"""

import re
import tomllib
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
CONFIG = ROOT / ".gitleaks.toml"

#: The fake material, and where it lives. Every value here is public by
#: construction: it pins a byte format or it is a value the range must
#: refuse.
FAKE_VALUES = {
    "conformance fake key": "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff",
    "heartbeat fake key": "0f0e0d0c0b0a090807060504030201000f0e0d0c0b0a09080706050403020100",
    "canary credential": "canary-credential-DO-NOT-SHIP-4f2a9c1e",
    "fail-open probe token": "unverifiable-token-for-fail-open-probe",
    "reporting test token": "super-secret-token-abc123",
}

#: Paths that are allowed as a whole, and why. A plain path must exist; a
#: regular expression must match at least one file.
ALLOWED_PATHS = {
    "tests/test_heartbeat_kill.py",
}
ALLOWED_PATH_PATTERNS = {
    r"requirements/requirements.*\.txt",
}

#: A path rule that would exempt everything is not an exemption, it is a
#: hole.
BLANKET_PATTERNS = (".*", "**", ".", "")


@pytest.fixture(scope="module")
def config():
    with CONFIG.open("rb") as handle:
        return tomllib.load(handle)


def test_the_config_exists_and_extends_the_default_rules(config):
    assert CONFIG.exists(), ".gitleaks.toml must exist"
    assert config["extend"]["useDefault"] is True, "the default gitleaks rules must stay enabled"


def test_every_allowlist_entry_says_why(config):
    allowlists = config.get("allowlists", [])
    assert allowlists, "there must be at least one allowlist entry"
    for entry in allowlists:
        assert entry.get("description", "").strip(), (
            "every allowlist entry must explain what it exempts and why"
        )
        assert entry.get("regexes") or entry.get("paths"), (
            "every allowlist entry must name what it exempts"
        )


def test_no_allowlist_entry_is_a_blanket(config):
    for entry in config.get("allowlists", []):
        for path in entry.get("paths", []):
            assert path not in BLANKET_PATTERNS, f"the allowlist path {path!r} exempts everything"
        for regex in entry.get("regexes", []):
            assert regex not in BLANKET_PATTERNS, (
                f"the allowlist regex {regex!r} exempts everything"
            )
            # A blanket regex would match any line.
            assert not regex.startswith(".*"), f"the allowlist regex {regex!r} exempts everything"


def test_every_fake_value_is_covered(config):
    """Each fake value in the tree must be matched by an allowlist entry."""
    allowed = []
    for entry in config.get("allowlists", []):
        allowed.extend(entry.get("regexes", []))
    compiled = [re.compile(pattern) for pattern in allowed]

    for label, value in FAKE_VALUES.items():
        assert any(pattern.search(value) for pattern in compiled), (
            f"the fake {label} is not covered by the gitleaks allowlist; "
            f"the secret scanner would fail on it"
        )


def test_every_fake_value_is_actually_in_the_tree(config):
    """The fake values must still exist, or the allowlist has gone stale."""
    tracked = subprocess_ls_files()
    for label, value in FAKE_VALUES.items():
        found = False
        for relative in tracked:
            path = ROOT / relative
            try:
                text = path.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            if value in text:
                found = True
                break
        assert found, f"the fake {label} is no longer in the tree"


def test_the_path_exemptions_are_still_needed(config):
    for relative in ALLOWED_PATHS:
        assert (ROOT / relative).exists(), relative
    tracked = subprocess_ls_files()
    for pattern in ALLOWED_PATH_PATTERNS:
        compiled = re.compile(pattern)
        assert any(compiled.search(relative) for relative in tracked), (
            f"the allowlist path {pattern!r} no longer matches anything"
        )


def subprocess_ls_files():
    import subprocess

    result = subprocess.run(  # noqa: S603 - legitimate subprocess call for system administration
        ["git", "-C", str(ROOT), "ls-files"], capture_output=True, text=True, check=True  # noqa: S607 - intentional partial executable path resolved from PATH at runtime
    )
    return [
        line
        for line in result.stdout.splitlines()
        if line.endswith(".py") or line.endswith(".json") or line.endswith(".txt")
    ]

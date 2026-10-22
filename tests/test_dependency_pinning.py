"""Supply-chain pinning: every dependency is pinned, hashed, and installable offline.

Threat class 11 (supply chain): a floating version or an unhashed artifact lets a
future upload change what the containment layer runs on. These tests fail if the
locks drift, not if someone forgets to run a script.
"""

import hashlib
import re
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
REQ_DIR = ROOT / "requirements"
SCRIPTS = ROOT / "scripts"
WHEELHOUSE = ROOT / "wheelhouse"

RUNTIME_LOCK = REQ_DIR / "requirements.txt"
DEV_LOCK = REQ_DIR / "requirements-dev.txt"
OPTIONAL_LOCK = REQ_DIR / "requirements-optional.txt"

PINNED = re.compile(
    r"^(?P<name>[A-Za-z0-9._-]+)(?P<extra>\[[A-Za-z0-9,._ -]+\])?==(?P<version>[^\s;]+)"
)
FLOATING = re.compile(r"(>=|<=|~=|!=|>|<|\blatest\b)")
HASH_LINE = re.compile(r"--hash=sha256:[0-9a-f]{64}")
DIRECT_DEPS = [
    "fastapi",
    "uvicorn",
    "pydantic",
    "pydantic-settings",
    "pyyaml",
    "click",
    "httpx",
    "jinja2",
]
DEV_DEPS = ["pytest", "pytest-asyncio", "pytest-cov", "ruff", "hypothesis"]


def parse_requirements(path: Path) -> dict:
    """Return {normalized_name: {"version": str, "hashes": [str]}} from a pip lock."""
    text = path.read_text(encoding="utf-8")
    joined = text.replace("\\\n", " ")
    entries = {}
    for line in joined.splitlines():
        line = line.strip()
        if not line or line.startswith("#") or line.startswith("-"):
            continue
        spec_match = re.match(r"^(.*?)\s{2,}#.*$", line)
        body = spec_match.group(1) if spec_match else line
        hashes = HASH_LINE.findall(body)
        match = re.match(PINNED, body.strip())
        if not match:
            continue
        name = match.group("name").lower().replace("_", "-")
        entries.setdefault(
            name,
            {
                "version": match.group("version"),
                "hashes": hashes,
                "raw": body.strip(),
            },
        )
        entries[name]["hashes"] = list(dict.fromkeys(entries[name]["hashes"] + hashes))
    return entries


@pytest.mark.parametrize(
    "lock", [RUNTIME_LOCK, DEV_LOCK, OPTIONAL_LOCK], ids=["runtime", "dev", "optional"]
)
def test_lock_exists_and_is_populated(lock):
    assert lock.exists(), f"missing pinned lock: {lock.name} (run scripts/compile_requirements)"
    assert len(parse_requirements(lock)) > 1


@pytest.mark.parametrize(
    "lock", [RUNTIME_LOCK, DEV_LOCK, OPTIONAL_LOCK], ids=["runtime", "dev", "optional"]
)
def test_every_requirement_is_fully_pinned(lock):
    for name, entry in parse_requirements(lock).items():
        assert entry["version"], f"{lock.name}:{name} has no pinned version"
        assert not FLOATING.search(entry["raw"]), f"{lock.name}:{name} floats"


@pytest.mark.parametrize(
    "lock", [RUNTIME_LOCK, DEV_LOCK, OPTIONAL_LOCK], ids=["runtime", "dev", "optional"]
)
def test_every_requirement_is_hashed(lock):
    for name, entry in parse_requirements(lock).items():
        assert entry["hashes"], f"{lock.name}:{name} has no sha256 hash"


@pytest.mark.parametrize("dep", DIRECT_DEPS)
def test_runtime_direct_dependencies_are_locked(dep):
    lock = parse_requirements(RUNTIME_LOCK)
    assert dep in lock, f"{dep} is a declared dependency but is not in the runtime lock"


@pytest.mark.parametrize("dep", DEV_DEPS)
def test_test_tooling_is_locked(dep):
    lock = parse_requirements(DEV_LOCK)
    assert dep in lock, f"{dep} is needed by the suite but is not in the dev lock"


def test_optional_backends_are_locked():
    lock = parse_requirements(OPTIONAL_LOCK)
    assert "cryptography" in lock
    assert "docker" in lock


def test_dev_lock_is_closed_over_the_runtime_lock():
    """Nothing in the runtime lock may be re-resolved to a different version."""
    runtime = parse_requirements(RUNTIME_LOCK)
    dev = parse_requirements(DEV_LOCK)
    shared = set(runtime) & set(dev)
    assert shared, "dev lock does not reuse the runtime lock at all"
    for name in shared:
        assert runtime[name]["version"] == dev[name]["version"], (
            f"{name} pins differ: runtime {runtime[name]['version']} vs dev {dev[name]['version']}"
        )


def test_offline_installer_uses_no_index_and_hashes():
    for name in ("install_offline.sh", "install_offline.ps1"):
        text = (SCRIPTS / name).read_text(encoding="utf-8")
        assert "--no-index" in text
        assert "--require-hashes" in text
        assert "--no-deps" in text, "installing with deps re-resolves from the network"


def test_wheelhouse_builder_verifies_hashes():
    for name in ("build_wheelhouse.sh", "build_wheelhouse.ps1"):
        text = (SCRIPTS / name).read_text(encoding="utf-8")
        assert "--require-hashes" in text


def test_compile_reproducer_is_documented():
    for name in ("compile_requirements.sh", "compile_requirements.ps1"):
        text = (SCRIPTS / name).read_text(encoding="utf-8")
        assert "piptools" in text or "pip-compile" in text
        assert "--generate-hashes" in text


def _local_wheels():
    if not WHEELHOUSE.is_dir():
        pytest.skip("UNTESTED: no wheelhouse here; run scripts/build_wheelhouse first")
    wheels = sorted(WHEELHOUSE.glob("*.whl"))
    if not wheels:
        pytest.skip("UNTESTED: empty wheelhouse; run scripts/build_wheelhouse first")
    return wheels


def _dist_name(wheel_name: str) -> str:
    return wheel_name.split("-")[0].lower().replace("_", "-")


def _locked() -> dict:
    locked = parse_requirements(RUNTIME_LOCK)
    locked.update(parse_requirements(DEV_LOCK))
    return locked


def test_every_local_wheel_matches_a_locked_hash():
    """One changed byte in a cached wheel is a supply-chain attack, not a typo."""
    locked = _locked()
    for wheel in _local_wheels():
        name = _dist_name(wheel.name)
        entry = locked.get(name)
        assert entry, f"{wheel.name} is in the wheelhouse but in no lock"
        digest = hashlib.sha256(wheel.read_bytes()).hexdigest()
        assert f"--hash=sha256:{digest}" in entry["hashes"], (
            f"{wheel.name} does not match any locked hash for {name}: "
            f"computed {digest}, locked {entry['hashes']}"
        )


def test_wheelhouse_covers_every_locked_package():
    """An offline install must never fall back to the network mid-run."""
    present = {_dist_name(w.name) for w in _local_wheels()}
    missing = sorted(set(_locked()) - present)
    assert not missing, f"wheelhouse cannot install offline: {missing}"


def test_local_wheel_versions_match_the_lock():
    locked = _locked()
    for wheel in _local_wheels():
        name = _dist_name(wheel.name)
        version = wheel.name.split("-")[1]
        assert locked[name]["version"] == version, (
            f"{name}: wheelhouse holds {version}, lock pins {locked[name]['version']}"
        )


def test_no_binary_artifacts_are_committed():
    """The wheelhouse stays out of version control; hashes are the contract."""
    for path in ROOT.rglob("*.whl"):
        assert "wheelhouse" in path.parts, f"wheel committed outside the wheelhouse: {path}"
    for path in ROOT.rglob("*.tar.gz"):
        assert "wheelhouse" in path.parts, f"sdist committed outside the wheelhouse: {path}"


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX-only: shell shebang check")
def test_posix_scripts_are_executable():
    for script in SCRIPTS.glob("*.sh"):
        assert script.stat().st_mode & 0o111, f"{script.name} is not executable"

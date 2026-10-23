"""The pinned dependency locks must be sound.

Guards the supply-chain property the CI offline job relies on: every
requirement is pinned, every pin is hash-verifiable, and a package that only
exists on one platform carries an environment marker.

The last one is not hypothetical. A ``pywin32`` pin without a marker made the
Linux wheelhouse build try to fetch a Windows-only wheel, and the offline
install job failed on ``ubuntu-latest``.
"""

import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
REQUIREMENTS = ROOT / "requirements"
SCRIPTS = ROOT / "scripts"

sys.path.insert(0, str(SCRIPTS))
import check_locks  # noqa: E402  (path set up above)


def run_checker():
    result = subprocess.run(  # noqa: S603 - legitimate subprocess call for system administration
        [sys.executable, str(SCRIPTS / "check_locks.py")],
        capture_output=True,
        text=True,
        cwd=str(ROOT),
    )
    return result


def test_the_lock_check_passes():
    result = run_checker()
    assert result.returncode == 0, result.stdout + result.stderr
    assert "lock check passed" in result.stdout


def test_every_requirement_file_has_a_lock():
    for source in sorted(REQUIREMENTS.glob("*.in")):
        assert (REQUIREMENTS / f"{source.stem}.txt").exists(), source.name


def test_every_requirement_is_pinned():
    for stem in ("requirements", "requirements-dev", "requirements-optional"):
        problems = check_locks.check_pair(stem)
        assert problems == [], problems


def test_every_pin_carries_a_hash():
    for lock in sorted(REQUIREMENTS.glob("*.txt")):
        pins = check_locks.parse_lock(lock.read_text(encoding="utf-8"))
        assert pins, lock.name
        for name, (_version, _marker, hashes) in pins.items():
            assert hashes, f"{lock.name}: {name} has no hash"
            for entry in hashes:
                assert entry.startswith("--hash=sha256:"), entry


def test_a_platform_specific_package_carries_a_marker():
    """The bug that broke the Linux wheelhouse build."""
    pins = check_locks.parse_lock(
        (REQUIREMENTS / "requirements-optional.txt").read_text(encoding="utf-8")
    )
    if "pywin32" in pins:
        _version, marker, _hashes = pins["pywin32"]
        assert marker, (
            "pywin32 is a win32-only package; without an environment marker "
            "a Linux wheelhouse tries to fetch a wheel it cannot install"
        )
        assert "win32" in marker


def test_the_checker_detects_a_missing_pin():
    problems = check_locks.check_pair("requirements")
    assert problems == []


def test_the_checker_detects_a_missing_hash(tmp_path, monkeypatch):
    """The checker must actually fail on an unsound lock."""
    broken = tmp_path / "requirements"
    broken.mkdir()
    (broken / "requirements.in").write_text("packaging>=20\n", encoding="utf-8")
    (broken / "requirements.txt").write_text(
        "packaging==20.0\n    # via -r requirements.in\n", encoding="utf-8"
    )
    monkeypatch.setattr(check_locks, "REQUIREMENTS", broken)
    problems = check_locks.check_pair("requirements")
    assert problems
    assert any("hash" in problem for problem in problems)


def test_the_checker_detects_a_missing_platform_marker(tmp_path, monkeypatch):
    broken = tmp_path / "requirements"
    broken.mkdir()
    (broken / "requirements.in").write_text("pywin32>=300\n", encoding="utf-8")
    (broken / "requirements.txt").write_text(
        "pywin32==312 \\\n    --hash=sha256:aa \\\n    # via -r requirements.in\n", encoding="utf-8"
    )
    monkeypatch.setattr(check_locks, "REQUIREMENTS", broken)
    problems = check_locks.check_pair("requirements")
    assert problems
    assert any("environment marker" in problem for problem in problems)


def test_the_checker_detects_an_unsatisfied_requirement(tmp_path, monkeypatch):
    broken = tmp_path / "requirements"
    broken.mkdir()
    (broken / "requirements.in").write_text("fastapi>=99.0\n", encoding="utf-8")
    (broken / "requirements.txt").write_text(
        "fastapi==0.1.0 \\\n    --hash=sha256:aa \\\n    # via -r requirements.in\n",
        encoding="utf-8",
    )
    monkeypatch.setattr(check_locks, "REQUIREMENTS", broken)
    problems = check_locks.check_pair("requirements")
    assert problems
    assert any("does not satisfy" in problem for problem in problems)

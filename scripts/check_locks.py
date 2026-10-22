#!/usr/bin/env python
"""Check the pinned dependency locks against the requirement files.

The CI job used to re-resolve the locks with ``pip-compile`` and compare the
result byte-for-byte with the committed files. That check has a real problem:
``pip-compile`` resolves against *today's* index, so the comparison fails
every time a dependency is released, whether or not anything about this
repository changed. A gate that is red for that reason teaches people to
ignore it.

This check is deterministic and offline. It asserts the properties the locks
actually have to have:

1. every requirement in the ``.in`` file is satisfied by a pin in the ``.txt``;
2. every pin carries at least one sha256 hash, so the install is verifiable;
3. a package that only exists on one platform carries an environment marker,
   so a Linux wheelhouse never tries to fetch a Windows wheel.

Usage::

    python scripts/check_locks.py [--verbose]

Exits 0 when the locks are sound and 1 when they are not.
"""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
REQUIREMENTS = ROOT / "requirements"

#: name==version, optionally followed by an environment marker.
PIN_RE = re.compile(
    r"^(?P<name>[A-Za-z0-9][A-Za-z0-9._-]*)==(?P<version>[^\s;\\]+)"
    r"(?P<marker>\s*;[^\n]*)?$"
)

#: a requirement line in a .in file: name[extras]specifier
REQ_RE = re.compile(
    r"^(?P<name>[A-Za-z0-9][A-Za-z0-9._-]*)"
    r"(?:\[[^\]]*\])?"
    r"(?P<specifier>.*)$"
)

#: A package that is only published for one platform. If it is pinned without
#: a marker, a wheelhouse built on the other platform tries to fetch a wheel
#: that cannot be installed there.
PLATFORM_SPECIFIC = {
    "pywin32": "win32",
    "pyobjc": "darwin",
    "colorama": None,  # cross-platform, listed for clarity
    "pywin32-ctypes": "win32",
}


def parse_requirements(text: str):
    """The (name, specifier) pairs in a .in file."""
    found = []
    for raw in text.splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line or line.startswith("-"):
            continue
        match = REQ_RE.match(line)
        if not match:
            continue
        found.append((match.group("name").lower(), match.group("specifier").strip()))
    return found


def parse_lock(text: str):
    """The pins in a .txt lock: name -> (version, marker, hashes)."""
    pins = {}
    lines = text.splitlines()
    index = 0
    while index < len(lines):
        line = lines[index].strip()
        index += 1
        if not line or line.startswith("#") or line.startswith("-"):
            continue
        if line.endswith("\\"):
            line = line[:-1].strip()
        match = PIN_RE.match(line)
        if not match:
            continue
        name = match.group("name").lower()
        version = match.group("version")
        marker = (match.group("marker") or "").strip()
        hashes = []
        # The hashes belong to this pin: the continuation lines that start
        # with --hash, up to the next "# via" comment or the next pin.
        while index < len(lines):
            nxt = lines[index].strip()
            if nxt.startswith("--hash="):
                hashes.append(nxt)
                index += 1
                continue
            if nxt.startswith("#"):
                break
            break
        pins[name] = (version, marker, hashes)
    return pins


def _version_tuple(text: str):
    parts = []
    for chunk in re.split(r"[.\-]", text):
        match = re.match(r"^(\d+)", chunk)
        parts.append(int(match.group(1)) if match else 0)
    return tuple(parts)


def satisfies(version: str, specifier: str) -> bool:
    """A deliberately small specifier check: >=, >, <, <=, == and bare names."""
    specifier = (specifier or "").strip()
    if not specifier or specifier == "*":
        return True
    for clause in specifier.split(","):
        clause = clause.strip()
        if not clause:
            continue
        match = re.match(r"^(>=|<=|==|!=|>|<|~=)?\s*(.+)$", clause)
        if not match:
            continue
        op = match.group(1) or "=="
        wanted = match.group(2).strip()
        have = _version_tuple(version)
        want = _version_tuple(wanted)
        if op == ">=" and not have >= want:
            return False
        if op == ">" and not have > want:
            return False
        if op == "<=" and not have <= want:
            return False
        if op == "<" and not have < want:
            return False
        if op == "==" and have != want:
            return False
        if op == "~=" and have < want:
            return False
    return True


def check_pair(stem: str) -> list:
    """Check one .in/.txt pair. Returns the problems found."""
    source = REQUIREMENTS / f"{stem}.in"
    lock = REQUIREMENTS / f"{stem}.txt"
    problems = []
    if not source.exists() or not lock.exists():
        return [f"{stem}: the .in or .txt file is missing"]

    requirements = parse_requirements(source.read_text(encoding="utf-8"))
    pins = parse_lock(lock.read_text(encoding="utf-8"))

    for name, specifier in requirements:
        if name not in pins:
            problems.append(
                f"{stem}: {name} is required by {source.name} but is not pinned in {lock.name}"
            )
            continue
        version, _marker, _hashes = pins[name]
        if not satisfies(version, specifier):
            problems.append(
                f"{stem}: {name} is pinned at {version}, which does not satisfy "
                f"{specifier!r} from {source.name}"
            )

    for name, (_version, _marker, hashes) in pins.items():
        if not hashes:
            problems.append(
                f"{stem}: {name} is pinned without a sha256 hash; the install "
                f"would not be verifiable"
            )

    for name, platform in PLATFORM_SPECIFIC.items():
        if platform is None or name not in pins:
            continue
        _version, marker, _hashes = pins[name]
        if not marker:
            problems.append(
                f"{stem}: {name} is a {platform}-only package and is pinned "
                f"without an environment marker, so a wheelhouse built on the "
                f"other platform would try to fetch a wheel it cannot install"
            )

    return problems


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--verbose", action="store_true")
    args = parser.parse_args(argv)

    stems = sorted(path.stem for path in REQUIREMENTS.glob("*.in"))
    problems = []
    for stem in stems:
        found = check_pair(stem)
        if args.verbose:
            print(f"checked {stem}: {'ok' if not found else 'problems'}")
        problems.extend(found)

    if problems:
        for problem in problems:
            print(f"::error::{problem}", file=sys.stderr)
        print(f"LOCK CHECK FAILED: {len(problems)} problem(s).", file=sys.stderr)
        return 1
    print(
        f"lock check passed: {len(stems)} lock file(s) are sound "
        f"(requirements satisfied, hashes present, platform markers intact)."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

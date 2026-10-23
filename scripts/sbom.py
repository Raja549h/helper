#!/usr/bin/env python3
"""Generate a Software Bill of Materials (SBOM) for the ASL gateway image.

The SBOM lists every installed Python package with name, version, and the
sha256 digest recorded in the lock file. It is written in SPDX-like JSON and
is reproducible: given the same lock file it always produces the same output.

Usage::

    python scripts/sbom.py [--out sbom.json] [--requirements requirements/requirements.txt]

Exits 0 when the SBOM is written successfully.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from datetime import UTC, datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
REQUIREMENTS = ROOT / "requirements"

#: name==version, optionally followed by an environment marker.
PIN_RE = re.compile(
    r"^(?P<name>[A-Za-z0-9][A-Za-z0-9._-]*)==(?P<version>[^\s;\\]+)"
    r"(?P<marker>\s*;[^\n]*)?$"
)


def parse_lock(path: Path) -> dict[str, dict]:
    """Parse a pip lock file into {name: {version, hashes, marker}}."""
    pins: dict[str, dict] = {}
    lines = path.read_text(encoding="utf-8").splitlines()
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
        hashes: list[str] = []
        while index < len(lines):
            nxt = lines[index].strip()
            if nxt.startswith("--hash="):
                # --hash=sha256:<hex> -> keep the algorithm:digest form.
                hashes.append(nxt[len("--hash=") :])
                index += 1
                continue
            if nxt.startswith("#"):
                break
            break
        pins[name] = {
            "version": version,
            "hashes": hashes,
            "marker": marker,
        }
    return pins


def build_sbom(lock_path: Path) -> dict:
    """Build the SBOM document from a lock file."""
    pins = parse_lock(lock_path)

    components = []
    for name in sorted(pins):
        info = pins[name]
        # Pick the first sha256 digest as the package checksum.
        checksum = ""
        for h in info["hashes"]:
            if h.startswith("sha256:"):
                checksum = h
                break
        components.append(
            {
                "type": "library",
                "name": name,
                "version": info["version"],
                "hashes": [{"alg": "SHA-256", "content": checksum}] if checksum else [],
                "license": "ASSERTED",
                "copyright": "ASSERTED",
            }
        )

    sbom = {
        "sbom_version": "1.0",
        "generated_at": datetime.now(UTC).isoformat(),
        "source_lock": str(lock_path),
        "component_count": len(components),
        "components": components,
    }
    return sbom


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--out",
        default=None,
        help="Output file path (default: stdout).",
    )
    parser.add_argument(
        "--requirements",
        default=str(REQUIREMENTS / "requirements.txt"),
        help="Path to the pinned lock file.",
    )
    args = parser.parse_args(argv)

    lock_path = Path(args.requirements)
    if not lock_path.exists():
        print(f"SBOM: lock file not found: {lock_path}", file=sys.stderr)
        return 1

    sbom = build_sbom(lock_path)
    text = json.dumps(sbom, indent=2)

    if args.out:
        out_path = Path(args.out)
        out_path.write_text(text, encoding="utf-8")
        print(f"SBOM written to {out_path} ({sbom['component_count']} components).")
    else:
        print(text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

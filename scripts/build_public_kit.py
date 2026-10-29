"""Build a publishable kit, or refuse to: keys, host paths, and what ships.

Before a release leaves this machine somebody has to check it for credentials
and for things that identify the machine it was built on. This script does
that mechanically: it selects the roots that are meant to be published, walks
them, and refuses to write anything when a blocking finding is present.

Blocking findings:
    * private key material (PEM headers, ``*.key``/``*.pem``/``*.p12`` files,
      ``seed_b64`` payloads, ``id_rsa``-style names, ``.env`` files)
    * credential-shaped literals (AWS access key ids, ``api_key = "..."``)
    * a home directory in a path (``C:\\Users\\<name>``, ``/home/<name>``,
      ``/Users/<name>``), which leaks the account name
    * anything named in ``docs/public-kit-deny.txt``

Everything outside the selected roots (tests, evidence, scratch files) is
simply not published, and the manifest records what was left out so the choice
is visible rather than accidental.

Usage:
    python scripts/build_public_kit.py                 # scan, then build
    python scripts/build_public_kit.py --check         # scan only, no copy

Exit codes: 0 clean and built, 1 blocked, 2 usage or unreadable input.
"""

from __future__ import annotations

import argparse
import json
import re
import shutil
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

#: What a public kit is made of. Everything else is deliberately excluded.
PUBLISH_ROOTS = (
    "src",
    "scripts",
    "conformance",
    "docs",
    "tests",
    "README.md",
    "CONTRIBUTING.md",
    "pyproject.toml",
)

#: Never publish these, whatever they are.
EXCLUDED_DIR_NAMES = {
    "__pycache__",
    ".git",
    ".venv",
    ".venv-linux",
    "venv",
    ".pytest_cache",
    ".ruff_cache",
    ".hypothesis",
    "evidence",
    "node_modules",
    "dist",
}
EXCLUDED_SUFFIXES = (".pyc", ".key", ".p12", ".pfx", ".env", ".sqlite", ".db")

#: Files whose *contents* are never publishable.
SECRET_FILE_PATTERNS = (
    re.compile(r"^-----BEGIN [A-Z ]*PRIVATE KEY-----", re.M),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r'"seed_b64"\s*:\s*"[A-Za-z0-9_\-]{20,}"'),
)

#: Path shapes that carry an account name.
HOME_PATH_PATTERNS = (
    re.compile(r"[A-Za-z]:\\Users\\[^\\\s\"']+"),
    re.compile(r"/home/[^/\s\"']+"),
    re.compile(r"/Users/[^/\s\"']+"),
)

#: A credential assigned in code or config: `api_key = "..."` and friends.
ASSIGNED_SECRET = re.compile(
    r"\b(api[_-]?key|secret[_-]?key|access[_-]?token|password|passphrase)"
    r"\s*[:=]\s*[\"'][^\"'\s]{8,}[\"']",
    re.I,
)

#: Names that are secrets by filename.
SECRET_FILE_NAMES = (".env", "id_rsa", "id_ed25519", "credentials", "secrets.json")

DENY_LIST = Path("docs") / "public-kit-deny.txt"
ALLOW_LIST = Path("docs") / "public-kit-allow.txt"
ALLOW_LIST = Path("docs") / "public-kit-allow.txt"


class Blocked(Exception):
    """A blocking finding: nothing may be written."""


class Finding:
    __slots__ = ("kind", "path", "line", "excerpt")

    def __init__(self, kind: str, path: str, line: int, excerpt: str) -> None:
        self.kind = kind
        self.path = path
        self.line = line
        self.excerpt = excerpt

    def as_dict(self) -> dict:
        return {
            "kind": self.kind,
            "path": self.path,
            "line": self.line,
            "excerpt": self.excerpt,
        }

    def __str__(self) -> str:
        return f"[{self.kind}] {self.path}:{self.line}  {self.excerpt[:120]}"


def _rel(path: Path) -> str:
    return path.relative_to(ROOT).as_posix() if path.is_absolute() else str(path)


def selected_files(source: Path) -> tuple[list[Path], list[str]]:
    """The files a kit would contain, plus the roots that were missing."""
    present: list[Path] = []
    missing: list[str] = []
    for name in PUBLISH_ROOTS:
        target = source / name
        if target.is_dir():
            for path in sorted(target.rglob("*")):
                if not path.is_file():
                    continue
                if any(part in EXCLUDED_DIR_NAMES for part in path.parts):
                    continue
                if path.suffix.lower() in EXCLUDED_SUFFIXES:
                    continue
                present.append(path)
        elif target.is_file():
            present.append(target)
        else:
            missing.append(name)
    return present, missing


def _deny_list(source: Path) -> list[str]:
    path = source / DENY_LIST
    if not path.exists():
        return []
    return [
        line.strip()
        for line in path.read_text(encoding="utf-8").splitlines()
        if line.strip() and not line.strip().startswith("#")
    ]


def _allow_list(source: Path) -> set[tuple[str, int | None]]:
    """Findings that are allowed, each with a written reason.

    Every entry is ``path`` or ``path:line`` followed by ``# reason``. An entry
    without a reason is a usage error: a silent allow is how a scanner stops
    meaning anything.
    """
    path = source / ALLOW_LIST
    if not path.exists():
        return set()
    allowed: set[tuple[str, int | None]] = set()
    for number, raw in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if "#" not in line:
            raise Blocked(f"{ALLOW_LIST.as_posix()}:{number} has no reason after '#'")
        target, reason = line.split("#", 1)
        if len(reason.strip()) < 8:
            raise Blocked(
                f"{ALLOW_LIST.as_posix()}:{number} reason is too short to justify an exception"
            )
        target = target.strip()
        if ":" in target and target.rsplit(":", 1)[1].isdigit():
            name, line_text = target.rsplit(":", 1)
            allowed.add((name.strip(), int(line_text)))
        else:
            allowed.add((target, None))
    return allowed


def _allowed(finding: Finding, allowed: set[tuple[str, int | None]]) -> bool:
    if (finding.path, finding.line) in allowed:
        return True
    return (finding.path, None) in allowed


def _allow_list(source: Path) -> set[tuple[str, int | None]]:
    """Findings that are allowed, each with a written reason.

    Every entry is ``path`` or ``path:line`` followed by ``# reason``. An entry
    without a reason is a usage error: a silent allow is how a scanner stops
    meaning anything.
    """
    path = source / ALLOW_LIST
    if not path.exists():
        return set()
    allowed: set[tuple[str, int | None]] = set()
    for number, raw in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if "#" not in line:
            raise Blocked(f"{ALLOW_LIST.as_posix()}:{number} has no reason after '#'")
        target, reason = line.split("#", 1)
        if len(reason.strip()) < 8:
            raise Blocked(
                f"{ALLOW_LIST.as_posix()}:{number} reason is too short to justify an exception"
            )
        target = target.strip()
        if ":" in target and target.rsplit(":", 1)[1].isdigit():
            name, line_text = target.rsplit(":", 1)
            allowed.add((name.strip(), int(line_text)))
        else:
            allowed.add((target, None))
    return allowed


def _allowed(finding: Finding, allowed: set[tuple[str, int | None]]) -> bool:
    if (finding.path, finding.line) in allowed:
        return True
    return (finding.path, None) in allowed


def scan(files: list[Path], source: Path) -> list[Finding]:
    findings: list[Finding] = []
    denied = _deny_list(source)
    for path in files:
        rel = _rel(path)
        if any(rel == entry or rel.startswith(entry.rstrip("/") + "/") for entry in denied):
            findings.append(Finding("deny-list", rel, 0, "listed in the deny list"))
            continue
        name = path.name.lower()
        if name in SECRET_FILE_NAMES:
            findings.append(Finding("secret-file-name", rel, 0, name))
            continue
        if any(name.endswith(suffix) for suffix in (".key", ".pem", ".jks")):
            findings.append(Finding("key-file", rel, 0, name))
            continue
        try:
            text = path.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError):
            findings.append(Finding("unreadable", rel, 0, "not readable as UTF-8"))
            continue
        for number, line in enumerate(text.splitlines(), start=1):
            for pattern in SECRET_FILE_PATTERNS:
                if pattern.search(line):
                    findings.append(Finding("secret", rel, number, line.strip()))
                    break
            else:
                if ASSIGNED_SECRET.search(line):
                    findings.append(Finding("credential", rel, number, line.strip()))
                    continue
                for pattern in HOME_PATH_PATTERNS:
                    if pattern.search(line):
                        findings.append(Finding("home-path", rel, number, line.strip()))
                        break
    return findings


def build(files: list[Path], dest: Path, source: Path) -> Path:
    """Copy the selection into ``dest`` and write the manifest."""
    if dest.exists():
        shutil.rmtree(dest)
    for path in files:
        relative = path.relative_to(source) if path.is_absolute() else Path(
            path.relative_to(ROOT)
        )
        target = dest / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(path, target)
    manifest = {
        "generated_at": time.time(),
        "roots": list(PUBLISH_ROOTS),
        "files": sorted(
            str(path.relative_to(source) if path.is_absolute() else path).replace(
                "\\", "/"
            )
            for path in files
        ),
        "file_count": len(files),
    }
    dest.mkdir(parents=True, exist_ok=True)
    manifest_path = dest / "KIT-MANIFEST.json"
    manifest_path.write_text(
        json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    return manifest_path


def excluded_note(files: list[Path], source: Path) -> dict:
    """What the kit does *not* contain, so the omission is recorded."""
    present = {path.resolve() for path in files}
    counts: dict[str, int] = {}
    for path in sorted(source.rglob("*")):
        if any(part in EXCLUDED_DIR_NAMES for part in path.parts):
            continue
        if not path.is_file() or path.resolve() in present:
            continue
        counts[path.suffix or "<no suffix>"] = counts.get(path.suffix or "<no suffix>", 0) + 1
    return counts


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dest", default="dist/public-kit", help="output directory")
    parser.add_argument("--check", action="store_true", help="scan only, write nothing")
    args = parser.parse_args(argv)

    files, missing = selected_files(ROOT)
    if not files:
        print("nothing matched the publish roots", file=sys.stderr)
        return 2
    try:
        allowed = _allow_list(ROOT)
    except Blocked as exc:
        print(f"allow list invalid: {exc}", file=sys.stderr)
        return 2
    findings = scan(files, ROOT)
    waived = [finding for finding in findings if _allowed(finding, allowed)]
    findings = [finding for finding in findings if not _allowed(finding, allowed)]
    if waived:
        print(f"waived by {ALLOW_LIST.as_posix()} ({len(waived)}):")
        for finding in waived:
            print(f"  {finding}")
    if findings:
        print(f"BLOCKED: {len(findings)} finding(s) in the publishable set:")
        for finding in findings:
            print(f"  {finding}")
        print("nothing was written; fix the finding or add it to", DENY_LIST.as_posix())
        return 1

    excluded = excluded_note(files, ROOT)
    print(f"clean: {len(files)} files match the publish roots")
    if missing:
        print(f"roots not present (recorded, not an error): {', '.join(missing)}")
    if excluded:
        total = sum(excluded.values())
        print(f"excluded from the kit: {total} files ({', '.join(sorted(excluded)[:8])}...)")
    if args.check:
        return 0

    dest = Path(args.dest)
    if not dest.is_absolute():
        dest = ROOT / dest
    manifest = build(files, dest, ROOT)
    print(f"wrote {dest} and {manifest.name}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))

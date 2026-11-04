"""Group 5 step 0.4: pip-audit triage -- runtime-pinned versus dev-only.

Reads a pip-audit JSON report of the *installed environment* and cross-references
every vulnerable package against the pinned lock files and the project's own
declarations (``pyproject.toml``), so a fix plan can say which vulnerabilities are
in the shipped runtime, which are only in the development or optional extras, and
which belong to neither and are simply present in this host environment.

This is analysis tooling: it changes nothing. No dependency is re-pinned here
(that is item 8.7).

    python scripts/g5_pip_audit_triage.py <pipaudit.json> <out.md>
"""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path

LOCK_FILES = {
    "runtime": "requirements/requirements.txt",
    "dev": "requirements/requirements-dev.txt",
    "optional": "requirements/requirements-optional.txt",
}
PYPROJECT = Path("pyproject.toml")

_PIN_RE = re.compile(r"^([A-Za-z0-9][A-Za-z0-9._-]*)\s*==\s*([^\s\\;]+)")
# A parent name on a "# via" line: optionally bracketed, optionally versioned.
_PARENT_RE = re.compile(r"^([A-Za-z0-9][A-Za-z0-9._-]*)(\[[^\]]*\])?(==|>=|<=|~=|$)")
_REQ_SPLIT_RE = re.compile(r"[<>=!~\[\]]")


def _norm(name: str) -> str:
    return name.lower().replace("_", "-")


def _req_name(raw: str) -> str:
    return _norm(_REQ_SPLIT_RE.split(raw.strip(), 1)[0])


def parse_lock(path: Path) -> dict[str, dict[str, list[str]]]:
    """Pins of one lock file: {normalized name: {"version": str, "via": [str]}}."""
    pins: dict[str, dict[str, list[str]]] = {}
    current: str | None = None
    in_via_block = False

    def add_parent(raw: str) -> None:
        if current is None or raw.startswith("-r") or raw.startswith("--"):
            return  # "# via -r requirements.in" marks a direct requirement
        match = _PARENT_RE.match(raw)
        if not match:
            return
        parent = _norm(match.group(1))
        if parent != current and parent not in pins[current]["via"]:
            pins[current]["via"].append(parent)

    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        if line.startswith("#"):
            continue
        pin = _PIN_RE.match(line)
        if pin:
            current = _norm(pin.group(1))
            pins.setdefault(current, {"version": pin.group(2), "via": []})
            in_via_block = False
            continue
        stripped = line.strip()
        if current is None or not stripped.startswith("#"):
            in_via_block = False
            continue
        if stripped.startswith("# via"):
            # Two shapes: "# via parent" on one line, and "# via" followed by
            # indented "#   parent" continuation lines.
            in_via_block = True
            add_parent(stripped[len("# via") :].strip())
            continue
        if in_via_block:
            add_parent(stripped.lstrip("#").strip())
    return pins


def parse_pyproject(path: Path) -> tuple[dict[str, str], dict[str, list[str]]]:
    """(declared runtime requirements, {extra name: [declared requirements]}).

    Minimal TOML reading: the dependency arrays are one item per line, so a line
    scan of the two tables is enough and needs no third-party parser.
    """
    runtime: dict[str, str] = {}
    extras: dict[str, list[str]] = {}
    if not path.exists():
        return runtime, extras
    table = None
    extra_name = None
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if line.startswith("#") or not line:
            continue
        if line.startswith("["):
            table = line.strip("[]")
            extra_name = None
            continue
        if table == "project" and line.startswith("dependencies = ["):
            table = "project.dependencies"
            continue
        if table == "project.optional-dependencies":
            match = re.match(r"^([\w-]+)\s*=\s*\[", line)
            if match:
                extra_name = match.group(1)
                extras.setdefault(extra_name, [])
                table = "optional-extra"
            continue
        if table in ("project.dependencies", "optional-extra"):
            if line.startswith("]"):
                table = "project" if table == "project.dependencies" else "project.optional-dependencies"
                extra_name = None
                continue
            item = line.strip(",").strip("\"'")
            name = _req_name(item.split(";")[0])
            if not name:
                continue
            if table == "project.dependencies":
                runtime[name] = item
            else:
                extras.setdefault(extra_name or "", []).append(item)
    return runtime, extras


def environment_parents() -> dict[str, list[str]]:
    """For each installed distribution, which installed distributions require it.

    One pass over the environment's metadata -- no subprocess, no network. Used
    only to explain why a package is present when no lock file pins it; an extra
    (optional) requirement is marked as such rather than counted as automatic.
    """
    parents: dict[str, list[str]] = {}
    try:
        from importlib import metadata
    except ImportError:
        return parents
    for dist in metadata.distributions():
        raw_name = dist.metadata["Name"] if dist.metadata is not None else None
        name = _norm(raw_name or "")
        if not name:
            continue
        for req in dist.requires or []:
            marker = req.split(";", 1)[1] if ";" in req else ""
            required_name = _req_name(req.split(";")[0])
            if not required_name or required_name == name:
                continue
            tag = name + (" [when extra installed]" if "extra ==" in marker else "")
            parents.setdefault(required_name, []).append(tag)
    return parents


def classify(
    name: str,
    locks: dict[str, dict[str, dict[str, list[str]]]],
    declared: dict[str, str],
    declared_extras: dict[str, list[str]],
    env_parents: dict[str, list[str]],
) -> tuple[str, str]:
    """(bucket, provenance) for one vulnerable package."""
    where = {role: pins[name] for role, pins in locks.items() if name in pins}
    declared_in = name in declared
    extras_with_it = sorted(
        extra for extra, items in declared_extras.items() if any(_req_name(i) == name for i in items)
    )

    if "runtime" in where or declared_in:
        parts = []
        if declared_in:
            parts.append(f'declared in pyproject as "{declared[name]}"')
        if "runtime" in where:
            parents = sorted(where["runtime"]["via"])
            parts.append(
                f"pinned in requirements/requirements.txt at {where['runtime']['version']}"
                + (f" (via {', '.join(parents)})" if parents else " (a direct requirement)")
            )
        if extras_with_it:
            parts.append("also an optional extra: " + ", ".join(extras_with_it))
        return "(a) runtime", "; ".join(parts)
    if where or extras_with_it:
        parts = [f'pinned in "{role}" lock at {pins["version"]}' for role, pins in where.items()]
        if extras_with_it:
            parts.append("optional extra(s): " + ", ".join(extras_with_it))
        return "(b) dev/optional only", "; ".join(parts)
    pulled = sorted(set(env_parents.get(name, [])))
    if pulled:
        reason = "required by installed " + ", ".join(pulled[:4])
        if len(pulled) > 4:
            reason += f" (+{len(pulled) - 4} more)"
    else:
        reason = "no installed distribution requires it: installed into this environment directly"
    return "(c) unpinned by the project", reason


def main(argv: list[str]) -> int:
    if not argv:
        print(__doc__)
        return 2
    report_path = Path(argv[0])
    out_path = Path(argv[1]) if len(argv) > 1 else None
    audit = json.loads(report_path.read_text(encoding="utf-8"))
    locks = {role: parse_lock(Path(path)) for role, path in LOCK_FILES.items() if Path(path).exists()}
    for role, path in LOCK_FILES.items():
        locks.setdefault(role, {})
    declared, declared_extras = parse_pyproject(PYPROJECT)
    env_parents = environment_parents()

    rows = []
    for dep in audit.get("dependencies", []):
        vulns = dep.get("vulns") or []
        if not vulns:
            continue
        name = _norm(dep["name"])
        bucket, provenance = classify(name, locks, declared, declared_extras, env_parents)
        ids = sorted({v["id"] for v in vulns})
        aliases = [a for v in vulns for a in (v.get("aliases") or [])]
        fixes = sorted({f for v in vulns for f in (v.get("fix_versions") or []) if f})
        rows.append(
            {
                "name": dep["name"],
                "installed": dep["version"],
                "bucket": bucket,
                "provenance": provenance,
                "vuln_count": len(vulns),
                "ids": ids,
                "ghsa": sorted({a for a in aliases if a.startswith("GHSA-")}),
                "cve": sorted({a for a in aliases if a.startswith("CVE-")}),
                "fixes": fixes,
            }
        )
    rows.sort(key=lambda r: (r["bucket"], -r["vuln_count"], r["name"]))

    lines = [
        "# Group 5 step 0.4 -- pip-audit triage: runtime versus dev environment",
        "",
        f"Source report: `{report_path}` -- "
        f"{sum(r['vuln_count'] for r in rows)} vulnerabilities across {len(rows)} packages "
        "in the environment this host runs the tests in.",
        "",
        "Cross-referenced against `requirements/requirements.txt` (the runtime lock), "
        "`requirements/requirements-dev.txt`, `requirements/requirements-optional.txt`, "
        "and the project's own `pyproject.toml` declarations.",
        "",
        "## Table",
        "",
        "| # | package | installed | bucket | where it comes from | vulns | advisory ids "
        "(GHSA/CVE aliases) | fixed in |",
        "|---|---------|-----------|--------|---------------------|-------|-------------------------"
        "|----------|",
    ]
    for n, r in enumerate(rows, 1):
        shown = r["ids"] if len(r["ids"]) <= 4 else r["ids"][:4] + [f"+{len(r['ids']) - 4} more"]
        refs = ", ".join([*r["ghsa"][:2], *r["cve"][:2]])
        lines.append(
            f"| {n} | `{r['name']}` | {r['installed']} | {r['bucket']} | {r['provenance']} | "
            f"{r['vuln_count']} | {', '.join(shown)}"
            + (f" ({refs})" if refs else "")
            + f" | {', '.join(r['fixes']) or 'no release yet'} |"
        )

    counts: dict[str, list[dict]] = {}
    for r in rows:
        counts.setdefault(r["bucket"], []).append(r)
    lines += ["", "## Totals", ""]
    for bucket in sorted(counts):
        members = counts[bucket]
        lines.append(
            f"- **{bucket}**: {len(members)} package(s), "
            f"{sum(m['vuln_count'] for m in members)} vulnerabilities -- "
            + ", ".join(f"`{m['name']}`" for m in sorted(members, key=lambda x: x["name"]))
        )
    lines.append(f"- total: {len(rows)} packages, {sum(r['vuln_count'] for r in rows)} vulnerabilities")

    # Is the audited environment the environment the locks describe?
    at_pin, off_pin, unlisted = [], [], []
    for r in rows:
        name = _norm(r["name"])
        pinned = {role: pins[name]["version"] for role, pins in locks.items() if name in pins}
        if not pinned:
            unlisted.append(r)
        elif r["installed"] in pinned.values():
            at_pin.append(r)
        else:
            off_pin.append((r, pinned))
    lines += [
        "",
        "## Does this environment match the locks?",
        "",
        f"- vulnerable packages installed at the version a lock pins: **{len(at_pin)}**",
        f"- vulnerable packages installed at a version a lock does *not* pin: **{len(off_pin)}**",
        f"- vulnerable packages pinned by no lock at all: **{len(unlisted)}**",
        "",
        "| package | installed | pinned instead |",
        "|---------|-----------|----------------|",
    ]
    for r, pinned in sorted(off_pin, key=lambda x: x[0]["name"]):
        lines.append(
            f"| `{r['name']}` | {r['installed']} | "
            + ", ".join(f"{role} lock: {v}" for role, v in sorted(pinned.items()))
            + " |"
        )
    pinned_names = {n for pins in locks.values() for n in pins}
    declared_only = sorted(n for n in declared if n not in pinned_names)
    if declared_only:
        lines += [
            "",
            "Declared in `pyproject.toml` but present in no lock file (lock drift -- the lock "
            "and the declaration disagree): "
            + ", ".join(f"`{n}`" for n in declared_only),
        ]

    lock_scoped = sorted(report_path.parent.glob("group5_lock_*.json"))
    if lock_scoped:
        lines += [
            "",
            "## Lock-scoped audit (what the project actually ships)",
            "",
            "`pip-audit --no-deps -r <lock>` on each lock file, i.e. the versions a fresh "
            "install from this repository gets:",
            "",
            "| lock | vulnerable packages | advisories |",
            "|------|---------------------|------------|",
        ]
        for path in lock_scoped:
            data = json.loads(path.read_text(encoding="utf-8"))
            hits = [d for d in data.get("dependencies", []) if d.get("vulns")]
            lines.append(
                f"| `{path.name}` | "
                + (", ".join(f"`{d['name']}` {d['version']}" for d in hits) or "none")
                + f" | {sum(len(d['vulns']) for d in hits)} |"
            )

    lines += [
        "",
        "## Notes",
        "",
        "- Advisory ids are whichever id the OSV feed uses as the primary (PYSEC or CVE); "
        "the first two GHSA and CVE aliases per package are in parentheses. Every id for "
        "every package is in the JSON report this table was generated from.",
        "- `fixed in` lists every version mentioned by any advisory for that package; the "
        "lowest is not necessarily compatible with the lock.",
        "- Nothing here is re-pinned. Dependency changes are item 8.7 (re-lock), which is a "
        "separate turn.",
    ]
    text = "\n".join(lines) + "\n"
    if out_path:
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(text, encoding="utf-8")
        print(f"wrote {out_path}")
    else:
        print(text)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

"""Phase 3 mutation testing tool: stdlib AST mutator.

Mutation operators:
  * Flip comparisons (==, !=, <, >, <=, >=)
  * Drop checks (if <cond> -> if True: remove a guard)
  * Invert booleans (and <-> or, remove not)

For each target module, every mutation point is applied one-at-a-time and the
relevant test file is run. A mutant is "killed" when pytest exits non-zero;
it "survives" when pytest still passes.
"""

from __future__ import annotations

import argparse
import ast
import hashlib
import json
import os
import subprocess
import sys
import tempfile
import time
from collections.abc import Sequence
from pathlib import Path

sys.path.insert(0, "C:\\asl\\src")

#: Module to mutate -> pytest file(s) that exercise it.
# Paths are relative to C:\asl\src (package root) and C:\asl (test root).
# A tuple runs every listed target in one pytest call (file paths or node ids):
# a mutant is killed only when all of them still pass. ``core/tokens.py`` needs
# the two P7 attenuation tests because that suite covers the ``attenuate``
# guards while the rest of the token tests live in the core suite -- mapping it
# to one file measured those guards against a file that never calls them, and
# reported them as survivors that no equivalent-mutant argument could explain.
# Node ids, not the whole P7c file: its CLI round-trip spawns subprocesses, and
# these two tests are exactly the attenuation contract.
TARGETS: dict[str, str | tuple[str, ...]] = {
    "src/asl/core/tokens.py": (
        "tests/test_core_tokens.py",
        "tests/test_p7c_protocol_and_replay.py::test_attenuate_narrows_agent_and_action",
        "tests/test_p7c_protocol_and_replay.py::test_attenuate_accepts_a_parent_issued_in_the_past",
        "tests/test_p7c_protocol_and_replay.py::test_attenuate_rejects_widened_action",
    ),
    "src/asl/core/kill.py": "tests/test_kill.py",
    "src/asl/core/killstate.py": "tests/test_core_killstate.py",
    "src/asl/core/audit.py": "tests/test_core_audit.py",
    "src/asl/core/canonical.py": "tests/test_core_canonical.py",
    "src/asl/core/lifecycle.py": "tests/test_core_lifecycle.py",
    "src/asl/core/signals.py": "tests/test_risk_signals.py",
    "src/asl/core/heartbeat.py": "tests/test_heartbeat_kill.py",
    "src/asl/egress/mediator.py": "tests/test_egress_mediator.py",
    "src/asl/egress/ipguard.py": "tests/test_egress_ipguard.py",
    "src/asl/egress/urlguard.py": "tests/test_egress_urlguard.py",
    "src/asl/egress/allowlist.py": "tests/test_egress_allowlist.py",
    "src/asl/egress/helpers.py": "tests/test_egress_helpers.py",
    "src/asl/egress/channel.py": "tests/test_egress_channel.py",
}

PYTHON = "C:\\asl\\.venv\\Scripts\\python.exe"
if not os.path.exists(PYTHON):  # fall back to the interpreter running this script
    PYTHON = sys.executable

#: Where the pre-mutation copy of each target is parked while it is mutated. A
#: hard kill (SIGKILL / terminal closed / session lost) skips the ``finally``
#: restore in :func:`run_tests_with_module` and would otherwise leave a mutated
#: module on disk -- which then breaks every unrelated test. Backups live outside
#: the repo and are replayed by :func:`restore_stale_backups` on the next run.
_BACKUP_DIR = Path(tempfile.gettempdir()) / "asl_mutation_backups"


def _backup_path(module_rel: str) -> Path:
    return _BACKUP_DIR / (module_rel.replace("/", "__") + ".orig")


def restore_stale_backups() -> None:
    """Undo a mutant that a previous, hard-killed run left in the source tree."""
    if not _BACKUP_DIR.exists():
        return
    for backup in sorted(_BACKUP_DIR.glob("*.orig")):
        module_rel = backup.name[: -len(".orig")].replace("__", "/")
        target = Path("C:\\asl") / module_rel
        if target.exists():
            target.write_text(backup.read_text(encoding="utf-8"), encoding="utf-8")
            print(f"RESTORED stale mutant left by an interrupted run: {module_rel}")
        backup.unlink()


FLIP_MAP = {
    ast.Eq: ast.NotEq,
    ast.NotEq: ast.Eq,
    ast.Lt: ast.Gt,
    ast.Gt: ast.Lt,
    ast.LtE: ast.GtE,
    ast.GtE: ast.LtE,
}


class MutationPoint:
    """One place in the AST where a mutation can be applied."""

    def __init__(self, kind: str, node: ast.AST, desc: str, op_index: int = 0):
        self.kind = kind  # "compare", "if", "boolop", "unaryop_not"
        self.node = node
        self.desc = desc
        #: For "compare" points: which operator in ``node.ops`` to flip. A single
        #: Compare node may hold several flippable operators (e.g. ``a < b < c``);
        #: without this index every such point would mutate the first operator,
        #: producing duplicate mutants and under-counting coverage.
        self.op_index = op_index
        self.line = node.lineno
        self.col = node.col_offset


def find_mutation_points(tree: ast.Module) -> list[MutationPoint]:
    """Walk the AST and collect every mutation point.

    The order of the returned list is deterministic for a given source, which
    is what lets :func:`mutate_source` relocate a point in a freshly parsed
    tree by index.
    """
    points: list[MutationPoint] = []

    class Walker(ast.NodeVisitor):
        def visit_Compare(self, node: ast.Compare) -> None:
            for i, op in enumerate(node.ops):
                if type(op) in FLIP_MAP:
                    points.append(
                        MutationPoint(
                            "compare",
                            node,
                            f"L{node.lineno} flip comparison {type(op).__name__}",
                            op_index=i,
                        )
                    )
            self.generic_visit(node)

        def visit_If(self, node: ast.If) -> None:
            points.append(
                MutationPoint("if", node, f"L{node.lineno} drop check (if test -> True)")
            )
            self.generic_visit(node)

        def visit_BoolOp(self, node: ast.BoolOp) -> None:
            points.append(
                MutationPoint(
                    "boolop",
                    node,
                    f"L{node.lineno} invert boolean ({type(node.op).__name__} -> "
                    f"{'Or' if isinstance(node.op, ast.And) else 'And'})",
                )
            )
            self.generic_visit(node)

        def visit_UnaryOp(self, node: ast.UnaryOp) -> None:
            if isinstance(node.op, ast.Not):
                points.append(
                    MutationPoint(
                        "unaryop_not",
                        node,
                        f"L{node.lineno} invert boolean (remove not)",
                    )
                )
            self.generic_visit(node)

    Walker().visit(tree)
    return points


def apply_mutation(tree: ast.Module, point: MutationPoint) -> ast.Module:
    """Apply exactly one mutation to ``tree`` and return it.

    ``point`` must come from ``tree`` itself: the transformers match their
    target node by object identity, so ``tree`` is mutated **in place**. The
    previous version deep-copied the tree before visiting, which meant
    ``point.node`` no longer referred to any node in the copy, identity
    matching always failed, and every returned "mutant" was byte-for-byte the
    original -- the cause of the recorded 0% kill rate.
    """
    class OneShot(ast.NodeTransformer):
        def __init__(self, target: MutationPoint):
            self.target = target
            self.applied = False

        def visit_Compare(self, node: ast.Compare) -> ast.AST:
            if self.applied or node is not self.target.node:
                return self.generic_visit(node)
            self.applied = True
            i = self.target.op_index
            node.ops[i] = FLIP_MAP[type(node.ops[i])]()
            return node

        def visit_If(self, node: ast.If) -> ast.AST:
            if self.applied or node is not self.target.node:
                return self.generic_visit(node)
            self.applied = True
            node.test = ast.Constant(value=True)
            return node

        def visit_BoolOp(self, node: ast.BoolOp) -> ast.AST:
            if self.applied or node is not self.target.node:
                return self.generic_visit(node)
            self.applied = True
            if isinstance(node.op, ast.And):
                node.op = ast.Or()
            elif isinstance(node.op, ast.Or):
                node.op = ast.And()
            return node

        def visit_UnaryOp(self, node: ast.UnaryOp) -> ast.AST:
            if self.applied or node is not self.target.node:
                return self.generic_visit(node)
            if isinstance(node.op, ast.Not):
                self.applied = True
                return node.operand  # type: ignore[return-value]
            return node

    return OneShot(point).visit(tree)


def mutate_source(source: str) -> list[tuple[str, str]]:
    """Return [(description, mutated_source_code), ...] for every mutation point.

    Each mutant is produced from a freshly parsed copy of ``source`` and the
    target point is relocated by index, so the AST passed to
    :func:`apply_mutation` owns the node the point refers to.
    """
    points = find_mutation_points(ast.parse(source))
    results: list[tuple[str, str]] = []
    for index, point in enumerate(points):
        tree = ast.parse(source)
        target = find_mutation_points(tree)[index]
        mutated = apply_mutation(tree, target)
        results.append((point.desc, ast.unparse(mutated)))
    return results


def run_tests_with_module(
    module_rel: str,
    module_path: Path,
    test_files: Sequence[str],
    mutated_source: str,
    tmp_dir: Path,
) -> tuple[bool, str]:
    """Run pytest on test_files with module_path temporarily replaced by
    mutated_source, then restore the original file.

    Returns (killed, output). killed=True means pytest FAILED (mutant killed).
    """
    original = module_path.read_text(encoding="utf-8")
    backup = _backup_path(module_rel)
    backup.parent.mkdir(parents=True, exist_ok=True)
    backup.write_text(original, encoding="utf-8")
    killed = False
    output = ""
    try:
        module_path.write_text(mutated_source, encoding="utf-8")
        env = os.environ.copy()
        env["ASL_STATE_DIR"] = str(tmp_dir / "state")
        env["ASL_INSECURE_KEYRING_FALLBACK"] = "1"
        # Make the mutated tree authoritative: put src/ ahead of the editable
        # install so the subprocess imports the file we just overwrote and never
        # a cached/installed copy of the package.
        env["PYTHONPATH"] = str(Path("C:\\asl") / "src")
        # nosec: S603 - this script's subprocess runs pytest with a fully-controlled
        # command (a constant interpreter and a fixed test path); no untrusted input.
        result = subprocess.run(  # noqa: S603
            [PYTHON, "-m", "pytest", *test_files, "-q", "-p", "no:cacheprovider"],
            capture_output=True,
            text=True,
            env=env,
            timeout=300,
            cwd="C:\\asl",
        )
        killed = result.returncode != 0
        output = result.stdout + result.stderr
    except subprocess.TimeoutExpired:
        killed = True
        output = "TIMEOUT"
    finally:
        module_path.write_text(original, encoding="utf-8")
        try:
            backup.unlink()
        except OSError:
            pass
    return killed, output


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="AST mutation score over the trusted path.")
    parser.add_argument(
        "--only",
        action="append",
        default=None,
        metavar="MODULE",
        help="measure only this module (repeatable); the report then covers it alone",
    )
    parser.add_argument(
        "--merge-from",
        default=None,
        metavar="REPORT",
        help="fold this run's modules into an earlier report's remaining modules",
    )
    args = parser.parse_args(argv)

    restore_stale_backups()
    results: dict[str, dict] = {}
    total_mutants = 0
    total_effective = 0
    total_killed = 0

    tmp_dir = Path(tempfile.mkdtemp(prefix="asl_mutant_"))

    # Crash-resume: every completed mutant is checkpointed to disk the
    # moment it is measured, so a killed run costs at most one mutant —
    # not the pass. A checkpoint entry is only trusted when its recorded
    # source hash still matches the module on disk, so an index can never
    # be replayed against different source. On a clean completion the
    # progress file is scrubbed: the next full pass starts from scratch.
    progress_path = _BACKUP_DIR / "mutation_progress.jsonl"
    resume: dict[str, dict] = {}
    if progress_path.exists():
        for line in progress_path.read_text(encoding="utf-8").splitlines():
            try:
                entry = json.loads(line)
            except ValueError:
                continue
            if isinstance(entry, dict) and "key" in entry and "killed" in entry:
                resume[entry["key"]] = {
                    "killed": entry["killed"],
                    "sha": entry.get("sha", ""),
                    "tests": entry.get("tests", ""),
                }
        if resume:
            print(f"resume: {len(resume)} previously measured mutants available")

    #: The on-disk checkpoint map. Rewritten atomically (temp file + replace)
    #: after every mutant, never opened in append mode: the evidence rules
    #: forbid append writers, and a torn append would leave a half-row that a
    #: later resume would parse as fact.
    checkpoint: dict[str, dict] = {key: dict(value) for key, value in resume.items()}

    def _remember(key: str, killed: bool, source_hash: str, tests_hash: str) -> None:
        progress_path.parent.mkdir(parents=True, exist_ok=True)
        checkpoint[key] = {"killed": killed, "sha": source_hash, "tests": tests_hash}
        payload = "".join(
            json.dumps({"key": key, **value}) + "\n" for key, value in checkpoint.items()
        )
        scratch = progress_path.with_suffix(".tmp")
        scratch.write_text(payload, encoding="utf-8")
        os.replace(scratch, progress_path)

    selected = list(TARGETS)
    if args.only:
        wanted = set(args.only)
        unknown = wanted - set(TARGETS)
        if unknown:
            print(f"unknown module(s): {', '.join(sorted(unknown))}")
            return 2
        selected = [module_rel for module_rel in TARGETS if module_rel in wanted]

    for module_rel in selected:
        declared = TARGETS[module_rel]
        test_files = (declared,) if isinstance(declared, str) else tuple(declared)
        test_label = ", ".join(test_files)
        #: A resume checkpoint is only valid for the map it was measured under:
        #: widening a module's test files must re-measure, not replay old rows.
        tests_hash = hashlib.sha256("\n".join(test_files).encode("utf-8")).hexdigest()
        module_path = Path("C:\\asl") / module_rel
        # A target may be a node id, so only its file part is checked on disk.
        test_files_on_disk = [
            Path("C:\\asl") / name.split("::", 1)[0] for name in test_files
        ]

        if not module_path.exists():
            print(f"SKIP (missing): {module_rel}")
            continue
        missing_tests = [
            name
            for name, path in zip(test_files, test_files_on_disk, strict=True)
            if not path.exists()
        ]
        if missing_tests:
            print(f"SKIP (no test): {module_rel} -> {', '.join(missing_tests)}")
            continue

        source = module_path.read_text(encoding="utf-8")
        source_hash = hashlib.sha256(source.encode("utf-8")).hexdigest()
        mutants = mutate_source(source)

        # A mutant that does not change the parsed source is a harness bug, not
        # a surviving mutant: it would inflate the denominator and fake a low
        # kill rate. Flag it loudly rather than reporting it as "SURVIVED".
        baseline = ast.unparse(ast.parse(source))
        effective = [m for m in mutants if m[1] != baseline]
        if mutants and not effective:
            print(
                f"\n!! HARNESS ERROR {module_rel}: 0/{len(mutants)} mutants change "
                "the source; refusing to report a 0% kill rate as a result."
            )
            return 2
        print(f"\n=== {module_rel} ({len(mutants)} mutants) ===")
        total_effective += len(effective)

        module_results: list[dict] = []
        killed_count = 0

        for index, (desc, mutated_source) in enumerate(mutants):
            key = f"{module_rel}#{index}"
            entry = resume.pop(key, None)
            if (
                entry is not None
                and entry["sha"] == source_hash
                and entry.get("tests") == tests_hash
            ):
                # Crash-resume: trust the recorded outcome only if this
                # module's source is byte-identical to what was measured.
                killed = bool(entry["killed"])
                status = "KILLED (resumed)" if killed else "SURVIVED (resumed)"
            else:
                killed, output = run_tests_with_module(
                    module_rel, module_path, test_files, mutated_source, tmp_dir
                )
                _remember(key, killed, source_hash, tests_hash)
                status = "KILLED" if killed else "SURVIVED"
            total_mutants += 1
            if killed:
                killed_count += 1
            module_results.append(
                {"desc": desc, "killed": killed, "status": status}
            )
            print(f"  {status:8s} {desc}")

        total_killed += killed_count
        kill_rate = killed_count / len(mutants) * 100 if mutants else 0
        print(
            f"  -> killed={killed_count}/{len(mutants)} "
            f"kill_rate={kill_rate:.1f}%"
        )
        results[module_rel] = {
            "test_file": test_label,
            "test_files": list(test_files),
            "effective": len(effective),
            "mutants": len(mutants),
            "killed": killed_count,
            "survived": len(mutants) - killed_count,
            "kill_rate": kill_rate,
            "details": module_results,
        }

    # A partial run (``--only``) measures a subset; ``--merge-from`` folds those
    # fresh rows into an earlier report's untouched modules so the artefact
    # always describes every module, and says which rows were re-measured.
    merged_from = None
    remeasured = sorted(results)
    if args.merge_from:
        prior_path = Path(args.merge_from)
        try:
            prior = json.loads(prior_path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            print(f"merge source is unreadable: {exc}")
            return 2
        prior_modules = prior.get("modules")
        if not isinstance(prior_modules, dict):
            print(f"merge source has no module map: {prior_path}")
            return 2
        for module_rel, summary in prior_modules.items():
            if module_rel not in results:
                results[module_rel] = summary
        merged_from = str(prior_path)

    total_mutants = sum(int(s.get("mutants", 0)) for s in results.values())
    total_killed = sum(int(s.get("killed", 0)) for s in results.values())
    total_effective = sum(
        int(s.get("effective", s.get("mutants", 0))) for s in results.values()
    )
    overall = total_killed / total_mutants * 100 if total_mutants else 0
    survivors = [
        {"module": module_rel, "desc": detail["desc"]}
        for module_rel, summary in results.items()
        for detail in summary["details"]
        if not detail["killed"]
    ]
    print("\n========== OVERALL ==========")
    print(f"Total mutants: {total_mutants}")
    print(f"Effective mutants (source changed): {total_effective}")
    print(f"Killed: {total_killed}")
    print(f"Survived: {total_mutants - total_killed}")
    for survivor in survivors:
        print(f"  survived: {survivor['module']} {survivor['desc']}")
    print(f"Kill rate: {overall:.1f}%")

    stamp = time.strftime("%Y%m%dT%H%M%S", time.gmtime()) + f"-{int((time.time() % 1) * 1e6):06d}"
    report_dir = Path("evidence") / "phase3" / stamp
    report_dir.mkdir(parents=True, exist_ok=True)
    report_path = report_dir / "mutation_report.json"
    report_path.write_text(
        json.dumps(
            {
                "total_mutants": total_mutants,
                "total_effective_mutants": total_effective,
                "total_killed": total_killed,
                "total_survived": total_mutants - total_killed,
                "overall_kill_rate": overall,
                "survivors": survivors,
                "modules": results,
                "remeasured": remeasured,
                "merged_from": merged_from,
            },
            indent=2,
        ),
        encoding="utf-8",
    )
    print(f"Report written to: {report_path}")
    progress_path.unlink(missing_ok=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

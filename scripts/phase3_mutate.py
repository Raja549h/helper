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

import ast
import copy
import json
import os
import subprocess
import sys
import tempfile
import time
from pathlib import Path

sys.path.insert(0, "C:\\asl\\src")

#: Module to mutate -> pytest file that exercises it.
# Paths are relative to C:\asl\src (package root) and C:\asl (test root).
TARGETS: dict[str, str] = {
    "src/asl/core/tokens.py": "tests/test_core_tokens.py",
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

    def __init__(self, kind: str, node: ast.AST, desc: str):
        self.kind = kind  # "compare", "if", "boolop", "unaryop_not"
        self.node = node
        self.desc = desc
        self.line = node.lineno
        self.col = node.col_offset


def find_mutation_points(tree: ast.Module) -> list[MutationPoint]:
    """Walk the AST and collect every mutation point."""
    points: list[MutationPoint] = []

    class Walker(ast.NodeVisitor):
        def visit_Compare(self, node: ast.Compare) -> None:
            for op in node.ops:
                if type(op) in FLIP_MAP:
                    points.append(
                        MutationPoint(
                            "compare",
                            node,
                            f"flip comparison {type(op).__name__}",
                        )
                    )
            self.generic_visit(node)

        def visit_If(self, node: ast.If) -> None:
            points.append(
                MutationPoint("if", node, "drop check (if test -> True)")
            )
            self.generic_visit(node)

        def visit_BoolOp(self, node: ast.BoolOp) -> None:
            points.append(
                MutationPoint(
                    "boolop",
                    node,
                    f"invert boolean ({type(node.op).__name__} -> "
                    f"{'Or' if isinstance(node.op, ast.And) else 'And'})",
                )
            )
            self.generic_visit(node)

        def visit_UnaryOp(self, node: ast.UnaryOp) -> None:
            if isinstance(node.op, ast.Not):
                points.append(
                    MutationPoint("unaryop_not", node, "invert boolean (remove not)")
                )
            self.generic_visit(node)

    Walker().visit(tree)
    return points


def apply_mutation(tree: ast.Module, point: MutationPoint) -> ast.Module:
    """Return a deep copy of ``tree`` with exactly one mutation applied at
    ``point``."""
    tree = copy.deepcopy(tree)

    class OneShot(ast.NodeTransformer):
        def __init__(self, target: MutationPoint):
            self.target = target
            self.applied = False

        def visit_Compare(self, node: ast.Compare) -> ast.AST:
            if self.applied or node is not self.target.node:
                return self.generic_visit(node)
            self.applied = True
            for i, op in enumerate(node.ops):
                if type(op) in FLIP_MAP:
                    node.ops[i] = FLIP_MAP[type(op)]()
                    return node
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
    """Return [(description, mutated_source_code), ...] for every mutation point."""
    tree = ast.parse(source)
    points = find_mutation_points(tree)
    results: list[tuple[str, str]] = []
    for point in points:
        mutated = apply_mutation(tree, point)
        results.append((point.desc, ast.unparse(mutated)))
    return results


def run_tests_with_module(
    module_rel: str,
    module_path: Path,
    test_file: Path,
    mutated_source: str,
    tmp_dir: Path,
) -> tuple[bool, str]:
    """Run pytest on test_file with module_path temporarily replaced by
    mutated_source, then restore the original file.

    Returns (killed, output). killed=True means pytest FAILED (mutant killed).
    """
    original = module_path.read_text(encoding="utf-8")
    killed = False
    output = ""
    try:
        module_path.write_text(mutated_source, encoding="utf-8")
        env = os.environ.copy()
        env["ASL_STATE_DIR"] = str(tmp_dir / "state")
        env["ASL_INSECURE_KEYRING_FALLBACK"] = "1"
        # nosec: S603 - this script's subprocess runs pytest with a fully-controlled
        # command (a constant interpreter and a fixed test path); no untrusted input.
        result = subprocess.run(  # noqa: S603
            [PYTHON, "-m", "pytest", str(test_file), "-q", "-p", "no:cacheprovider"],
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
    return killed, output


def main() -> int:
    results: dict[str, dict] = {}
    total_mutants = 0
    total_killed = 0

    tmp_dir = Path(tempfile.mkdtemp(prefix="asl_mutant_"))

    for module_rel, test_file in TARGETS.items():
        module_path = Path("C:\\asl") / module_rel
        test_path = Path("C:\\asl") / test_file

        if not module_path.exists():
            print(f"SKIP (missing): {module_rel}")
            continue
        if not test_path.exists():
            print(f"SKIP (no test): {module_rel} -> {test_file}")
            continue

        source = module_path.read_text(encoding="utf-8")
        mutants = mutate_source(source)
        print(f"\n=== {module_rel} ({len(mutants)} mutants) ===")

        module_results: list[dict] = []
        killed_count = 0

        for desc, mutated_source in mutants:
            killed, output = run_tests_with_module(
                module_rel, module_path, test_path, mutated_source, tmp_dir
            )
            total_mutants += 1
            if killed:
                killed_count += 1
                status = "KILLED"
            else:
                status = "SURVIVED"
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
            "test_file": test_file,
            "mutants": len(mutants),
            "killed": killed_count,
            "survived": len(mutants) - killed_count,
            "kill_rate": kill_rate,
            "details": module_results,
        }

    overall = total_killed / total_mutants * 100 if total_mutants else 0
    print("\n========== OVERALL ==========")
    print(f"Total mutants: {total_mutants}")
    print(f"Killed: {total_killed}")
    print(f"Survived: {total_mutants - total_killed}")
    print(f"Kill rate: {overall:.1f}%")

    stamp = time.strftime("%Y%m%dT%H%M%S", time.gmtime()) + f"-{int((time.time() % 1) * 1e6):06d}"
    report_dir = Path("evidence") / "phase3" / stamp
    report_dir.mkdir(parents=True, exist_ok=True)
    report_path = report_dir / "mutation_report.json"
    report_path.write_text(
        json.dumps(
            {
                "total_mutants": total_mutants,
                "total_killed": total_killed,
                "total_survived": total_mutants - total_killed,
                "overall_kill_rate": overall,
                "modules": results,
            },
            indent=2,
        ),
        encoding="utf-8",
    )
    print(f"Report written to: {report_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

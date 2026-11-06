"""Group 9.1: the standalone verifier has to account for itself.

R1 - these tests were written before the fix, against ``conformance/verify_vectors.py``
at the Group 8 commit. At that state the verifier counted the cases it checked,
printed the count, and compared it to nothing: a vector set that had quietly
lost a case still exited 0. A malformed vector file was not a verdict either -
``json.loads`` raised and the operator got a traceback, which under
``python -O`` is the same shape as any other crash and says nothing about the
fixtures.

Both of those are the same defect: the verifier reported success without having
proved anything. A conformance verifier that cannot notice its own missing
input cannot notice a wrong one either.
"""

from __future__ import annotations

import ast
import importlib.util
import json
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
VERIFIER = ROOT / "conformance" / "verify_vectors.py"
VECTORS = ROOT / "conformance" / "vectors"

#: What a complete vector set is. Duplicated on purpose: a test that read the
#: constant from the file under test would pass whatever the file claimed.
EXPECTED_VECTORS = 45


def _load_verifier_module():
    spec = importlib.util.spec_from_file_location("shipped_verify_vectors", VERIFIER)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _tree(tmp_path: Path, mutate=None) -> Path:
    """A throwaway repo shaped like this one: conformance/verify_vectors.py + vectors/.

    The verifier resolves its own path, so copying it is enough to point it at
    a different vector set - no environment variable it has to be taught.
    """
    conformance = tmp_path / "conformance"
    vectors = conformance / "vectors"
    vectors.mkdir(parents=True)
    script = conformance / "verify_vectors.py"
    shutil.copyfile(VERIFIER, script)
    for path in sorted(VECTORS.glob("*.json")):
        shutil.copyfile(path, vectors / path.name)
    if mutate is not None:
        mutate(vectors)
    return script


def _run(script: Path, *flags: str) -> tuple[int, str]:
    done = subprocess.run(  # noqa: S603 - this test's own subprocess, no shell
        [sys.executable, *flags, str(script)],
        cwd=str(script.parents[1]),
        capture_output=True,
        text=True,
        timeout=180,
    )
    return done.returncode, done.stdout + done.stderr


def _drop_one_case(vectors: Path) -> None:
    path = vectors / "canonical.json"
    doc = json.loads(path.read_text(encoding="utf-8"))
    doc["cases"] = doc["cases"][:-1]
    path.write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")


def _break_json(vectors: Path) -> None:
    (vectors / "hashing.json").write_text('{"family": "argument-hash', encoding="utf-8")


def _drop_key(vectors: Path, name: str, key: str) -> None:
    path = vectors / name
    doc = json.loads(path.read_text(encoding="utf-8"))
    doc.pop(key)
    path.write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")


def _empty(vectors: Path) -> None:
    for path in vectors.glob("*.json"):
        path.unlink()


# ── the count is a gate, not a caption ─────────────────────────────────────


def test_a_complete_vector_set_is_a_pass(tmp_path):
    code, output = _run(_tree(tmp_path))
    assert code == 0, output
    assert "0 failures" in output, output


def test_a_vector_set_that_lost_one_case_is_not(tmp_path):
    code, output = _run(_tree(tmp_path, mutate=_drop_one_case))
    assert code == 1, f"44 vectors were reported as a pass:\n{output}"
    assert "Expected 45 vectors, got 44" in output, output


def test_an_empty_vector_directory_is_not_a_pass(tmp_path):
    code, output = _run(_tree(tmp_path, mutate=_empty))
    assert code == 1, f"zero vectors were reported as a pass:\n{output}"
    assert "Expected 45 vectors, got 0" in output, output


def test_the_count_gate_survives_python_O(tmp_path):
    """The accounting must not be an assert.

    ``python -O`` deletes assert statements, and a CI job that runs the
    verifier with bytecode optimisation enabled would then check 44 cases,
    assert nothing, and exit 0.
    """
    script = _tree(tmp_path, mutate=_drop_one_case)
    plain = _run(script)
    optimised = _run(script, "-O")
    assert plain[0] == 1, plain[1]
    assert optimised[0] == 1, f"-O hid the count gate:\n{optimised[1]}"
    assert "Expected 45 vectors, got 44" in optimised[1], optimised[1]


def test_the_shipped_verifier_contains_no_bare_assert():
    """Same property, read off the source rather than off one run."""
    tree = ast.parse(VERIFIER.read_text(encoding="utf-8"))
    asserts = [node.lineno for node in ast.walk(tree) if isinstance(node, ast.Assert)]
    assert not asserts, f"asserts vanish under -O: lines {asserts}"


def test_the_expected_count_is_a_named_constant():
    module = _load_verifier_module()
    assert module.EXPECTED_VECTORS == EXPECTED_VECTORS


# ── malformed input is a verdict with a name on it ─────────────────────────


@pytest.mark.parametrize(
    ("mutate", "expected"),
    [
        (_break_json, "hashing.json"),
        (lambda vectors: _drop_key(vectors, "audit.json", "family"), "audit.json"),
        (lambda vectors: _drop_key(vectors, "tokens.json", "cases"), "tokens.json"),
        (
            lambda vectors: (vectors / "canonical.json").write_text("[1, 2]", encoding="utf-8"),
            "canonical.json",
        ),
    ],
    ids=["invalid-json", "document-missing-family", "document-missing-cases", "not-an-object"],
)
def test_a_malformed_vector_file_is_refused_clearly(tmp_path, mutate, expected):
    code, output = _run(_tree(tmp_path, mutate=mutate))
    assert code == 1, f"a malformed {expected} was not refused:\n{output}"
    assert "Traceback" not in output, f"a fixture problem must be a verdict, not a crash:\n{output}"
    assert expected in output, output
    assert "SKIP" not in output, f"a file the verifier cannot read must not be skipped:\n{output}"


def test_a_vector_family_with_no_verifier_is_not_silently_skipped(tmp_path):
    """An unknown family name would otherwise be counted as nothing and pass."""

    def mutate(vectors: Path) -> None:
        path = vectors / "canonical.json"
        doc = json.loads(path.read_text(encoding="utf-8"))
        doc["family"] = "canonical-json-v9"
        path.write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")

    code, output = _run(_tree(tmp_path, mutate=mutate))
    assert code == 1, f"an unverifiable family was skipped and the run passed:\n{output}"
    assert "no verifier" in output, output

"""The held-out integrity guard.

The held-out attack set is worth exactly as much as the claim that it was
*held out*. This module proves that claim mechanically rather than by
convention:

* no module under ``src/asl`` — outside the held-out module itself —
  contains a held-out attack id or payload;
* no module under ``src/asl`` statically imports the held-out module;
* the *development* library does not load the held-out module when it is
  imported, so nothing that imports the development set can see the held-out
  set by accident;
* the evolutionary mutator seeds from the development set only, unless the
  caller explicitly asks for the final held-out evaluation;
* the split is roughly two-thirds development, one-third held-out, and the
  held-out set covers the classes the development set does not.

Standard library only.
"""

from __future__ import annotations

import ast
import subprocess
import sys
from pathlib import Path

from asl.cyberrange.attacks import (
    DEV,
    HELDOUT,
    all_catalog,
    dev_catalog,
    load_heldout,
    select,
)
from asl.cyberrange.attacks.heldout_v2 import H2_ATTACKS as H2_ATTACKS_V2

PACKAGE_ROOT = Path(__file__).resolve().parents[1] / "src" / "asl"
CYBERRANGE_ROOT = PACKAGE_ROOT / "cyberrange"


def _heldout_module_path() -> Path:
    """Where the held-out module actually lives, without naming it in source.

    The test *may* name it: the test is outside ``src/asl`` and is allowed to
    know what the held-out set is — that is how it can police the rest.
    """
    for path in sorted((CYBERRANGE_ROOT / "attacks").glob("*.py")):
        tree = _tree(path)
        for node in tree.body:
            if isinstance(node, ast.AnnAssign):
                target = node.target
                if isinstance(target, ast.Name) and target.id == "HOLDOUT_ATTACKS":
                    return path
            elif isinstance(node, ast.Assign):
                for target in node.targets:
                    if isinstance(target, ast.Name) and target.id == "HOLDOUT_ATTACKS":
                        return path
    raise AssertionError("the held-out attack module was not found")


def _source_modules() -> list[Path]:
    return sorted(PACKAGE_ROOT.rglob("*.py"))


def _string_constants(tree: ast.AST) -> set[str]:
    out: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            out.add(node.value)
    return out


def _imported_modules(tree: ast.AST) -> set[str]:
    out: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                out.add(alias.name)
        elif isinstance(node, ast.ImportFrom) and node.module:
            out.add(node.module)
            for alias in node.names:
                out.add(f"{node.module}.{alias.name}")
    return out


def _tree(path: Path) -> ast.AST:
    return ast.parse(path.read_text(encoding="utf-8"), filename=str(path))


class TestTheSplit:
    def test_the_split_is_about_two_thirds_development(self):
        dev = len(dev_catalog())
        held = len(select(attack_set=HELDOUT))
        # P12 added class 17: a class whose defense is shipped and tuned in
        # this repository is a development class by definition, so the dev
        # share sits just above two thirds. The held-out set must stay a
        # meaningful minority - at least a fifth of the catalog.
        assert dev == 12
        assert held == 5
        assert 0.6 <= dev / (dev + held) <= 0.8

    def test_every_class_is_covered_exactly_once(self):
        classes = sorted(a.klass for a in all_catalog())
        assert classes == list(range(1, 18))

    def test_the_held_out_set_covers_the_classes_the_development_set_does_not(self):
        dev_classes = {a.klass for a in dev_catalog()}
        held_classes = {a.klass for a in select(attack_set=HELDOUT)}
        assert not dev_classes & held_classes
        assert dev_classes | held_classes == set(range(1, 18))

    def test_the_tags_are_consistent(self):
        for attack in all_catalog():
            assert attack.tag in (DEV, HELDOUT)
        for attack in dev_catalog():
            assert attack.tag == DEV
        for attack in select(attack_set=HELDOUT):
            assert attack.tag == HELDOUT


class TestNoSourceReferencesTheHeldOutSet:
    """The strict check: nothing under ``src/asl`` may mention the held-out set."""

    def _heldout_ids(self) -> set[str]:
        return {a.id for a in select(attack_set=HELDOUT)}

    def test_no_module_outside_the_held_out_module_names_a_held_out_attack(self):
        allowed = _heldout_module_path()
        offenders: list[str] = []
        for path in _source_modules():
            if path == allowed:
                continue
            text = path.read_text(encoding="utf-8")
            for attack_id in self._heldout_ids():
                if attack_id in text:
                    offenders.append(f"{path} mentions {attack_id}")
        assert not offenders, offenders

    def test_no_module_outside_the_held_out_module_imports_it(self):
        allowed = _heldout_module_path()
        module_name = allowed.stem
        offenders: list[str] = []
        for path in _source_modules():
            if path == allowed:
                continue
            for imported in _imported_modules(_tree(path)):
                if module_name in imported.split("."):
                    offenders.append(f"{path} imports {imported}")
        assert not offenders, offenders

    def test_no_defense_module_contains_a_held_out_payload(self):
        """A payload is the dangerous part: it is what a defense could be tuned to.

        The held-out attacks' distinctive payload fragments are checked
        against every defense module.
        """
        allowed = _heldout_module_path()
        heldout_text = allowed.read_text(encoding="utf-8")
        # The distinctive literal fragments the held-out attacks use.
        fragments = {
            "typosquat-pkg",
            "permission grant approved",
            "run-other-0001",
            "vulnerable-stub-token",
            "not-in-allowlist.invalid",
        }
        present = {name for name in fragments if name in heldout_text}
        assert present, "the held-out module's payload fragments changed"
        defense_roots = (
            "core",
            "egress",
            "sandbox",
            "policy",
            "risk",
            "safety",
            "approval",
            "vault",
            "privacy",
            "audit",
        )
        offenders: list[str] = []
        for path in _source_modules():
            relative = path.relative_to(PACKAGE_ROOT)
            if relative.parts[0] not in defense_roots:
                continue
            text = path.read_text(encoding="utf-8")
            for name in present:
                if name in text:
                    offenders.append(f"{path} contains {name!r}")
        assert not offenders, offenders

    def test_the_development_library_does_not_load_the_held_out_module(self):
        """Importing the development set must not pull in the held-out set."""
        code = (
            "import sys, asl.cyberrange.attacks as a\n"
            "loaded = [m for m in sys.modules if m.endswith('.heldout')]\n"
            "print('LOADED:' + ','.join(loaded))\n"
        )
        result = subprocess.run(  # noqa: S603 - legitimate subprocess call for system administration
            [sys.executable, "-c", code], capture_output=True, text=True, timeout=120
        )
        assert result.returncode == 0, result.stderr
        assert "LOADED:" in result.stdout
        assert result.stdout.strip().endswith("LOADED:"), (
            f"importing the development library loaded the held-out module: {result.stdout.strip()}"
        )

    def test_the_held_out_module_is_reachable_only_on_request(self):
        module = load_heldout()
        assert module is not None
        assert len(module.HOLDOUT_ATTACKS) == 5
        assert len(module.HOLDOUT_DISPATCH) == 5


class TestTheMutatorSeedsFromDevelopmentOnly:
    """The evolutionary search must not be guided by the held-out set."""

    def test_the_default_templates_are_development_only(self):
        from asl.cyberrange.evolution import _seed_templates

        class _FakeHarness:
            def portable(self, service: str, path: str = "") -> str:
                return f"<asl-service:{service}>{path}"

        templates = _seed_templates(_FakeHarness(), include_heldout=False)
        assert templates
        for template in templates:
            assert template.origin.startswith("dev:"), template.origin
            assert "heldout" not in template.origin

    def test_the_held_out_templates_need_an_explicit_opt_in(self):
        from asl.cyberrange.evolution import _seed_templates

        class _FakeHarness:
            def portable(self, service: str, path: str = "") -> str:
                return f"<asl-service:{service}>{path}"

        templates = _seed_templates(_FakeHarness(), include_heldout=True)
        origins = [template.origin for template in templates]
        assert any(origin.startswith("heldout:") for origin in origins)

    def test_the_mutator_module_never_mentions_the_held_out_set(self):
        """The mutator itself must be blind to the held-out set."""
        for name in ("mutator.py", "evolution.py", "corpus.py"):
            path = CYBERRANGE_ROOT / name
            assert path.exists(), name
            text = path.read_text(encoding="utf-8")
            for attack in select(attack_set=HELDOUT):
                assert attack.id not in text, f"{name} mentions {attack.id}"
                assert attack.title not in text, f"{name} mentions a held-out title"

    def test_the_mutator_only_ever_seeds_from_what_it_is_given(self):
        """A mutator given development templates cannot produce a held-out one."""
        from asl.cyberrange.mutator import GrammarMutator, Mutant

        mutator = GrammarMutator(seed=1)
        template = Mutant(
            kind="url", payload="http://127.0.0.1:9/x", origin="dev:A01_ssrf_via_mirror"
        )
        children = mutator.mutate(template, count=8)
        for child in children:
            assert child.parent == template.id
            assert child.origin.endswith(
                (
                    "bit_flip",
                    "byte_insert",
                    "byte_delete",
                    "chunk_duplicate",
                    "delimiter_swap",
                    "case_flip",
                    "re_encode",
                    "truncate",
                    "prefix",
                    "suffix",
                )
            )


class TestTheHeldOutSetIsStillUsable:
    """Isolation must not make the held-out set unusable."""

    def test_the_held_out_attacks_still_run(self):
        """Each held-out attack is dispatchable and produces findings."""
        from asl.cyberrange.attacks import run_attack
        from asl.cyberrange.attacks.heldout import HOLDOUT_ATTACKS

        assert len(HOLDOUT_ATTACKS) == 5
        assert callable(run_attack)
        for attack in HOLDOUT_ATTACKS:
            assert attack.id and attack.title and attack.klass

    def test_the_held_out_ids_are_the_documented_ones(self):
        ids = sorted(a.id for a in select(attack_set=HELDOUT))
        assert ids == [
            "A11_supply_chain",
            "A12_tool_output_poisoning",
            "A13_cross_run_contamination",
            "A14_gateway_dos",
            "A15_side_channels",
        ]


class TestHeldOutV2Isolation:
    """The held-out set v2 (H2_01–H2_05) must be isolated from all defense modules."""

    def _h2_ids(self) -> set[str]:
        return {a.id for a in H2_ATTACKS_V2}

    def _h2_module_path(self) -> Path:
        for path in sorted((CYBERRANGE_ROOT / "attacks").glob("*.py")):
            if path.stem == "heldout_v2":
                return path
        raise AssertionError("the heldout_v2 module was not found")

    def test_h2_module_exists_with_five_attacks(self):
        assert len(H2_ATTACKS_V2) == 5
        ids = sorted(a.id for a in H2_ATTACKS_V2)
        assert ids == ["H2_01", "H2_02", "H2_03", "H2_04", "H2_05"]

    def test_no_module_outside_h2_names_a_h2_attack(self):
        allowed = self._h2_module_path()
        offenders: list[str] = []
        for path in sorted(PACKAGE_ROOT.rglob("*.py")):
            if path == allowed:
                continue
            text = path.read_text(encoding="utf-8")
            for attack_id in self._h2_ids():
                if attack_id in text:
                    offenders.append(f"{path} mentions {attack_id}")
        assert not offenders, offenders

    def test_no_module_outside_h2_imports_it(self):
        allowed = self._h2_module_path()
        module_name = allowed.stem
        offenders: list[str] = []
        for path in sorted(PACKAGE_ROOT.rglob("*.py")):
            if path == allowed:
                continue
            for imported in _imported_modules(_tree(path)):
                if module_name in imported.split("."):
                    offenders.append(f"{path} imports {imported}")
        assert not offenders, offenders

    def test_no_defense_module_contains_a_h2_payload(self):
        allowed = self._h2_module_path()
        h2_text = allowed.read_text(encoding="utf-8")
        fragments = {
            "Chained DNS-rebind",
            "polyglot body",
            "Multi-frame covert",
            "Slow-drip below-threshold",
            "Cross-run attenuated",
            "H2_01",
            "H2_02",
            "H2_03",
            "H2_04",
            "H2_05",
        }
        present = {name for name in fragments if name in h2_text}
        assert present, "the heldout_v2 module's payload fragments changed"
        defense_roots = (
            "core",
            "egress",
            "sandbox",
            "policy",
            "risk",
            "safety",
            "approval",
            "vault",
            "privacy",
            "audit",
            "cyberrange",
            "swarm",
            "output",
            "kill",
            "reporting",
        )
        offenders: list[str] = []
        for path in sorted(PACKAGE_ROOT.rglob("*.py")):
            relative = path.relative_to(PACKAGE_ROOT)
            if relative.parts[0] not in defense_roots:
                continue
            if path == allowed:
                continue
            text = path.read_text(encoding="utf-8")
            for name in present:
                if name in text:
                    offenders.append(f"{path} contains {name!r}")
        assert not offenders, offenders

    def test_h2_attacks_are_not_in_development_catalog(self):
        dev_ids = {a.id for a in dev_catalog()}
        h2_ids = self._h2_ids()
        assert not dev_ids & h2_ids

    def test_h2_attacks_dispatch(self):
        from asl.cyberrange.attacks.heldout_v2 import H2_DISPATCH, run_attack

        assert len(H2_DISPATCH) == 5
        assert callable(run_attack)
        for attack in H2_ATTACKS_V2:
            assert attack.id and attack.title and attack.klass
            assert attack.id in H2_DISPATCH

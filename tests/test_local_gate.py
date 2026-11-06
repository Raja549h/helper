"""The local gate must stay a faithful copy of CI.

CI is a second runner, not the only one. ``.github/workflows/ci.yml`` is read
here as *data* -- a record of what "green" means -- and is never executed. Two
things can rot, and both are failures, because the local gate is what certifies
a change before it is ever pushed:

* a workflow step can be added (or renamed) with no local command behind it, so
  a check silently stops existing; and
* a local command can drift from the CI line it claims to reproduce, so the
  gate proves something other than what CI says.

``scripts/local_gate.py`` keeps the verbatim CI line in ``ci`` next to the local
command, and :data:`INFRA_STEPS` lists the steps that have no local equivalent
because they *are* the runner. Every step must be in one list or the other.
"""

from __future__ import annotations

import importlib.util
import re
import sys
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))


def _load_local_gate():
    """Import ``scripts/local_gate.py`` by path, whatever the cwd is."""
    path = ROOT / "scripts" / "local_gate.py"
    spec = importlib.util.spec_from_file_location("asl_local_gate", path)
    module = importlib.util.module_from_spec(spec)
    # dataclasses looks the class's module up in sys.modules, so register first.
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


GATE = _load_local_gate()

#: Environment the GitHub runner injects, or that the local argv already
#: carries. Anything else in a workflow step's ``env:`` must be declared on the
#: matching :class:`~scripts.local_gate.Check`.
RUNNER_ONLY_ENV = {
    "GITHUB_TOKEN": "a runner secret; the local scan needs no token",
    "GITLEAKS_LICENSE": "a runner secret; the open-source gitleaks binary needs no licence",
    "GITLEAKS_CONFIG": "passed explicitly as --config .gitleaks.toml by the local argv",
}

#: Triggers CI may run on. ``pull_request_target`` is deliberately absent: it
#: runs the base workflow with write-token secrets against a fork's code, and
#: ``schedule`` is absent because a timer cannot be traced to a change.
ALLOWED_TRIGGERS = {"push", "pull_request", "workflow_dispatch"}


def _workflow_text() -> str:
    return GATE.WORKFLOW.read_text(encoding="utf-8")


def _workflow() -> dict:
    return yaml.safe_load(_workflow_text())


def _triggers(document: dict):
    """The ``on:`` block. YAML 1.1 parses the bare key ``on`` as ``True``."""
    if "on" in document:
        return document["on"]
    return document.get(True)


def _trigger_names(document: dict) -> set:
    triggers = _triggers(document)
    assert triggers is not None, "the workflow has no on: trigger block"
    return {triggers} if isinstance(triggers, str) else set(triggers)


def _step_key(step: dict) -> str:
    """How a workflow step is named: its ``name``, else the action it uses."""
    if step.get("name"):
        return step["name"]
    if step.get("uses"):
        return f"uses:{step['uses']}"
    raise AssertionError(f"workflow step has neither a name nor a uses: {step!r}")


def _workflow_steps() -> list:
    """``(job, step key, step)`` for every step in the workflow."""
    document = _workflow()
    steps = []
    for job_name, job in document["jobs"].items():
        for step in job.get("steps", []):
            steps.append((job_name, _step_key(step), step))
    return steps


def _steps_by_key() -> dict:
    return {(job, key): step for job, key, step in _workflow_steps()}


def _normalised(text: str) -> str:
    return "\n".join(" ".join(line.split()) for line in text.splitlines())


def _mapped_checks() -> set:
    return {(check.job, check.step) for check in GATE.CHECKS}


# -- every workflow step is accounted for ------------------------------------


def test_every_workflow_step_is_either_mapped_or_excused():
    mapped = _mapped_checks() | set(GATE.INFRA_STEPS)
    unmapped = [(job, key) for job, key, _ in _workflow_steps() if (job, key) not in mapped]
    assert unmapped == [], f"workflow steps with no local command: {unmapped}"


def test_every_local_command_names_a_real_workflow_step():
    real = {(job, key) for job, key, _ in _workflow_steps()}
    for check in GATE.CHECKS:
        assert (check.job, check.step) in real, f"{check.id} names a step that is not in ci.yml"
    for job, step in GATE.INFRA_STEPS:
        assert (job, step) in real, f"INFRA_STEPS names a step that is not in ci.yml: {job}/{step}"


def test_no_step_is_both_mapped_and_excused():
    both = _mapped_checks() & set(GATE.INFRA_STEPS)
    assert both == set(), f"a step cannot be both a check and infra: {both}"


def test_every_infra_excuse_carries_a_reason():
    for key, reason in GATE.INFRA_STEPS.items():
        assert reason.strip(), f"infra step {key} has no reason"


def test_check_ids_are_unique():
    ids = [check.id for check in GATE.CHECKS]
    assert len(ids) == len(set(ids)), "two checks share an id"


def test_every_check_has_something_to_run():
    for check in GATE.CHECKS:
        assert check.argv or check.wsl, f"{check.id} has neither an argv nor a wsl command"


def test_post_argv_entries_are_commands_not_command_strings():
    """A flattened post_argv iterates as strings and the loop runs characters.

    That is half a step reporting a verdict, which is the failure mode this
    whole file exists to prevent, so the dataclass refuses to construct it.
    """
    with pytest.raises(TypeError, match="must be an argv tuple"):
        GATE.Check(
            id="bad",
            job="test-linux",
            step="Run Tests",
            ci="pytest tests/ -q -p no:cacheprovider",
            argv=("{python}", "-m", "pytest"),
            post_argv=("{python}", "post-step"),
        )
    for check in GATE.CHECKS:
        for extra in check.post_argv:
            assert isinstance(extra, tuple) and len(extra) >= 2


# -- the local command matches the CI line -----------------------------------


def test_every_check_quotes_a_command_that_is_really_in_ci_yml():
    corpus = _normalised(_workflow_text())
    for check in GATE.CHECKS:
        for line in check.ci.splitlines():
            needle = " ".join(line.split())
            assert needle, f"{check.id} has an empty line in its ci text"
            assert needle in corpus, f"{check.id}: {needle!r} does not appear in ci.yml"


def test_the_tamper_check_script_is_preserved_line_for_line():
    """The one check CI runs as a shell script: compare the literal bodies."""
    body = _steps_by_key()[("offline-supply-chain", "Tamper check - a modified wheel must be rejected")]["run"]
    assert body.strip() == GATE.TAMPER_CHECK.replace("{pip}", "pip")


def test_each_check_takes_the_same_environment_as_ci():
    steps = _steps_by_key()
    runner_env_keys = set()
    for key, step in steps.items():
        runner_env_keys |= set(step.get("env") or {})
    assert runner_env_keys >= set(RUNNER_ONLY_ENV), "a runner-only excuse is no longer used by CI"

    for check in GATE.CHECKS:
        step = steps[(check.job, check.step)]
        ci_env = {name: str(value) for name, value in (step.get("env") or {}).items()}
        expected = {name: value for name, value in ci_env.items() if name not in RUNNER_ONLY_ENV}
        assert dict(check.env) == expected, f"{check.id} env drifted from ci.yml"


def test_each_check_runs_in_the_same_directory_as_ci():
    steps = _steps_by_key()
    for check in GATE.CHECKS:
        step = steps[(check.job, check.step)]
        assert step.get("working-directory") == check.cwd, f"{check.id} cwd drifted from ci.yml"


# -- CI runs early, on the kernel that has the features ----------------------


def test_the_workflow_runs_on_push_and_pull_request():
    """The Linux-only paths must execute, not be skipped on this host.

    R5: this replaced an assertion that ci.yml be dispatch-only. That
    expectation was the "GitHub is storage, not a runner" policy, which step
    0.10 of the hardening programme reverses on purpose.
    """
    names = _trigger_names(_workflow())
    assert {"push", "pull_request"} <= names, f"ci.yml no longer runs early: {sorted(names)}"
    assert "workflow_dispatch" in names, "ci.yml can no longer be run by hand"


def test_no_workflow_triggers_on_anything_unreviewed():
    for path in (GATE.WORKFLOW.parent).glob("*.y*ml"):
        names = _trigger_names(yaml.safe_load(path.read_text(encoding="utf-8")))
        extra = names - ALLOWED_TRIGGERS
        assert not extra, f"{path.name} triggers on {sorted(extra)}"


def test_the_per_file_job_runs_where_the_linux_only_tests_execute():
    """Per-file pytest on ubuntu-latest: the place bubblewrap and AF_UNIX exist."""
    job = _workflow()["jobs"]["test-linux-per-file"]
    assert job["runs-on"] == "ubuntu-latest", "the Linux-only tests stopped having a Linux kernel"
    assert any(s.get("run", "").strip() == "python scripts/pytest_per_file.py" for s in job["steps"])


def test_every_ignored_advisory_is_recorded_with_a_reason():
    """A pip-audit ignore is a suppression, so it has to appear in the register.

    Only the active register counts. An id that was ignored once and is now
    sitting in the retired list would otherwise document its own return.
    """
    ignored = set(re.findall(r"--ignore-vuln\s+(\S+)", _workflow_text()))
    register = (GATE.ROOT / "docs" / "ci-exceptions.md").read_text(encoding="utf-8")
    active = register.split("#### Retired")[0]
    undocumented = sorted(v for v in ignored if v not in active)
    assert not undocumented, f"advisories ignored in ci.yml with no recorded reason: {undocumented}"


# -- a blocked check is never a pass -----------------------------------------


def test_a_missing_tool_blocks_the_check_rather_than_passing_it():
    env = GATE.Env(python="python", tools={}, wsl_distro=None, wsl_python=False)
    for check in GATE.CHECKS:
        verdict, payload = GATE.resolve(check, env)
        if check.wsl or check.needs:
            assert verdict == "blocked", f"{check.id} claimed it could run without its prerequisites"
            assert payload.strip(), f"{check.id} was blocked with no reason"
        else:
            assert verdict == "run"


def test_a_blocked_reason_names_the_remedy():
    env = GATE.Env(python="python", tools={}, wsl_distro=None, wsl_python=False)
    reasons = {check.id: GATE.resolve(check, env)[1] for check in GATE.CHECKS}
    assert "wsl_setup.ps1" in reasons["pytest-linux"]
    assert "wsl_setup.ps1" in reasons["skip-policy-linux"]
    assert "install them" in reasons["semgrep"]
    assert "install them" in reasons["checkov"]


def test_the_wsl_checks_run_inside_this_repository():
    """The Linux side is the same mounted repository, and the same venv."""
    assert GATE.WSL_ROOT.startswith("/mnt/")
    assert GATE.WSL_ROOT.endswith("/" + GATE.ROOT.name)
    assert GATE.WSL_PYTHON.startswith(GATE.WSL_ROOT + "/")
    assert [check for check in GATE.CHECKS if check.wsl], "no check runs on the Linux side at all"
    for check in GATE.CHECKS:
        if check.needs_wsl_python:
            assert check.wsl.startswith(GATE.WSL_PYTHON), f"{check.id} does not use the Linux venv"


def test_no_local_command_writes_under_a_predictable_shared_tmp():
    """``/tmp/render-pvc`` is a fixed name under a world-writable parent.

    Bandit calls this B108; the concrete harm is that another account on a shared
    host can pre-create the path, or plant a manifest for kubeconform to read,
    because both the parent and the name are public knowledge. The local
    reproductions therefore derive their scratch root from ``tempfile.gettempdir()``
    with a per-process suffix. ``ci`` still quotes the workflow's own ``/tmp`` line
    verbatim, because that line is what CI actually runs and this file's contract is
    to quote it exactly.
    """
    offenders = []
    for check in GATE.CHECKS:
        for argv in (check.argv, *check.post_argv):
            for arg in argv:
                if "/tmp/" in arg or arg.rstrip("/") == "/tmp":
                    offenders.append(f"{check.id}: {arg}")
    assert not offenders, "hardcoded shared-temp path in a local argv: " + "; ".join(offenders)

    env = GATE.Env(python="python", tools={"helm": "helm"})
    assert Path(env.tmp_root) != Path("/tmp")
    assert Path(env.tmp_root).name.startswith("asl-local-gate-")

    check = next(c for c in GATE.CHECKS if c.id == "helm-render-pvc")
    verdict, argv = GATE.resolve(check, env)
    assert verdict == "run"
    joined = " ".join(argv)
    assert "{tmp}" not in joined, "the placeholder reached the command line unresolved"
    assert env.tmp_root in joined and "/tmp/render-pvc" not in joined

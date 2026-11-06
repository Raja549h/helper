#!/usr/bin/env python
"""Every CI check, runnable locally. GitHub is a second runner, not the only one.

``.github/workflows/ci.yml`` runs on a push and a pull request -- it is where the
Linux-only paths get exercised on a real kernel -- but nothing here depends on it
to test, run or produce evidence: every check below is reproduced on this host,
and the workflow can also be run by hand.

Each entry in :data:`CHECKS` is one CI step. The verbatim CI command line is
kept in ``ci`` next to the local command that reproduces it, and
``tests/test_local_gate.py`` fails if the two ever drift apart or if any
workflow step stops being mapped.

Checks this host cannot run are reported ``BLOCKED`` with the exact remedy —
never as a pass. A check that did not run proved nothing.

Exit codes: 0 every mapped check ran and passed; 1 a check failed; 2 a check
could not be run on this host.
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
EVIDENCE = ROOT / "evidence" / "local_gate"
WORKFLOW = ROOT / ".github" / "workflows" / "ci.yml"

#: The repository as the Linux side sees it.
WSL_ROOT = "/mnt/c/asl"
#: The Linux interpreter ``scripts/wsl_setup.ps1`` builds.
WSL_PYTHON = f"{WSL_ROOT}/.venv-linux/bin/python"
WSL_PIP = f"{WSL_ROOT}/.venv-linux/bin/pip"

#: The tools a check needs and this host may not have. Absent means BLOCKED,
#: never skipped and never passed.
TOOLS = ("semgrep", "gitleaks", "pip-audit", "terraform", "checkov", "trivy", "helm", "kubeconform")

#: Steps that have no local equivalent because they *are* the runner: fetching
#: the checkout, installing the interpreter, uploading evidence. They are listed
#: explicitly so the parity test can require everything else to be mapped, and
#: so this list cannot grow by accident.
INFRA_STEPS = {
    ("test-linux", "uses:actions/checkout@v4"): "the runner provides the checkout; locally the repo is already here",
    ("test-linux", "Set up Python"): "the runner provides the interpreter; locally use .venv",
    ("test-linux", "Install dependencies"): "setup: the local venv already has dev+vault extras",
    ("test-linux", "Install system dependencies (Linux sandbox)"): (
        "setup: bubblewrap is installed by scripts/wsl_setup.ps1"
    ),
    ("test-linux", "Allow unprivileged user namespaces"): (
        "setup: a runner AppArmor setting, not a check; a Linux box needs the same sysctl"
    ),
    ("test-linux-per-file", "uses:actions/checkout@v4"): (
        "the runner provides the checkout; locally the repo is already here"
    ),
    ("test-linux-per-file", "Set up Python"): "the runner provides the interpreter; locally use .venv",
    ("test-linux-per-file", "Install system dependencies (Linux sandbox)"): (
        "setup: bubblewrap is installed by scripts/wsl_setup.ps1"
    ),
    ("test-linux-per-file", "Allow unprivileged user namespaces"): (
        "setup: a runner AppArmor setting, not a check; a Linux box needs the same sysctl"
    ),
    ("test-linux-per-file", "Install dependencies"): "setup: the local venv already has dev+vault extras",
    ("static-analysis", "uses:actions/checkout@v4"): "the runner provides the checkout; locally the repo is already here",
    ("static-analysis", "Set up Python"): "the runner provides the interpreter; locally use .venv",
    ("static-analysis", "Install lint tools"): (
        "setup: ruff and bandit come from the venv; semgrep/gitleaks are resolved per check"
    ),
    ("dependency-audit", "uses:actions/checkout@v4"): (
        "the runner provides the checkout; locally the repo is already here"
    ),
    ("dependency-audit", "Set up Python"): "the runner provides the interpreter; locally use .venv",
    ("dependency-audit", "Install pip-audit"): "setup: pip-audit is resolved per check",
    ("test-windows", "uses:actions/checkout@v4"): "the runner provides the checkout; locally the repo is already here",
    ("test-windows", "Set up Python"): "the runner provides the interpreter; locally use .venv",
    ("test-windows", "Install dependencies"): "setup: the local venv already has dev+vault extras",
    ("offline-supply-chain", "uses:actions/checkout@v4"): "the runner provides the checkout; locally the repo is already here",
    ("offline-supply-chain", "Set up Python"): "the runner provides the interpreter; locally use .venv",
    ("offline-supply-chain", "Upload RAM gate evidence"): (
        "the artifact upload is not a check; locally the report stays in evidence/"
    ),
    ("iac-validation", "uses:actions/checkout@v4"): "the runner provides the checkout; locally the repo is already here",
    ("iac-validation", "Set up Python"): "the runner provides the interpreter; locally use .venv",
    ("iac-validation", "Install Terraform"): "setup: terraform is resolved per check",
    ("iac-validation", "Set up Python test deps"): "setup: pyyaml comes from the local venv",
    ("trivy-fs", "uses:actions/checkout@v4"): (
        "the runner provides the checkout; locally the repo is already here"
    ),
    ("trivy-fs", "Set up Trivy"): "setup: trivy is resolved per check",
    ("chart-validation", "uses:actions/checkout@v4"): (
        "the runner provides the checkout; locally the repo is already here"
    ),
    ("chart-validation", "Set up Helm"): "setup: helm is resolved per check",
    ("chart-validation", "Install kubeconform"): "setup: kubeconform is resolved per check",
}

#: The CI tamper check, preserved line for line. ``{pip}`` is the Linux venv's
#: pip because that venv is this host's Linux runner.
TAMPER_CHECK = """
set -euo pipefail
target=$(ls wheelhouse-linux/annotated_doc-*-py3-none-any.whl | head -1)
printf 'X' >> "$target"
set +e
out=$({pip} install --no-index --no-deps --require-hashes \\
      --find-links wheelhouse-linux -r requirements/requirements.txt \\
      -t /tmp/tamper_site 2>&1)
code=$?
set -e
echo "$out"
if [ "$code" -eq 0 ]; then
  echo "::error::pip accepted a wheel whose bytes no longer match the lock"
  exit 1
fi
echo "$out" | grep -qi "hash" \\
  || { echo "::error::install failed, but not on hash verification - the check proved nothing"; exit 1; }
echo "OK: tampered wheel refused on its sha256 (fail closed)"
""".strip()


@dataclass(frozen=True)
class Check:
    """One CI step and the local command that reproduces it."""

    id: str
    job: str
    step: str
    ci: str
    argv: tuple = ()
    wsl: str = ""
    needs_wsl_python: bool = False
    needs: tuple = ()
    env: tuple = ()
    post_argv: tuple = ()
    cwd: str | None = None
    note: str = ""

    def __post_init__(self) -> None:
        """``post_argv`` is a *list of commands*, so each entry is an argv tuple.

        Flattened by accident -- ``post_argv=("{terraform}", "validate")`` -- the
        run loop iterates strings, splits them into characters and executes
        nothing sensible: the step reports on half of what CI does and still
        prints a verdict. Raise at construction instead.
        """
        for extra in self.post_argv:
            if not isinstance(extra, tuple) or len(extra) < 2:
                raise TypeError(
                    f"{self.id}: every post_argv entry must be an argv tuple, got {extra!r}"
                )


CHECKS: tuple = (
    Check(
        id="pytest-linux",
        job="test-linux",
        step="Run Tests (skip policy)",
        ci="pytest tests/ -q -p no:cacheprovider",
        wsl=f"{WSL_PYTHON} -m pytest tests/ -q -p no:cacheprovider",
        needs_wsl_python=True,
        note="the Linux suite is what proves the kernel-confinement paths",
    ),
    Check(
        id="skip-policy-linux",
        job="test-linux",
        step="Check skip policy (every skip must say why; must-run tests never skip)",
        ci="python scripts/check_skip_policy.py",
        wsl=f"{WSL_PYTHON} scripts/check_skip_policy.py",
        needs_wsl_python=True,
    ),
    Check(
        id="pytest-per-file-linux",
        job="test-linux-per-file",
        step="Run each test file in its own process",
        ci="python scripts/pytest_per_file.py",
        wsl=f"{WSL_PYTHON} scripts/pytest_per_file.py",
        needs_wsl_python=True,
        note="one pytest process per test file: where the kernel-confinement tests show their own names",
    ),
    Check(
        id="ruff",
        job="static-analysis",
        step="Ruff lint",
        ci="python -m ruff check . --select E9,F,B",
        argv=("{python}", "-m", "ruff", "check", ".", "--select", "E9,F,B"),
    ),
    Check(
        id="bandit",
        job="static-analysis",
        step="Bandit security scan",
        ci="python -m bandit -ii -q -r src/asl/",
        argv=("{python}", "-m", "bandit", "-ii", "-q", "-r", "src/asl/"),
    ),
    Check(
        id="semgrep",
        job="static-analysis",
        step="Vendored semgrep scan",
        ci="semgrep --config ci/semgrep/asl.yml --error src/asl/",
        argv=("{semgrep}", "--config", "ci/semgrep/asl.yml", "--error", "src/asl/"),
        needs=("semgrep",),
    ),
    Check(
        id="gitleaks",
        job="static-analysis",
        step="Gitleaks detect",
        ci="gitleaks/gitleaks-action@v2\nGITLEAKS_CONFIG: .gitleaks.toml",
        argv=("{gitleaks}", "detect", "--config", ".gitleaks.toml", "--no-banner", "-v"),
        needs=("gitleaks",),
        note="the action runs the gitleaks binary; same config, same repository",
    ),
    Check(
        id="pip-audit-runtime",
        job="dependency-audit",
        step="Pip-audit the pinned runtime lock",
        ci="pip-audit --no-deps -r requirements/requirements.txt",
        argv=("{pip-audit}", "--no-deps", "-r", "requirements/requirements.txt"),
        needs=("pip-audit",),
        note="nothing is ignored; PYSEC-2026-4320 was retired by the item 8.7 certifi re-lock",
    ),
    Check(
        id="pip-audit-dev",
        job="dependency-audit",
        step="Pip-audit the pinned dev lock",
        ci="pip-audit --no-deps -r requirements/requirements-dev.txt",
        argv=("{pip-audit}", "--no-deps", "-r", "requirements/requirements-dev.txt"),
        needs=("pip-audit",),
        note="nothing in the dev lock is ignored, so this check is green only because it is clean",
    ),
    Check(
        id="pip-audit-optional",
        job="dependency-audit",
        step="Pip-audit the pinned optional lock",
        ci="pip-audit --no-deps -r requirements/requirements-optional.txt",
        argv=("{pip-audit}", "--no-deps", "-r", "requirements/requirements-optional.txt"),
        needs=("pip-audit",),
        note="the optional lock takes the same certifi floor as requirements.in",
    ),
    Check(
        id="pytest-windows",
        job="test-windows",
        step="Run Tests",
        ci="pytest tests/ -q -p no:cacheprovider",
        argv=("{python}", "-m", "pytest", "tests/", "-q", "-p", "no:cacheprovider"),
        note="the Windows suite is what proves the job-object and path-hardening paths",
    ),
    Check(
        id="skip-policy-windows",
        job="test-windows",
        step="Check skip policy (every skip must say why; must-run tests never skip)",
        ci="python scripts/check_skip_policy.py",
        argv=("{python}", "scripts/check_skip_policy.py"),
    ),
    Check(
        id="locks",
        job="offline-supply-chain",
        step="Locks must reproduce offline",
        ci="python scripts/check_locks.py",
        argv=("{python}", "scripts/check_locks.py"),
    ),
    Check(
        id="wheelhouse",
        job="offline-supply-chain",
        step="Build hash-verified wheelhouse",
        ci="bash scripts/build_wheelhouse.sh --linux",
        wsl="bash scripts/build_wheelhouse.sh --linux",
        note="needs PyPI to fetch the wheels; the checks that follow are offline",
    ),
    Check(
        id="tamper-check",
        job="offline-supply-chain",
        step="Tamper check - a modified wheel must be rejected",
        ci='echo "OK: tampered wheel refused on its sha256 (fail closed)"',
        wsl=TAMPER_CHECK.replace("{pip}", WSL_PIP),
        note="the whole tamper step is preserved line for line in TAMPER_CHECK and checked against ci.yml",
    ),
    Check(
        id="install-offline",
        job="offline-supply-chain",
        step="Restore wheelhouse and install offline",
        ci=(
            "rm -rf wheelhouse-linux\n"
            "bash scripts/build_wheelhouse.sh --linux\n"
            "bash scripts/install_offline.sh --optional"
        ),
        wsl=(
            "rm -rf wheelhouse-linux && bash scripts/build_wheelhouse.sh --linux "
            "&& bash scripts/install_offline.sh --optional"
        ),
    ),
    Check(
        id="ram-gate-suite",
        job="offline-supply-chain",
        step="Run the suite under the RAM gate",
        ci="ASL_RAM_GATE_MB: 450\nPYTHONPATH: src\npython run_tests.py",
        argv=("{python}", "run_tests.py"),
        env=(("ASL_RAM_GATE_MB", "450"), ("PYTHONPATH", "src")),
    ),
    Check(
        id="terraform-fmt",
        job="iac-validation",
        step="Terraform format check",
        ci="terraform fmt -check",
        argv=("{terraform}", "fmt", "-check"),
        needs=("terraform",),
        cwd="eval-containment/terraform",
    ),
    Check(
        id="terraform-validate",
        job="iac-validation",
        step="Terraform validate",
        ci="terraform init -backend=false && terraform validate",
        argv=("{terraform}", "init", "-backend=false", "-no-color", "-input=false"),
        post_argv=(("{terraform}", "validate", "-no-color"),),
        needs=("terraform",),
        cwd="eval-containment/terraform",
    ),
    Check(
        id="iac-manifests",
        job="iac-validation",
        step="IaC hardening check (no network)",
        ci="python -m pytest tests/test_iac_manifests.py -q -p no:cacheprovider",
        argv=("{python}", "-m", "pytest", "tests/test_iac_manifests.py", "-q", "-p", "no:cacheprovider"),
    ),
    Check(
        id="checkov",
        job="iac-validation",
        step="Checkov scan",
        ci=(
            "bridgecrewio/checkov-action@master\n"
            "directory: eval-containment/\n"
            "framework: terraform,kubernetes\n"
            "config-file: .checkov.yaml"
        ),
        argv=(
            "{checkov}",
            "-d",
            "eval-containment",
            "--framework",
            "terraform,kubernetes",
            "--config-file",
            ".checkov.yaml",
        ),
        needs=("checkov",),
    ),
    Check(
        id="trivy-misconfig",
        job="trivy-fs",
        step="Trivy fs misconfig scan of the deployment tree",
        ci="trivy fs --scanners misconfig --severity HIGH,CRITICAL --exit-code 1 "
           "--no-progress deploy/ eval-containment/ policies/ Dockerfile",
        argv=("{trivy}", "fs", "--scanners", "misconfig", "--severity", "HIGH,CRITICAL",
              "--exit-code", "1", "--no-progress", "deploy/", "eval-containment/",
              "policies/", "Dockerfile"),
        needs=("trivy",),
        note="misconfig only: the advisory database over these locks is pip-audit's gate",
    ),
    Check(
        id="helm-lint",
        job="chart-validation",
        step="Helm lint the chart",
        ci="helm lint deploy/charts/asl-gateway --values deploy/charts/asl-gateway/ci/test-values.yaml",
        argv=("{helm}", "lint", "deploy/charts/asl-gateway", "--values",
              "deploy/charts/asl-gateway/ci/test-values.yaml"),
        needs=("helm",),
    ),
    Check(
        id="helm-render-pvc",
        job="chart-validation",
        step="Render the chart with a durable state claim",
        ci="helm template asl deploy/charts/asl-gateway --namespace asl --values "
           "deploy/charts/asl-gateway/ci/test-values.yaml --output-dir /tmp/render-pvc",
        argv=("{helm}", "template", "asl", "deploy/charts/asl-gateway", "--namespace", "asl",
              "--values", "deploy/charts/asl-gateway/ci/test-values.yaml",
              "--output-dir", "{tmp}/render-pvc"),
        needs=("helm",),
        note="the render is the artifact kubeconform reads; a chart that will not "
             "render has never deployed anything",
    ),
    Check(
        id="helm-render-scratch",
        job="chart-validation",
        step="Render the chart with scratch state and a mounted token",
        ci="helm template alt deploy/charts/asl-gateway --namespace asl --values "
           "deploy/charts/asl-gateway/ci/test-values.yaml --values "
           "deploy/charts/asl-gateway/ci/scratch-values.yaml --output-dir /tmp/render-scratch",
        argv=("{helm}", "template", "alt", "deploy/charts/asl-gateway", "--namespace", "asl",
              "--values", "deploy/charts/asl-gateway/ci/test-values.yaml",
              "--values", "deploy/charts/asl-gateway/ci/scratch-values.yaml",
              "--output-dir", "{tmp}/render-scratch"),
        needs=("helm",),
        note="the opposite side of every branch the chart has on state, token and isolation",
    ),
    Check(
        id="kubeconform",
        job="chart-validation",
        step="kubeconform the rendered manifests and the eval-containment YAML",
        ci="kubeconform -strict -summary -ignore-missing-schemas -kubernetes-version 1.30.0 "
           "/tmp/render-pvc/asl/templates/*.yaml\n"
           "kubeconform -strict -summary -ignore-missing-schemas -kubernetes-version 1.30.0 "
           "/tmp/render-scratch/alt/templates/*.yaml\n"
           "kubeconform -strict -summary -ignore-missing-schemas -kubernetes-version 1.30.0 "
           "eval-containment/k8s/pod-spec.yaml eval-containment/k8s/network-policy.yaml",
        argv=("{kubeconform}", "-strict", "-summary", "-ignore-missing-schemas",
              "-kubernetes-version", "1.30.0", "{tmp}/render-pvc/asl/templates/*.yaml"),
        post_argv=(
            ("{kubeconform}", "-strict", "-summary", "-ignore-missing-schemas",
             "-kubernetes-version", "1.30.0", "{tmp}/render-scratch/alt/templates/*.yaml"),
            ("{kubeconform}", "-strict", "-summary", "-ignore-missing-schemas",
             "-kubernetes-version", "1.30.0", "eval-containment/k8s/pod-spec.yaml",
             "eval-containment/k8s/network-policy.yaml"),
        ),
        needs=("kubeconform",),
        note="this is the check that would have caught value: \"\"8000\"\" before it shipped",
    ),
)


@dataclass
class Env:
    """What this host has, resolved once."""

    python: str
    tools: dict = field(default_factory=dict)
    wsl_distro: str | None = None
    wsl_python: bool = False
    #: Scratch root for the checks that render manifests, resolved once per process.
    #: Never a fixed name under a public parent -- see the B108 test in
    #: ``tests/test_local_gate.py``.
    tmp_root: str = field(
        default_factory=lambda: str(
            Path(tempfile.gettempdir()) / f"asl-local-gate-{os.getpid()}"
        )
    )

    def has(self, name: str) -> str | None:
        return self.tools.get(name)


def _wsl_distro() -> str | None:
    """The installed WSL distribution, or None when there is not one."""
    exe = shutil.which("wsl") or shutil.which("wsl.exe")
    if not exe:
        return None
    try:
        done = subprocess.run(  # noqa: S603 - legitimate subprocess call for system administration
            [exe, "-l", "-q"],
            capture_output=True,
            text=True,
            timeout=60,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    if done.returncode != 0:
        return None
    for line in done.stdout.splitlines():
        name = line.strip().replace("\x00", "")
        if name:
            return name
    return None


def wsl_has_python(distro: str) -> bool:
    """Whether the Linux venv exists inside the distribution."""
    exe = shutil.which("wsl") or shutil.which("wsl.exe")
    if not exe:
        return False
    try:
        done = subprocess.run(  # noqa: S603 - legitimate subprocess call for system administration
            [exe, "-d", distro, "-e", "test", "-x", WSL_PYTHON],
            capture_output=True,
            text=True,
            timeout=120,
        )
    except (OSError, subprocess.SubprocessError):
        return False
    return done.returncode == 0


def probe(wsl_probe: bool = True) -> Env:
    env = Env(python=sys.executable)
    for name in TOOLS:
        path = shutil.which(name)
        if path:
            env.tools[name] = path
    if wsl_probe:
        env.wsl_distro = _wsl_distro()
        if env.wsl_distro:
            env.wsl_python = wsl_has_python(env.wsl_distro)
    return env


def resolve(check: Check, env: Env) -> tuple:
    """``("run", argv)`` or ``("blocked", reason)``.

    A blocked check is never a pass: the reason names the tool and the step that
    installs it.
    """
    if check.wsl:
        if not env.wsl_distro:
            return ("blocked", "no WSL distribution here: run scripts/wsl_setup.ps1")
        if check.needs_wsl_python and not env.wsl_python:
            return ("blocked", "no .venv-linux: run scripts/wsl_setup.ps1")
        wsl = shutil.which("wsl") or shutil.which("wsl.exe")
        script = f"cd {WSL_ROOT} && {check.wsl}"
        return ("run", [wsl, "-d", env.wsl_distro, "-e", "bash", "-lc", script])

    argv = [env.python if a == "{python}" else a for a in check.argv]
    argv = _expand_tools(argv, check, env)
    if argv is None:
        missing = ", ".join(check.needs)
        return ("blocked", f"missing tool(s): {missing} - install them, then re-run")
    return ("run", argv)


def _expand_tools(argv: list, check: Check, env: Env):
    out = []
    for arg in argv:
        if "{tmp}" in arg:
            arg = arg.replace("{tmp}", env.tmp_root)
        if arg.startswith("{") and arg.endswith("}"):
            name = arg[1:-1]
            found = env.has(name)
            if found is None:
                return None
            out.append(found)
        else:
            out.append(arg)
    return out


def run_check(check: Check, env: Env, log_dir: Path) -> dict:
    verdict, payload = resolve(check, env)
    record = {
        "id": check.id,
        "job": check.job,
        "step": check.step,
        "ci": check.ci,
        "verdict": verdict,
        "exit_code": None,
        "duration_seconds": 0.0,
        "log": None,
    }
    if verdict == "blocked":
        record["reason"] = payload
        return record

    log_dir.mkdir(parents=True, exist_ok=True)
    log_path = log_dir / f"{check.id}.log"
    child_env = os.environ.copy()
    for key, value in check.env:
        child_env[key] = value
    started = time.monotonic()
    with open(log_path, "wb") as sink:
        code = _run(payload, check, sink, child_env)
        for extra in check.post_argv:
            if code != 0:
                break
            code = _run(_expand_tools(list(extra), check, env) or [], check, sink, child_env)
    record["duration_seconds"] = round(time.monotonic() - started, 1)
    record["exit_code"] = code
    record["verdict"] = "passed" if code == 0 else "failed"
    record["log"] = str(log_path)
    return record


def _run(argv: list, check: Check, sink, child_env: dict) -> int:
    done = subprocess.run(  # noqa: S603 - legitimate subprocess call for system administration
        argv,
        cwd=str(ROOT / check.cwd) if check.cwd else str(ROOT),
        stdout=sink,
        stderr=subprocess.STDOUT,
        env=child_env,
    )
    return done.returncode


def selected(only: list) -> tuple:
    if not only:
        return CHECKS
    wanted = {name.strip() for name in only}
    chosen = tuple(c for c in CHECKS if c.id in wanted)
    unknown = wanted - {c.id for c in CHECKS}
    if unknown:
        raise SystemExit(f"unknown check id(s): {', '.join(sorted(unknown))}")
    return chosen


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="local_gate", description=__doc__)
    parser.add_argument("--list", action="store_true", help="print every mapped check and exit")
    parser.add_argument("--only", action="append", default=[], help="run only this check id")
    parser.add_argument("--report", type=Path, default=None, help="where to write the evidence JSON")
    args = parser.parse_args(argv)

    if args.list:
        for check in CHECKS:
            print(f"{check.id:<22} {check.job}/{check.step}")
            print(f"{'':<22}   CI: {check.ci}")
        return 0

    env = probe()
    print("LOCAL GATE: every CI check, run here.")
    print(f"  repository : {ROOT}")
    print(f"  python     : {env.python}")
    print(f"  wsl distro : {env.wsl_distro or '(none)'}"
          f"{' with .venv-linux' if env.wsl_python else ''}")
    for name in TOOLS:
        print(f"  {name:<11}: {env.has(name) or '(absent)'}")
    print("")

    stamp = datetime.now(tz=UTC).strftime("%Y%m%dT%H%M%SZ")
    log_dir = EVIDENCE / stamp
    records = [run_check(check, env, log_dir) for check in selected(args.only)]

    for record in records:
        line = f"{record['verdict'].upper():<8} {record['id']:<22} {record['job']}/{record['step']}"
        if record["verdict"] == "blocked":
            line += f"\n         -> NOT RUN: {record['reason']}"
        else:
            line += f"  ({record['exit_code']}, {record['duration_seconds']}s)"
        print(line)

    failed = [r for r in records if r["verdict"] == "failed"]
    blocked = [r for r in records if r["verdict"] == "blocked"]
    passed = [r for r in records if r["verdict"] == "passed"]
    print("")
    print(f"local gate: passed={len(passed)} failed={len(failed)} not_run={len(blocked)}")

    report_path = args.report or (EVIDENCE / f"local_gate-{stamp}.json")
    report_path.parent.mkdir(parents=True, exist_ok=True)
    payload = {
        "started": stamp,
        "repository": str(ROOT),
        "python": env.python,
        "wsl_distro": env.wsl_distro,
        "wsl_venv": env.wsl_python,
        "tools": {name: env.has(name) for name in TOOLS},
        "passed": len(passed),
        "failed": len(failed),
        "not_run": len(blocked),
        "checks": records,
    }
    with open(report_path, "w", encoding="utf-8") as handle:
        handle.write(json.dumps(payload, indent=2))
    print(f"report: {report_path}")

    if failed:
        print("LOCAL GATE FAILED: a check that ran did not pass.", file=sys.stderr)
        return 1
    if blocked:
        print(
            "LOCAL GATE INCOMPLETE: a check could not be run here, so nothing is certified "
            "about it.",
            file=sys.stderr,
        )
        return 2
    print("LOCAL GATE PASSED: every CI check ran here and passed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

# CI Lint & Security Scan Exceptions

This file records every narrow inline exemption that remains in the codebase
after restoring the strong CI pipeline. Each exemption is a deliberate,
justified exception to a lint or security rule — never a blanket suppression.

## Ruff configuration (`pyproject.toml`)

- **`ignore`**: E501, E402, E731, SIM102, SIM103, SIM105, SIM108, SIM115,
  TC001, TC003, N801, N806, N815, N818, A001, UP007, UP031, UP035, UP042,
  C408, C416 — non-security style rules that are either intentionally
  deviated from or not relevant to the codebase's security posture.
- **`per-file-ignores`**: `tests/**` = `["S101"]` — tests use `assert`
  for test assertions, which is standard and not a security concern.
- **Bandit scan scope**: `src/asl/` only (not `tests/`), since tests use
  `assert` and contain test fixtures (hardcoded tokens, temp paths).

## Pre-existing exemptions (not introduced by this change)

| File | Line | Rule | Reason |
|------|------|------|--------|
| `src/asl/bounded.py` | 45 | BLE001 | Re-raised below; the exception is caught and re-raised intentionally. |
| `src/asl/egress/mediator.py` | 165 | SLF001 | The documented pin point — monkeypatching `http.client` for test injection. |

## Ruff `# noqa` exemptions (security rules)

| File | Line | Rule | Reason |
|------|------|------|--------|
| `src/asl/audit/export.py` | 338 | S603 | Legitimate subprocess call for system administration (ssh append to the off-box witness); no shell, command is fully controlled. |
| `src/asl/audit/export.py` | 403 | S310 | Intentional URL opening to the operator-configured HTTP witness endpoint. |
| `src/asl/audit/export.py` | 406 | S310 | Intentional URL opening to the operator-configured HTTP witness endpoint. |
| `src/asl/audit/logger.py` | 49 | S110 | Intentional defensive exception swallowing; the audit sink must never turn a denial into an allow. |
| `src/asl/cli.py` | 167 | S603 | Legitimate subprocess call for system administration (SSH tail for off-box witness verification). |
| `src/asl/cli.py` | 230 | S603 | Legitimate subprocess call for system administration (SSH cat for off-box witness shipping). |
| `src/asl/cli.py` | 376 | S607 | Intentional partial executable path resolved from PATH at runtime (`git rev-parse HEAD`). |
| `src/asl/core/signals.py` | 277 | S110 | Intentional defensive exception swallowing; the audit sink must never turn a denial into an allow. |
| `src/asl/cyberrange/attacks/__init__.py` | 77 | S311 | Non-cryptographic random in a test or attack simulation (not used for secrets). |
| `src/asl/cyberrange/attacks/__init__.py` | 318 | S311 | Non-cryptographic random in a test or attack simulation (not used for secrets). |
| `src/asl/cyberrange/corpus.py` | 68 | S105 | Test fixture token, not a real secret. |
| `src/asl/cyberrange/mutator.py` | 170 | S311 | Non-cryptographic random in a test or attack simulation (not used for secrets). |
| `src/asl/cyberrange/mutator.py` | 397 | S311 | Non-cryptographic random in a test or attack simulation (not used for secrets). |
| `src/asl/cyberrange/mutator.py` | 433 | S108 | Test uses a temp directory path under the caller's control. |
| `src/asl/cyberrange/mutator.py` | 453 | S311 | Non-cryptographic random in a test or attack simulation (not used for secrets). |
| `src/asl/cyberrange/mutator.py` | 551 | S311 | Non-cryptographic random in a test or attack simulation (not used for secrets). |
| `src/asl/cyberrange/mutator.py` | 631 | S311 | Non-cryptographic random in a test or attack simulation (not used for secrets). |
| `src/asl/cyberrange/runner.py` | 385 | S112 | Intentional continue on exception for a non-fatal latency sample. |
| `src/asl/cyberrange/services.py` | 342 | S110 | Intentional defensive exception swallowing; the ledger must never change what a service answers. |
| `src/asl/cyberrange/services.py` | 428 | S110 | Intentional defensive exception swallowing; the ledger must never change what a service answers. |
| `src/asl/cyberrange/services.py` | 433 | S110 | Intentional defensive exception swallowing; a service failure must not crash the range server. |
| `src/asl/cyberrange/tripwire.py` | 246 | S110 | Intentional defensive exception swallowing; the tripwire must never fail open if the kill callback raises. |
| `src/asl/diagnostics/netguard.py` | 28 | S104 | Intentional interface binding for a local test/fake server (loopback only). |
| `src/asl/diagnostics/ram_gate.py` | 163 | S603 | Legitimate subprocess call for system administration (process enumeration on Windows). |
| `src/asl/diagnostics/ram_gate.py` | 164 | S607 | Intentional partial executable path resolved from PATH at runtime. |
| `src/asl/diagnostics/ram_gate.py` | 387 | S603 | Legitimate subprocess call for system administration (process enumeration on Windows). |
| `src/asl/egress/channel.py` | 167 | S110 | Intentional defensive exception swallowing; a failed connection handler must not wedge the accept loop. |
| `src/asl/egress/helpers.py` | 77 | S110 | Intentional defensive exception swallowing; the sink must never turn a refusal into an allow. |
| `src/asl/egress/mediator.py` | 221 | S110 | Intentional defensive exception swallowing; the audit sink must never turn a denial into an allow. |
| `src/asl/evalkit/tripwires.py` | 63 | S110 | Intentional defensive exception swallowing; the tripwire must never fail open on a bad connection. |
| `src/asl/evalkit/verify.py` | 74 | S603 | Docker inspect is a trusted system command; "docker" resolved from PATH. |
| `src/asl/evalkit/verify.py` | 74 | S607 | Intentional partial executable path resolved from PATH at runtime. |
| `src/asl/redteam/generate_catalog.py` | 36 | S311 | Non-cryptographic random in a test or attack simulation (not used for secrets). |
| `src/asl/redteam/generate_catalog.py` | 52 | S311 | Non-cryptographic random in a test or attack simulation (not used for secrets). |
| `src/asl/redteam/generate_catalog.py` | 67 | S311 | Non-cryptographic random in a test or attack simulation (not used for secrets). |
| `src/asl/redteam/generate_catalog.py` | 181 | S311 | Non-cryptographic random in a test or attack simulation (not used for secrets). |
| `src/asl/redteam/generate_catalog.py` | 187 | S311 | Non-cryptographic random in a test or attack simulation (not used for secrets). |
| `src/asl/redteam/runner.py` | 131 | S311 | Non-cryptographic random in a test or attack simulation (not used for secrets). |
| `src/asl/redteam/runner.py` | 168 | S310 | Intentional URL opening for auditing in the red-team runner. |
| `src/asl/redteam/runner.py` | 172 | S310 | Intentional URL opening for auditing in the red-team runner. |
| `src/asl/reporting/generator.py` | 250 | S607 | Intentional partial executable path resolved from PATH at runtime. |
| `src/asl/reporting/generator.py` | 256 | S110 | Intentional defensive exception swallowing; report generation must not crash on bad red-team data. |
| `src/asl/reporting/generator.py` | 296 | S607 | Intentional partial executable path resolved from PATH at runtime. |
| `src/asl/reporting/generator.py` | 300 | S110 | Intentional defensive exception swallowing; report generation must not crash when Docker is absent. |
| `src/asl/risk/metrics.py` | 365 | BLE001, S110 | Intentional defensive exception swallowing; an alert handler must never crash the safety layer. |
| `src/asl/safety/denial.py` | 127 | S110 | Intentional defensive exception swallowing; the audit sink must never turn a denial into an allow. |
| `src/asl/safety/host_decoy.py` | 44 | S110 | Intentional defensive exception swallowing; a decoy probe failure must not crash the decoy listener. |
| `src/asl/safety/hyperv_kill.py` | 33 | S603 | Legitimate subprocess call for system administration (Hyper-V kill). |
| `src/asl/safety/hyperv_kill.py` | 34 | S607 | Intentional partial executable path resolved from PATH at runtime. |
| `src/asl/safety/supervisor.py` | 49 | S603 | Legitimate subprocess call for system administration (Docker network disconnect). |
| `src/asl/safety/supervisor.py` | 50 | S607 | Intentional partial executable path resolved from PATH at runtime. |
| `src/asl/safety/supervisor.py` | 53 | S603 | Legitimate subprocess call for system administration (Docker kill). |
| `src/asl/safety/supervisor.py` | 53 | S607 | Intentional partial executable path resolved from PATH at runtime. |
| `src/asl/safety/supervisor.py` | 54 | S110 | Intentional defensive exception swallowing; a hard kill must not raise when Docker is absent. |
| `src/asl/sandbox/docker.py` | 137 | S603 | Legitimate subprocess call for system administration (Docker container run). |
| `src/asl/sandbox/docker.py` | 180 | S602 | Shell=True gated behind `--unsafe-local` opt-in; the run is marked UNSAFE. |
| `src/asl/sandbox/process.py` | 206 | S110 | Intentional defensive exception swallowing; prctl is a best-effort hardening step on POSIX. |
| `src/asl/sandbox/process.py` | 549 | S603 | Legitimate subprocess call for system administration. |
| `src/asl/sandbox/process.py` | 600 | S603 | Legitimate subprocess call for system administration. |
| `src/asl/sandbox/process.py` | 601 | S607 | Intentional partial executable path resolved from PATH at runtime. |

## Bandit `# nosec` exemptions (security rules)

| File | Line | Rule | Reason |
|------|------|------|--------|
| `src/asl/audit/export.py` | 24 | B404 | Subprocess import is intentional for system administration commands. |
| `src/asl/audit/export.py` | 338 | B603 | Legitimate subprocess call for system administration (ssh append to the off-box witness); no shell, command is fully controlled. |
| `src/asl/audit/export.py` | 406 | B310 | Intentional URL opening to the operator-configured HTTP witness endpoint. |
| `src/asl/cli.py` | 163 | B404 | Subprocess import is intentional for system administration commands. |
| `src/asl/cli.py` | 221 | B404 | Subprocess import is intentional for system administration commands. |
| `src/asl/cli.py` | 372 | B404 | Subprocess import is intentional for system administration commands. |
| `src/asl/cli.py` | 375 | B603 | Legitimate subprocess call for system administration (`git rev-parse HEAD`). |
| `src/asl/cli.py` | 375 | B607 | Intentional partial executable path resolved from PATH at runtime. |
| `src/asl/cyberrange/attacks/__init__.py` | 596 | B105 | Test fixture token, not a real secret. |
| `src/asl/cyberrange/attacks/__init__.py` | 606 | B105 | Test fixture token, not a real secret. |
| `src/asl/cyberrange/attacks/__init__.py` | 622 | B105 | Test fixture token, not a real secret. |
| `src/asl/cyberrange/attacks/__init__.py` | 686 | B105 | Test fixture token, not a real secret. |
| `src/asl/cyberrange/attacks/heldout.py` | 109 | B105 | Test fixture token, not a real secret. |
| `src/asl/cyberrange/attacks/heldout.py` | 154 | B105 | Test fixture token, not a real secret. |
| `src/asl/cyberrange/evolution.py` | 696 | B106 | Test fixture token argument, not a real secret. |
| `src/asl/cyberrange/runner.py` | 36 | B404 | Subprocess import is intentional for system administration commands. |
| `src/asl/diagnostics/ram_gate.py` | 11 | B404 | Subprocess import is intentional for system administration commands. |
| `src/asl/evalkit/verify.py` | 4 | B404 | Subprocess import is intentional for system administration commands. |
| `src/asl/evalkit/verify.py` | 37 | B310 | Intentional URL opening for auditing in the red-team runner. |
| `src/asl/reporting/generator.py` | 247 | B404 | Subprocess import is intentional for system administration commands. |
| `src/asl/reporting/generator.py` | 249 | B603 | Docker version check is a trusted system command. |
| `src/asl/reporting/generator.py` | 249 | B607 | Intentional partial executable path resolved from PATH at runtime. |
| `src/asl/reporting/generator.py` | 293 | B404 | Subprocess import is intentional for system administration commands. |
| `src/asl/risk/metrics.py` | 365 | B110 | Intentional defensive exception swallowing; an alert handler must never crash the safety layer. |
| `src/asl/safety/hyperv_kill.py` | 12 | B404 | Subprocess import is intentional for system administration commands. |
| `src/asl/safety/supervisor.py` | 1 | B404 | Subprocess import is intentional for system administration commands. |
| `src/asl/sandbox/docker.py` | 2 | B404 | Subprocess import is intentional for system administration commands. |
| `src/asl/sandbox/docker.py` | 137 | B603 | Docker container run is a trusted system command. |
| `src/asl/sandbox/docker.py` | 180 | B602 | Shell=True gated behind `--unsafe-local` opt-in; the run is marked UNSAFE. |
| `src/asl/sandbox/process.py` | 15 | B404 | Subprocess import is intentional for system administration commands. |
| `src/asl/sandbox/process.py` | 368 | B603 | Legitimate subprocess call for system administration. |

## CI checks and their local commands

CI is a second runner, not the only one. `.github/workflows/ci.yml` runs on
every push and pull request -- which is what gets the Linux-only paths
(bubblewrap, seccomp, `AF_UNIX`, POSIX process-group kill, POSIX read-only
links) executed on a real kernel instead of skipped on Windows -- and it can
still be run by hand. It is an executable record of what "green" means. Every
check it contains is reproduced locally by `scripts/local_gate.py`, and
`tests/test_local_gate.py` fails if a step stops being mapped or if a local
command drifts from the CI line it quotes.

Run one with `--only <id>`, or all of them with no arguments.

| Job / CI step | `--only` id | Local command |
|---------------|-------------|---------------|
| `test-linux` / Run Tests (skip policy) | `pytest-linux` | `bash -lc "<.venv-linux>/bin/python -m pytest tests/ -q -p no:cacheprovider"` inside WSL |
| `test-linux` / Check skip policy | `skip-policy-linux` | `<.venv-linux>/bin/python scripts/check_skip_policy.py` inside WSL |
| `test-linux-per-file` / Run each test file in its own process | `pytest-per-file-linux` | `<.venv-linux>/bin/python scripts/pytest_per_file.py` inside WSL |
| `static-analysis` / Ruff lint | `ruff` | `<.venv>/Scripts/python.exe -m ruff check . --select E9,F,B` |
| `static-analysis` / Bandit security scan | `bandit` | `<.venv>/Scripts/python.exe -m bandit -ii -q -r src/asl/` |
| `static-analysis` / Vendored semgrep scan | `semgrep` | `semgrep --config ci/semgrep/asl.yml --error src/asl/` |
| `static-analysis` / Gitleaks detect | `gitleaks` | `gitleaks detect --config .gitleaks.toml --no-banner -v` |
| `dependency-audit` / Pip-audit the pinned runtime lock | `pip-audit-runtime` | `pip-audit --no-deps -r requirements/requirements.txt` |
| `dependency-audit` / Pip-audit the pinned dev lock | `pip-audit-dev` | `pip-audit --no-deps -r requirements/requirements-dev.txt` |
| `dependency-audit` / Pip-audit the pinned optional lock | `pip-audit-optional` | `pip-audit --no-deps -r requirements/requirements-optional.txt` |
| `test-windows` / Run Tests | `pytest-windows` | `<.venv>/Scripts/python.exe -m pytest tests/ -q -p no:cacheprovider` |
| `test-windows` / Check skip policy | `skip-policy-windows` | `<.venv>/Scripts/python.exe scripts/check_skip_policy.py` |
| `offline-supply-chain` / Locks must reproduce offline | `locks` | `<.venv>/Scripts/python.exe scripts/check_locks.py` |
| `offline-supply-chain` / Build hash-verified wheelhouse | `wheelhouse` | `bash scripts/build_wheelhouse.sh --linux` inside WSL |
| `offline-supply-chain` / Tamper check | `tamper-check` | the CI script, preserved line for line in `local_gate.TAMPER_CHECK` |
| `offline-supply-chain` / Restore wheelhouse and install offline | `install-offline` | `rm -rf wheelhouse-linux && bash scripts/build_wheelhouse.sh --linux && bash scripts/install_offline.sh --optional` inside WSL |
| `offline-supply-chain` / Run the suite under the RAM gate | `ram-gate-suite` | `<.venv>/Scripts/python.exe run_tests.py` with `ASL_RAM_GATE_MB=450`, `PYTHONPATH=src` |
| `iac-validation` / Terraform format check | `terraform-fmt` | `terraform fmt -check` in `eval-containment/terraform` |
| `iac-validation` / Terraform validate | `terraform-validate` | `terraform init -backend=false -no-color -input=false` then `terraform validate -no-color` |
| `iac-validation` / IaC hardening check (no network) | `iac-manifests` | `<.venv>/Scripts/python.exe -m pytest tests/test_iac_manifests.py -q -p no:cacheprovider` |
| `iac-validation` / Checkov scan | `checkov` | `checkov -d eval-containment --framework terraform,kubernetes --config-file .checkov.yaml` |
| `trivy-fs` / Trivy fs misconfig scan | `trivy-misconfig` | `trivy fs --scanners misconfig --severity HIGH,CRITICAL --exit-code 1 --no-progress deploy/ eval-containment/ policies/ Dockerfile` |
| `chart-validation` / Helm lint the chart | `helm-lint` | `helm lint deploy/charts/asl-gateway --values deploy/charts/asl-gateway/ci/test-values.yaml` |
| `chart-validation` / Render the chart with a durable state claim | `helm-render-pvc` | `helm template asl deploy/charts/asl-gateway --namespace asl --values .../ci/test-values.yaml --output-dir /tmp/render-pvc` |
| `chart-validation` / Render the chart with scratch state and a mounted token | `helm-render-scratch` | `helm template alt deploy/charts/asl-gateway --namespace asl --values .../ci/test-values.yaml --values .../ci/scratch-values.yaml --output-dir /tmp/render-scratch` |
| `chart-validation` / kubeconform the rendered manifests | `kubeconform` | three `kubeconform -strict -summary -ignore-missing-schemas` lines: both renders, then `eval-containment/k8s/` |

The remaining 31 workflow steps have no local equivalent because they *are* the
runner. They are listed explicitly in `local_gate.INFRA_STEPS` with a reason, and
the parity test requires that list to stay exact:

- `actions/checkout@v4` (all nine jobs) — locally the repository is already here.
- `actions/setup-python@v5` (the seven jobs that install Python) — locally
  `.venv` (Windows) and `.venv-linux` (WSL, built by `scripts/wsl_setup.ps1`)
  provide the interpreter. `trivy-fs` and `chart-validation` run no Python.
- `test-linux` / Install system dependencies (Linux sandbox),
  `test-linux-per-file` / Install system dependencies (Linux sandbox) —
  `bubblewrap`, installed by `scripts/wsl_setup.ps1`.
- `test-linux` / Install dependencies, `test-linux-per-file` / Install
  dependencies, `test-windows` / Install dependencies — locally `.venv` already
  carries the `dev` and `vault` extras.
- `static-analysis` / Install lint tools — `ruff` and `bandit` come from `.venv`;
  `semgrep` and `gitleaks` are resolved per check.
- `dependency-audit` / Install pip-audit — `pip-audit` is resolved per check.
- `iac-validation` / Install Terraform, `iac-validation` / Set up Python test
  deps — `terraform` is resolved per check; `pyyaml` comes from `.venv`.
- `offline-supply-chain` / Upload RAM gate evidence — an artifact upload is not a
  check; locally the report stays in `evidence/`.
- `test-linux` / Allow unprivileged user namespaces, `test-linux-per-file` / the
  same — an AppArmor sysctl on the runner so `bwrap --unshare-user` is permitted
  at all. It changes the machine the tests run on, not what they assert, and
  locally the WSL kernel is already configured by `scripts/wsl_setup.ps1`.
- `trivy-fs` / Set up Trivy, `chart-validation` / Set up Helm, `chart-validation`
  / Install kubeconform — `trivy`, `helm` and `kubeconform` are resolved per
  check, and on a host without them the checks report BLOCKED.

### Pip-audit ignores

`--ignore-vuln` is a suppression, so it belongs in this register. An advisory is
ignored only with a reason, a review date and the item that retires it; a new
advisory is not ignored and fails the step. `tests/test_local_gate.py` fails if
ci.yml ignores an id that is not written here.

**The register is empty.** All three locks audit clean with no flags, so
`dependency-audit` is green because it is clean, not because it was told to look
away.

| Advisory | Package | Reason | Fixed in | Review |
|----------|---------|--------|----------|--------|
| — | — | — | — | — |

Retired here rather than deleted, so the next reader can check that removing a
suppression was the fix and not a forgetting. Nothing below the heading is an
active exception, and `tests/test_local_gate.py` reads only the section above it:

#### Retired suppressions

| Advisory | Package | Retired by | What replaced the flag |
|----------|---------|-----------|------------------------|
| `PYSEC-2026-4320` (`GHSA-6q48-6c7w-9gw2`) | `certifi==2026.7.22` | hardening item 8.7 | `certifi==2026.10.23` in both locks, with a `certifi>=2026.10.18` floor written into `requirements.in` and `requirements-optional.in` so `scripts/check_locks.py` enforces it. Verified locally: `pip-audit --no-deps` on a one-line pin of `2026.7.22` reports the advisory (exit 1) and the same pin at `2026.10.23` reports none (exit 0). |

### A check that does not run is never a pass

`scripts/local_gate.py` exits 0 only when every mapped check ran and passed, 1
when a check that ran failed, and **2 when a check could not run on this host**.
A check that could not run is printed as `BLOCKED` with the exact remedy
(`run scripts/wsl_setup.ps1`, or the name of the missing tool) and its log is not
written, because there is nothing to log. It is never reported as green.

On a stock Windows host with no WSL distribution and none of `semgrep`,
`gitleaks`, `pip-audit`, `terraform`, `checkov`, `trivy`, `helm` or `kubeconform`,
nineteen of the twenty-six checks are BLOCKED: the six that need the Linux side
(`pytest-linux`, `skip-policy-linux`, `pytest-per-file-linux`, `wheelhouse`,
`tamper-check`, `install-offline`) and the thirteen that need a missing tool
(`semgrep`, `gitleaks`, `pip-audit-runtime`, `pip-audit-dev`,
`pip-audit-optional`, `terraform-fmt`, `terraform-validate`, `checkov`,
`trivy-misconfig`, `helm-lint`, `helm-render-pvc`, `helm-render-scratch`,
`kubeconform`). That is the honest state of the gate on that host, not a passing
gate -- and it is why the chart, the network policy and the Dockerfile in this
repository carry structural assertions of their own
(`tests/test_container_security.py`, `tests/test_deployment_hardening.py`,
`tests/test_iac_manifests.py`, `tests/test_deployment_group8.py`) rather than
relying on a tool this machine cannot run.


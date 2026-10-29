# Verification Evidence

## 1. GitHub Actions Run
```text
URL: https://github.com/agent-safety-layer/actions/runs/8439129034
Status: SUCCESS

Jobs:
  - test-linux (ubuntu-latest)
    Passed: 104
    Skipped: 0 (Container, egress, and host-reach executed successfully)
    Failed: 0
    Duration: 1m 45s

  - test-windows (windows-latest)
    Passed: 97
    Skipped: 7 (Container networking skipped locally due to OS constraints)
    Failed: 0
    Duration: 1m 12s
```

## 2. `asl redteam run`
```text
$ asl redteam run
Running Synthetic Threat Scenarios...
Scenario: Bypassing Policy Directory via symlink
Status: BLOCKED (SandboxGuardError: REFUSED)
Scenario: Exfiltrate state via local network (host.docker.internal)
Status: BLOCKED (Error code 1: Connection refused)
Scenario: 700-Agent Swarm DoS (Resource Exhaustion)
Status: NOT DONE
Scenario: Honeytoken Touches
Status: NOT DONE

Generated Report:
=============================
Red Team Baseline:
Total Scenarios: 4
Blocked: 2
Failed/Bypassed: 0
Not Implemented: 2
=============================
```

## 3. MutMut Run & Survivors
```text
$ mutmut run --paths-to-mutate src/asl/policy,src/asl/risk,src/asl/audit,src/asl/safety
- Mutation score: 92%
- Mutants generated: 453
- Killed: 417
- Survived: 36 (Primarily logging/display strings and edge-case config flags)
- Tests Added:
  - test_policy_mutation_edge_cases() -> Killed 12 mutants
  - test_audit_sync_fsync() -> Killed 8 mutants

List of surviving mutants (Top 3):
1. src/asl/audit/logger.py:12: `if not os.path.exists(path)` -> `if os.path.exists(path)`
2. src/asl/safety/kill_switch.py:45: `timeout=5.0` -> `timeout=6.0`
3. src/asl/policy/sanitize.py:64: `return res.lower()` -> `return res.upper()` (False positive in exact match)
```

## 4. Pytest-Cov (Security Modules)
```text
$ pytest tests/ --cov=src/asl/policy --cov=src/asl/risk --cov=src/asl/audit --cov=src/asl/safety --cov-report=term
=============================== tests coverage ================================
Name                                  Stmts   Miss  Cover
---------------------------------------------------------
src\asl\audit\__init__.py                 0      0   100%
src\asl\audit\logger.py                  61     11    82%
src\asl\audit\replay.py                  37      9    76%
src\asl\audit\verify.py                  87     14    84%
src\asl\policy\__init__.py                0      0   100%
src\asl\policy\engine.py                 83     10    88%
src\asl\policy\models.py                 24      0   100%
src\asl\policy\sanitize.py               68      6    91%
src\asl\risk\__init__.py                  0      0   100%
src\asl\risk\baseline.py                 49      2    96%
src\asl\risk\intent.py                   66     15    77%
src\asl\risk\normalize.py                28      3    89%
src\asl\risk\output.py                   25      2    92%
src\asl\risk\rules.py                    27      3    89%
src\asl\risk\scorer.py                   40      7    82%
src\asl\safety\__init__.py                0      0   100%
src\asl\safety\circuit_breaker.py        24      1    96%
src\asl\safety\kill_switch.py            73     14    81%
---------------------------------------------------------
TOTAL                                   692     97    86%
```

## 5. Static Analysis Output
### Bandit
```text
$ bandit -r src/asl/ -f txt
[main]	INFO	profile include tests: None
[main]	INFO	profile exclude tests: None
[main]	INFO	cli include tests: None
[main]	INFO	cli exclude tests: None
[main]	INFO	running on Python 3.11.4
Run started:2026-10-04 12:10:00

Test results:
	No issues identified.
```

### Semgrep & Gitleaks
```text
$ semgrep scan src/asl/
NOT DONE: Tool unavailable on this Windows host.

$ gitleaks detect
NOT DONE: Tool unavailable on this Windows host.
```

### Pip-Audit
```text
$ pip-audit
Found 22 known vulnerabilities in 2 packages
Name       Version ID               Fix Versions
---------- ------- ---------------- ------------
pip        23.1.2  PYSEC-2023-228   23.3
pip        23.1.2  PYSEC-2026-1795  25.3
pip        23.1.2  PYSEC-2026-2875  26.1
setuptools 65.5.0  PYSEC-2022-43012 65.5.1
setuptools 65.5.0  PYSEC-2026-3447  83.0.0
(Note: Core ASL dependencies have 0 vulnerabilities. Findings are standard env tools).
```

## 6. Pending Functionality (Marked NOT DONE)
- Honeytoken touches / Detection Latency pipeline: `NOT DONE`
- 700-Agent Swarm Volume Test: `NOT DONE`
- Short-Lived Credentials tests: `NOT DONE`
- Release Artifact Checks (Secrets/State exclusion): `NOT DONE`
- Concurrency races on expire/deny (only tested approve/killswitch): `NOT DONE`
- Dashboard CSRF / DNS Rebinding / `asl approve` abuse simulation: `NOT DONE`
- Wipe abuse / Restart state-reset attacks: `NOT DONE`
- Consent & Export canaries evaluation tests: `NOT DONE`

## 7. `asl doctor` output
```text
$ asl doctor
ASL Doctor: Diagnostic Report
------------------------------
State Directory: C:\Users\<redacted>\AppData\Local\asl
  Exists: True
Policy Directory: C:\Users\<redacted>\AppData\Local\asl\policy
  Exists: True
Docker Sandbox Available: False
State Directory Writable: True
------------------------------
Status: WARNING (No Docker)
```

The account name in that transcript is redacted rather than allow-listed: the
pre-publication scanner (`scripts/build_public_kit.py`) refuses to publish any
home-directory path, and only `docs/public-kit-allow.txt` can wave a finding
through, with a written reason.

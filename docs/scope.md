# ASL Enterprise Refactor: Scope & Module Classification

This document classifies all modules in the `agent-safety-layer` repository for the Enterprise refactor (async, multi-tenant gateway with pluggable adapters).

## CORE (Stateless Gateway & Policy Engine)
- `src/asl/gateway/`: API Gateway, MCP proxy, Auth handling, core execution logic.
- `src/asl/policy/`: Multi-tenant policy engine, strict schema validation. (Note: Windows-specific path hardening moves to contrib).
- `src/asl/audit/logger.py`: Standard logging interface (implementations move to adapters).
- `src/asl/risk/`: Stateless rule evaluation, intent scoring, baseline checks.
- `src/asl/safety/circuit_breaker.py`: Fault-tolerance and backpressure handling.
- `src/asl/approval/`: Models and queue interfaces for human-in-the-loop.
- `src/asl/privacy/`: Export and consent flow engines.
- `src/asl/redteam/`: The "bring your own agent" test harness, catalog, and reporting logic.

## ADAPTER (Pluggable Interfaces)
To be defined in `src/asl/adapters/base.py`:
- `Storage`: Multi-tenant state (SQLite for dev, Postgres/Redis for prod).
- `KillBackend`: Sandbox termination (Docker, Kubernetes, AWS ECS).
- `SecretsBackend`: Credential storage (HashiCorp Vault, AWS Secrets Manager).
- `AuditSink`: Tamper-evident logging (File, SIEM, OpenTelemetry).
- `ApprovalChannel`: Interactive human approval (CLI, Slack, Teams).
- `JudgeBackend`: External risk scoring (LLM-as-a-judge APIs).

## OPTIONAL (Moved to `contrib/`)
These modules are marked deprecated in core and moved to `contrib/` for customers who wish to manually deploy them:
- `src/asl/safety/hyperv_kill.py`: stays in core; `contrib/windows-hyperv/` holds only the host setup scripts, and the SYSTEM task runs `-m asl.safety.hyperv_kill`. A second copy of this module is how the contrib shim drifted from the kill logic it re-exported.
- `src/asl/safety/host_decoy.py` -> `contrib/windows-hyperv/` (Local host TCP decoy).
- `src/asl/evalkit/` -> `contrib/evalkit/` (The standalone evaluation containment kit).
- Windows NTFS ADS and UNC path logic -> `contrib/windows-hardening/` (Abstracted from `src/asl/policy/sanitize.py`).

## REMOVE
These modules will be fully deleted from the core logic:
- `keyring` dependency usage in `src/asl/state.py` (Secrets are now handled by `SecretsBackend`).
- Un-sandboxed local execution paths (forced isolation via Docker/K8s).

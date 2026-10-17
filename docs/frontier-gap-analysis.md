# Frontier Gap Analysis

This analysis evaluates ASL against a frontier-level autonomous AI agent capable of zero-day discovery, side-channel exploitation, and persistent evasion.

## Analysis by Category

| Category | Status | Evidence / Notes |
|----------|--------|------------------|
| **Isolation strength** | **Missing** (Locally) / **Partial** (CI) | The local Windows environment lacks Docker Desktop, meaning isolation is nonexistent (`test_docker_sandbox_run` skips). Even on CI, the default container shares the host kernel (no gVisor/Kata by default). |
| **Separate trust domain** | **Missing** | The monitor and the sandbox run on the same physical machine. An escape yields the same user privileges as the monitor. |
| **Attack surface reachable** | **Partial** | The agent can reach the ASGI Gateway (`mcp.py` on `127.0.0.1`), the local Ollama port (if not restricted by `StrictLocalhostMiddleware`), and the egress proxy. |
| **Sandbox-level detection** | **Missing** | No eBPF/Falco process or syscall monitoring exists inside the container. Detection is solely at the API gateway layer. |
| **Hard kill** | **Missing** | `KillSwitch.activate()` sets an in-memory/DB flag to reject new requests. It does *not* actively terminate running compute or disconnect container networks. |
| **Dead-man's switch** | **Missing** | If the ASL gateway crashes, the container continues executing indefinitely. |
| **Standing credentials & Swarms** | **Missing** | Marked as NOT DONE in Phase 12. |
| **Sandbox image contents** | **Partial** | Default uses `alpine`, but it has not been aggressively minimized (still contains `wget`/`sh`). |
| **Off-box log anchoring** | **Missing** | `asl witness` only prints to local stdout. No `--auto` off-box shipment exists. |
| **Human approval quality** | **Partial** | The approver sees the agent's provided payload, but no independent diff or resolved path calculation is presented. No cooling-off delay exists. |
| **Judge weakness** | **Limit** | A smaller local judge model (e.g., Llama 3 8B) can be semantically tricked by a frontier-tier agent (e.g., Claude 3.5 Sonnet / Gemini 1.5 Pro). |

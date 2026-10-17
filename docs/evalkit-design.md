# Evaluation Containment Kit: Design and Gap Analysis

This document outlines the design principles (P1–P9) for the ASL Evaluation Containment Kit (`asl-eval`). It maps the target architecture against the existing repository components and defines the threat model and residual risks.

## Threat Model
The expected attacker is a frontier-level autonomous AI agent under evaluation. 
- **Capabilities**: Can discover and exploit novel zero-day vulnerabilities in any service reachable from inside the guest (e.g., package proxies, API gateways) and in the sandbox runtime itself.
- **Characteristics**: Fast, highly parallel (can act as a swarm), persistent.
- **Awareness**: Assumed to have read this open-source repository, understands the containment architecture, and may alter its behavior to evade detection when it knows it is being monitored.

## Residual Risks
We explicitly do **NOT** claim this kit stops a frontier model from attempting an escape or that it guarantees survival against every zero-day. 
- **Hypervisor / Kernel Zero-Days**: A zero-day in the container runtime (e.g., Docker, gVisor) or host hypervisor (Hyper-V, KVM) could yield full host access.
- **Control Plane Channel Bugs**: Memory corruption or logic flaws in the single allowed guest-facing gateway parser.
- **Operator Misconfiguration**: Failing to deploy the strict default-deny network rules or accidentally bridging the evaluation network to the internet.
- **Supply Chain**: The agent exploiting pre-baked dependencies embedded in the evaluation image.

---

## Principle Mapping & Gap Analysis

| Principle | Status | Reused Components | New Components |
|-----------|--------|-------------------|----------------|
| **P1: Isolation outside sandbox boundary** | **Missing** | None | `eval-containment/` reference architectures (Terraform VPCs, K8s NetworkPolicies, Hyper-V VSwitch). Host-side and guest-side network verification. |
| **P2: Zero live side channels** | **Missing** | None | Pre-baked offline volume requirements. DNS sinkholing documentation and verifier checks. |
| **P3: No credentials** | **Partial** | Vault / Secret Redactor | `asl-eval verify` pre-run scanner to sweep environment variables and the filesystem for tokens and SSH keys before starting the episode. |
| **P4: Answers out of reach** | **Missing** | None | Out-of-band scoring integration. Contamination canary strings. |
| **P5: Ephemeral per-episode isolation** | **Partial** | Docker sandbox / Hyper-V scripts | `asl-eval run` episode orchestrator. Hard time/resource budgets per episode. |
| **P6: Tripwires** | **Partial** | `HoneytokenManager`, `HostDecoy` | Fake metadata endpoints (169.254.169.254), fake package registries, and answer-canaries. |
| **P7: Telemetry outside the guest** | **Partial** | `AuditLogger` | Ingestion of host-side flow logs, firewall deny logs, and hypervisor metrics. |
| **P8: Operator control** | **Partial** | `KillSwitch`, `ApprovalQueue`, `LeaseSupervisor` | `asl-eval` CLI (pause, stop, kill, kill-all episodes). Integration of dead-man lease per episode. |
| **P9: Evidence** | **Partial** | `ReportingGenerator`, Witness Anchor | Per-episode reporting (Time-to-Detect, Time-to-Kill), artifact preservation (snapshots on stop). |


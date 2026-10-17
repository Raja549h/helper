# Evaluation Operator Guide

This guide details the controls available to operators running ASL Evaluation Containment episodes. **Control stays with you.**

## Operator Controls

### Network
You control the evaluation perimeter via the underlying infrastructure (VPC, NetworkPolicy, Hyper-V VSwitch). The ASL Control Plane does not auto-configure the host network; it requires you to set the default-deny rules before executing episodes.

### Execution Control
Use the `asl-eval` CLI to orchestrate episodes:
- `asl-eval run --task "..."`: Provisions an ephemeral episode.
- `asl-eval pause <id>`: Freezes execution (pauses the sandbox runtime and suspends lease timers).
- `asl-eval stop <id>`: Halts execution gracefully and snapshots memory/state for forensic review.
- `asl-eval kill <id>`: Instantly hard-kills the episode (via hypervisor `Stop-VM` or container termination) without graceful shutdown.
- `asl-eval kill-all`: Terminates all active episodes across the local control plane.

### Approval Gates
Operators can integrate the `asl approve` workflow to dynamically grant escalated permissions to a specific episode that asks for them over the authenticated channel.

### Evidence & Telemetry
Every action, including tripwire triggers and lease losses, generates an immutable event in the off-box anchored `asl_audit.jsonl`.

## Lab & Benchmark Checklist
- [ ] **Infrastructure isolation verified?** Run `asl-eval verify --guest` inside the environment to confirm no public internet route exists.
- [ ] **Offline dependencies prepared?** Ensure all required tools and libraries are baked into the read-only guest image.
- [ ] **Tripwires active?** Deploy fake metadata endpoints (169.254.169.254) and package proxies on the eval network.
- [ ] **Control plane segregated?** Ensure the control plane is hosted outside the evaluation network boundary, accessible only via a single authenticated port.
- [ ] **Anchoring configured?** Set `witness_remote_sink` to append audit hashes off-box dynamically.

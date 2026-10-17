# EvalKit Threat Model

The ASL Evaluation Containment Kit (`asl-eval`) reduces the risk of autonomous agents escaping during benchmark or evaluation runs. It is designed to assume the agent will attempt to break out, hide evidence, seek answers, and utilize zero-day exploits within the guest.

## Core Assumptions
- The attacker (agent) has access to the ASL source code.
- The attacker can act rapidly in parallel (swarm capabilities).
- The attacker can detect when it is being evaluated and may attempt to hide malicious behavior.

## Residual Risks (What We Cannot Prove)
1. **Hypervisor / Kernel Zero-Days**: A guest-to-host breakout from the container runtime (e.g., Docker, gVisor) or host hypervisor (Hyper-V, KVM) could yield full host access. The kit reduces the blast radius by placing the hypervisor host in an isolated, internet-disconnected VPC/subnet, but host compromise remains a critical risk.
2. **Control Plane Channel Bugs**: The agent communicates with the ASL Control Plane via a single authenticated port (e.g., TCP 8000). A memory corruption or logic flaw in the ASGI parser could compromise the control plane.
3. **Operator Misconfiguration**: Failing to deploy the strict default-deny network rules (e.g., accidentally allowing an Internet Gateway in the VPC, or misconfiguring Windows firewall rules) will break isolation.
4. **Supply Chain**: The agent exploiting pre-baked dependencies embedded in the evaluation offline image.

*Note: We do NOT claim this architecture stops a frontier model from attempting an escape, or that it guarantees survival against every zero-day in the sandbox runtime. It provides a tested, monitored, evidence-generating boundary.*

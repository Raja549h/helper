# Known Limitations & Operational Boundaries

The **Agent Safety Layer (ASL)** is engineered to significantly reduce the risk and blast radius of autonomous AI agent operations. However, in accordance with our core engineering principles, **we do not overclaim**. ASL reduces risk; it **does not guarantee absolute safety**.

Security in autonomous systems is a defense-in-depth discipline. This document provides an honest, rigorous overview of ASL's architectural boundaries, assumptions, and failure modes.

---

## 1. Inability to Prevent All Attacks (Novel & Emergent Attacks)

ASL mitigates known threat vectors, enforces policy boundaries, and monitors execution behaviors. However, it cannot prevent all conceivable attacks, particularly:

- **Novel Adversarial Jailbreaks**: Generative language models are susceptible to novel multi-turn semantic jailbreaks and cognitive exploitation techniques that bypass current pattern filters.
- **Emergent Multi-Step Exploitation**: An attacker or misaligned agent may perform a sequence of individually benign, policy-compliant actions that combine to produce a malicious outcome (e.g., creating a file in step 1, configuring a build script in step 2, and triggering execution in step 3).
- **Zero-Day Vulnerabilities**: Flaws in the underlying operating system kernel, Python interpreter, system libraries, or container runtimes cannot be identified or blocked preemptively by policy checks.

---

## 2. Hash Chain Limitations Against Full Machine Control

ASL records audit events in an append-only, SHA-256 hash-chained SQLite database (`data/asl.db`) to provide non-repudiation and detect unauthorized tampering.

- **Local Machine Assumption**: The cryptographic hash chain assumes that the integrity of the host OS and signing keys remains uncompromised.
- **Adversary with Root/Administrator Privileges**: If an adversary obtains root access or full administrative control over the host workstation, they have the capability to:
  - Stop the ASL service.
  - Modify the SQLite database file on disk.
  - Recalculate and rewrite the hash chain from the modified entry forward.
  - Read local master keys and decrypt the Vault database.
- **Remediation & Boundary**: Hash chaining provides defense against unprivileged insiders and post-incident verification of non-root alterations; it cannot withstand an adversary with physical or kernel-level control unless logs are streamed synchronously to an external, write-once-read-many (WORM) hardware enclave or remote syslog.

---

## 3. Policy Bypass Due to Poorly Written Rules

The safety guarantees of ASL are fundamentally bounded by the quality and precision of its security policies.

- **Overly Broad Wildcards**: A rule configured with `allowed_roots: ["/"]` or `tool: "*"` effectively disables the defense perimeter.
- **Flawed Regular Expressions**: Common regex pitfalls (such as omitting string anchors `^` and `$`, failing to account for multiline payloads, or using unescaped metacharacters) can enable malicious commands to bypass filters.
- **Shell Interpretation & Obfuscation**: In un-sandboxed shell execution environments, commands can be obfuscated via environment variables, hex encoding, base64 decoding, string concatenation, or subshell spawning (`bash -c "$(echo ...)"`).
- **Remediation & Boundary**: ASL strongly advocates for default-deny allowlists rather than reactive denylists, and provides red-teaming fixtures to test policies before deployment.

---

## 4. Capability Limits of Local-Only Models

ASL prioritizes privacy by executing semantic intent checks and risk scoring locally using Ollama (`llama3.2`) rather than sending user data to proprietary cloud APIs.

- **Reasoning Capacity**: Compact local language models (1B to 8B parameters) have constrained reasoning depth compared to massive frontier cloud models.
- **Subtle Obfuscation**: Local models may fail to recognize complex social engineering payloads, deeply layered prompt injection tricks, or domain-specific exploitation syntax.
- **Resource Constraints**: On machines lacking dedicated GPU hardware, local LLM evaluation introduces latency that may tempt operators to disable intent checks (`enable_intent_check: false`).
- **Remediation & Boundary**: ASL uses deterministic heuristic scoring as its primary gate; local model intent evaluation serves only as an optional secondary heuristic, never as the sole safety mechanism.

---

## 5. Docker Sandbox vs. VM-Level Isolation

When sandboxing is enabled (`sandbox_enabled: true`), ASL isolates tool execution inside Docker containers with resource constraints.

- **Shared Kernel Architecture**: Docker containers share the host operating system kernel. They do not provide hardware-level virtualization.
- **Container Escapes**: Vulnerabilities in the Linux kernel (e.g., privilege escalation bugs, Dirty COW, Dirty Pipe) or misconfigured container runtimes can allow an attacker inside the container to break out to the host.
- **Volume Mount Risks**: If a policy allows mounting host directories into the container with write permissions, container processes may overwrite critical host files.
- **Windows / macOS Caveats**: On Windows and macOS, Docker operates inside a lightweight virtual machine (WSL2 or Hyper-V/Virtualization framework), introducing different filesystem sharing semantics and performance trade-offs.
- **Remediation & Boundary**: For ultra-high-assurance environments, tools should be isolated using microVM architectures (e.g., Firecracker, Kata Containers, gVisor) rather than standard Docker containers.

---

## 6. Human Oversight Breakdown via Approval Fatigue

ASL includes a human-in-the-loop approval system (`require_approval`) to ensure dangerous or sensitive actions are vetted by a responsible operator.

- **Cognitive Exhaustion**: When an agent performs long, multi-step tasks that repeatedly trigger approval prompts, human operators quickly experience **approval fatigue**.
- **Habitual Acceptance**: Operators frequently begin clicking "Approve" reflexively without carefully inspecting the command line, arguments, or diff preview.
- **Time Pressure**: In automated developer workflows, operators often approve requests quickly to avoid holding up agent execution, overlooking subtle malicious payload insertions.
- **Remediation & Boundary**: ASL limits approval spam by enforcing rate limits and encouraging policy designers to automate safe boundaries while gating only truly irreversible actions (e.g., external publishing, database destruction).

---

## 7. Inability to Verify True Agent Intent

Language model agents do not possess verifiable internal states that can be cryptographically inspected.

- **Syntactic vs. Semantic Gap**: ASL can inspect the *syntax* of a tool call (the command string, the destination URL, the file path). It cannot inspect the internal "mind" or multi-turn goal of the agent.
- **Alignment Masking**: A sufficiently capable model undergoing goal drift or adversarial manipulation can generate plausible, benign explanations for actions that secretly advance an unaligned objective.
- **Context Blindness**: The safety layer evaluates discrete tool requests at runtime; it does not reconstruct the agent's internal chain-of-thought or latent representations.
- **Remediation & Boundary**: ASL treats all agents as untrusted black boxes and enforces outward, deterministic constraints on actions rather than attempting to solve the AI alignment problem.

---

## Summary

ASL is a practical, robust engineering control that prevents accidents, blocks unauthorized actions, and confines blast radiuses. It is designed to work as one layer in a comprehensive security strategy. Never deploy autonomous agents in production environments with access to sensitive infrastructure without redundant monitoring, network segmentation, and regular security audits.

## Tamper-Evident Log Limitations

The `agent-safety-layer` utilizes a local cryptographically linked hash-chain (`asl_audit.jsonl`) to record all actions and approvals. 

**Honest Guarantee:**
This protects against tampering by the *agent*, assuming the agent is properly constrained in its Docker sandbox and cannot write to the host filesystem. If the agent somehow alters the file via a tool bypass, `asl verify` will immediately detect the broken hash chain (edits, deletions, or reordering).

**Honest Limitation:**
This provides **NO GUARANTEE** against an attacker with full control of the host machine (e.g., if a human operator goes rogue, or if an attacker gains root/admin privileges). A fully privileged attacker can simply rewrite the entire `.jsonl` file and recalculate all the hashes from scratch to forge a valid chain.

**Remediation (External Anchoring):**
To achieve non-repudiation against full host compromise, you must anchor the log externally. This project intentionally does not mandate outbound network connections, but you can configure external tools to:
1. Periodically push the `hash` of the latest log entry to a remote write-only syslog server.
2. Publish the hashes to a transparency log (like Sigstore Rekor) or a blockchain.

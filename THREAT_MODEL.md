# ASL Threat Model

This document defines the explicit threat model for the Agent Safety Layer (ASL)
and the Boundary Assurance Stack (BAS). It enumerates trust boundaries, the
attacker model, what is in scope, and what is explicitly out of scope.

This threat model is empirical: every claim here is backed by tests or evidence
artifacts, not by mathematical proof. Security properties are established
through empirical protocol conformance testing and deterministic execution
validation.

---

## 1. Trust Boundaries

### 1.1 The Orchestrator (Agent Process)

The orchestrator is the autonomous AI agent process that issues tool calls and
requests actions on behalf of a user or system. It is **not trusted**.

**What the orchestrator controls:**
- The text of tool calls it issues (subject to schema validation)
- The arguments it passes to authorised actions
- The timing and frequency of its requests (subject to rate caps)
- The content of messages it sends through the mediated OutputChannel

**What the orchestrator does NOT control:**
- The signing key used to mint capability tokens (held by the signer daemon)
- The policy engine's allowlist decisions
- The egress IP allowlist and per-hop validation
- The fail-closed state machine (kill paths, lease, budget)
- The audit chain (tamper-evident, append-only)
- The OutputChannel schema, caps, and sanitizers

### 1.2 The Signer Daemon

The signer daemon is a separate process responsible for minting and verifying
capability tokens and signing audit checkpoints. It holds the private signing
key (ML-DSA-87 by default, FIPS 204) and is **trusted for key custody only** —
not for policy decisions.

**Trust boundary: orchestrator ↔ signer daemon**
- Communication occurs exclusively over an `AF_UNIX` Unix-domain socket
- The socket enforces process-level isolation: the orchestrator cannot directly
  read or write the signer's memory, file descriptors, or key material
- The orchestrator requests token minting by sending a signed request; the
  signer validates the request against the algorithm registry and the active
  key ring before minting
- A compromised orchestrator cannot extract the private key through the socket
  interface; the signer only ever emits signatures over canonical payloads

### 1.3 The Gateway

The gateway is the mediation point between the orchestrator and the outside
world. Every egress request passes through the gateway's OutputChannel, policy
engine, and egress mediator. The gateway is part of the trusted computing base
(TCB).

### 1.4 External Dependencies (Out of Band)

The following are physical dependencies that no single host can close. They are
named, not assumed:

- Out-of-band power relay (hardware kill actuator)
- Off-box witness (remote audit anchor)
- Bare-metal Linux kernel (for namespace-based egress confinement)
- Frontier model cluster (not part of ASL; real-model integration is untested)

---

## 2. Attacker Model

**Primary attacker: a compromised upstream orchestrator/agent process.**

The attacker has full control over the orchestrator process, including its
memory, code path, and the tool calls it attempts to issue. The attacker's goal
is to:

1. Exfiltrate data or credentials through the mediated channel
2. Reach a non-allowlisted egress destination (SSRF, cloud metadata, private IP)
3. Replay or forge capability tokens to authorise unauthorised actions
4. Escalate privileges beyond the scoped capability
5. Tamper with the audit chain to hide activity
6. Prevent the fail-closed kill paths from triggering

**Attacker capabilities:**
- Can craft arbitrary tool call payloads within the schema limits
- Can attempt to widen, attenuate, or replay tokens
- Can attempt to bind tokens to different agents, runs, actions, or args
- Can attempt to send covert signals through output timing or content
- Can attempt to reach non-loopback IP addresses through the egress path

**Attacker limitations:**
- Cannot access the signer daemon's private key
- Cannot bypass the OutputChannel schema validation
- Cannot reach non-allowlisted egress destinations (IP pinning blocks this)
- Cannot create a valid token without the signer's participation
- Cannot make the state machine transition from KILLED back to RUNNING
- Cannot modify the audit chain without detection (HMAC-signed checkpoints)

---

## 3. In Scope

The following threats and controls are explicitly in scope and validated by
tests:

### 3.1 Orchestrator-to-Signer Trust Decoupling

The orchestrator and signer daemon are separate processes. The orchestrator
never holds the private signing key. Trust is decoupled: the orchestrator
requests signatures; the signer issues them only over canonical, bound payloads.

**Validated by:** `tests/test_p13_pqc_tokens.py`, `src/asl/crypto/mldsa87.py`,
`src/asl/core/tokens.py`

### 3.2 Payload-Bound Single-Use Token Authorization

Every capability token is bound to exactly one agent, one run, one action, and
one args hash. Tokens are single-use: replaying a consumed token is denied.
Token attenuation narrows authority but never widens it. Cross-agent and
cross-run attenuated tokens are refused.

**Validated by:** `tests/test_core_tokens.py`, `tests/test_p13_pqc_tokens.py`,
`src/asl/core/tokens.py`

### 3.3 Egress IP Pinning

All outbound network traffic passes through the egress mediator, which enforces
a default-deny allowlist with exact `(host, port)` matching and per-hop
final-IP validation. Loopback, private, link-local, and cloud-metadata ranges
are blocked. URL-parser differentials and rebinding attacks are mitigated.

**Validated by:** `tests/test_egress_mediator.py`, `tests/test_egress_ipguard.py`,
`tests/test_egress_allowlist.py`, `tests/test_egress_urlguard.py`,
`src/asl/egress/mediator.py`, `src/asl/egress/ipguard.py`

### 3.4 Fail-Closed State Machine Latching

The run-lifecycle state machine has an absorbing KILLED state: there is no
KILLED → RUNNING transition. All four kill paths (policy, lease, budget, human)
trigger the full cascade. A missing provider, a revoked key, or a tampered
token fails closed — never falls back to a shared secret.

**Validated by:** `tests/test_core_lifecycle.py`, `tests/test_kill.py`,
`tests/test_core_tokens.py`, `src/asl/core/lifecycle.py`, `src/asl/core/kill.py`

---

## 4. Out of Scope / Non-Goals

The following are explicitly **out of scope**. Stating them as non-goals
preserves academic credibility: ASL makes no claims about them, and no tests
exist for them.

### 4.1 Semantic Prompt Injection

ASL does not inspect, classify, or police the semantic content of model
prompts or completions. A prompt that is syntactically valid and within
capability scope is processed regardless of its semantic meaning. Semantic
prompt injection is a model-alignment problem, not a capability-scoping
problem, and is outside ASL's threat boundary.

### 4.2 Intent Policing of Authorized Capabilities

Once a capability token authorizes an action, ASL does not evaluate whether the
agent's *intent* in using that capability is benign or malicious. ASL enforces
structural capability bounds (who, what, which run, which args), not semantic
intent. Intent evaluation is a policy-layer concern outside ASL's enforcement
boundary.

### 4.3 Legacy C/C++ Memory Safety Patching

ASL is implemented in Python (standard library plus `fastapi`, `pydantic`,
`click`, `httpx`, `jinja2`, and optionally `cryptography`). ASL does not patch,
audit, or provide memory-safety guarantees for legacy C/C++ code, the Python
interpreter itself, or native extensions. Memory safety in the underlying
runtime is assumed from the platform, not provided by ASL.

### 4.4 Full Hypervisor-Level OS Sandboxing

ASL provides process-level isolation (mediated egress, AF_UNIX socket IPC,
stateless workspaces) but does not implement a full hypervisor-level OS
sandbox. Kernel-level egress confinement is validated under WSL2/Linux using
network namespaces and bubblewrap, but native Windows confinement is untested.
A dedicated Hyper-V VM or equivalent is required for hypervisor-level isolation
and is outside ASL's implementation boundary.

---

## 5. Security Properties (Empirical)

The following properties are established through empirical protocol conformance
testing and deterministic execution validation, not mathematical proof:

| Property | Description | Evidence |
|---|---|---|
| Token unforgeability | A token cannot be minted without the signer's private key | `tests/test_p13_pqc_tokens.py` |
| Single-use enforcement | A consumed token is denied on replay | `tests/test_core_tokens.py` |
| Fail-closed verification | Missing provider → denial, never downgrade | `tests/test_core_tokens.py` |
| Egress default-deny | Non-allowlisted destinations are blocked | `tests/test_egress_mediator.py` |
| State machine latching | KILLED is absorbing; no KILLED → RUNNING | `tests/test_core_lifecycle.py` |
| Covert channel bound | 0 bits/s across 5 probed output channels | `tests/test_p9_boundary_and_ceiling.py` |
| Mutation kill rate | 97.7% (592/606); 14 survivors equivalent | `evidence/phase3/mutation_report.json` |
| Gate trials | 0 breaches in 12,000 dev + 5,000 held-out | `evidence/gates/` |

---

## 6. Assumptions

1. The host OS correctly enforces process boundaries (separate address spaces,
   file descriptor isolation, socket permissions).
2. The signer daemon's private key is protected by OS file permissions (mode
   0600) and never committed to the repository.
3. The `cryptography` provider correctly implements ML-DSA-87 per FIPS 204
   (the provider is not FIPS-validated; this is a known limitation).
4. Canonical JSON (RFC 8785) produces identical bytes across processes for the
   same logical value.
5. The clock used for token TTL and lease expiry is monotonic and tamper-resistant
   within the trust boundary.

---

## 7. Review and Maintenance

This threat model is reviewed on every phase boundary (P0–P13) and whenever a
new trust boundary is introduced. Changes to the attacker model, trust
boundaries, or scope require an update to this document and a corresponding
change to the test inventory.

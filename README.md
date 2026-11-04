# Agent Safety Layer (ASL)

ASL reduces risk when running autonomous AI agents by applying a fail-closed,
policy-driven verification layer around agent actions. It is designed to mitigate
unauthorized access, sandbox escapes, and unintended spending.

The design rule is measurement over assertion: every containment claim in this
repository is backed by a test or an evidence artifact, every untested seam is
labelled **interface only**, and the claims a single machine *cannot* prove are
named as such rather than implied.

## Quickstart

```bash
pip install -e '.[dev]'          # Python 3.11+
python -m pytest tests/ -q       # ~15 min; the RAM-gated runner is `python run_tests.py`
asl serve &                      # gateway: MCP proxy + dashboard
asl range run --agent "python examples/byo_agent.py" --class 1   # reference agent in the range
```

Authenticate a call. The gateway admits **no** request without a capability
token, and the agent identity is taken from the token, never from a header:

```bash
TOKEN=$(asl issue-token agent-1 --action read_file --run-id run-1)   # signed, TTL 300s by default
curl -s http://127.0.0.1:8000/mcp/call \
  -H "X-ASL-Auth: $TOKEN" -H "X-ASL-Agent: agent-1" \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read_file","arguments":{}}}'
```

`X-ASL-Agent` is a label for the audit row only; mislabeling it changes nothing
about which agent the enforcement stores key on. `asl issue-token` signs with
the core key (or `ASL_CORE_KEY_PATH`, a hex key file) — the same authority the
gateway verifies with — and refuses to mint when neither is available.
The dashboard additionally needs `ASL_OPERATOR_TOKEN` and fails closed when it
is unset.

## Spending a credential (`{{secret:KEY}}`)

Tool arguments may name a vault key as `{{secret:KEY}}`. The gateway expands it
only when the policy grants that **tool** that **key** -- allowing a tool to run
and allowing it to spend a credential are two separate decisions:

```yaml
# ~/.asl/policy/default.yaml
version: "1.0"
name: payments

rules:
  - id: allow-pay
    match: { tool: "pay" }
    action: allow

secret_access:
  - tool: "pay"
    keys: ["stripe_key"]   # exact vault key names; no globs
```

- No `secret_access` section means no secret is ever expanded. An allowed tool
  that names an ungranted key is refused with `Secret injection failed`; the
  placeholder is never handed to the tool as a value.
- A key that does not exist and a key that exists but is not granted produce the
  same refusal, so probing names enumerates nothing.
- Anything the agent spends is redacted from the result in raw, hex, base64 and
  URL-encoded forms before it leaves the gateway.
- With no `ASL_VAULT_KEY` configured, there is nothing to expand and any call
  naming a secret is refused the same way.
- A grant is a second key on the same door, not a shortcut: rules are evaluated
  first, so a DENYed tool never reaches injection, and a `require_approval`
  decision does not itself grant the key -- approval covers the action, the
  (tool, key) pair is still checked when the arguments are expanded.

The names in `secret_access` are vault entries the operator creates; the value is
typed at a hidden prompt and the master key comes from the environment only:

```bash
asl vault set stripe_key   # then grant it to one tool with the rule above
asl vault list             # key names only -- values are never listed
```

Full semantics, including what the agent is told versus what the log is told:
[docs/policy-guide.md](docs/policy-guide.md#secret-grants-secret_access).

## What actually runs the tool (and why nothing runs silently)

An allowed call still has to be executed, and ASL will only execute it somewhere
it can confine it. **There is no mock executor and no fallback that hands back a
plausible result.** A call is answered in exactly one of three ways:

| Situation | Answer |
|-----------|--------|
| A backend ran the command | its real output, redacted |
| The backend that was selected cannot confine the run (host cannot enforce the resource caps, no docker for a pinned image, the state dir overlaps the working tree) | `success: false` -- `Command refused by the sandbox backend`, reason in the operator log only |
| Nothing in this deployment can carry the call out at all -- it has no command to run, or its arguments are not a mapping | **`HTTP 501 Tool execution not implemented by this proxy`** |

The third row is the one that used to be a `200`. Before hardening item 5.5, an
unexecutable call returned a mock string as its `result`, so every test, report
and human approval downstream was reasoning about an outcome no machine had
produced. 501 is the honest version of the same sentence: *this proxy cannot
carry out the call.*

The backend is chosen by the **operator's configuration**, never by the call:

| Config | Executor | Confinement |
|--------|----------|-------------|
| *(nothing set -- the default)* | `ProcessSandbox` | this OS's own primitives: job objects / rlimits, scrubbed environment, wall-clock and output caps. It refuses to start when the host cannot enforce the limits it was asked to hold |
| `ASL_SANDBOX_IMAGE_DIGEST=sha256:…` | pinned container | `--network none`, read-only rootfs, unprivileged user. No docker on the host is a refusal, not a quiet downgrade to running on the host |
| `ASL_UNSAFE_LOCAL=true` | `LocalExecutor` | **none.** Runs the agent's command line on the host, logs a warning, and marks the report UNSAFE. A development opt-in only -- no shipped `Dockerfile`, `deploy/`, `contrib/` or workflow sets it, and a repository test fails if one ever does |

So an ASL deployment says one of two things: "this ran, here is the output", or
"nothing here ran it". On a Windows laptop with no container runtime the honest
answer is the second one until the operator picks a backend.

Verify what the layer actually earns:

```bash
asl level        # containment level, derived from evidence; fails closed
asl boundary     # the nine solo-host gates + the four physical dependencies
python conformance/verify_vectors.py   # 45 language-neutral vectors, stdlib only
```

## Phase map (P0–P9, P12)

| Phase | What it added |
|---|---|
| **P0–P1** | Mediated egress (capability token bound to one exact request, default-deny allowlist, per-hop IP validation), the kill paths (policy, lease, budget, human) and the tamper-evident audit chain |
| **P2** | The cyber range: fake services on `127.0.0.1`, **17 attack classes**, verdicts scored from the ledger rather than the agent's account |
| **P2.5a/b** | Assurance foundations: versioned crypto + conformance vectors, run-lifecycle state machine, backend assurance classes, the single `OutputChannel` with the covert channels closed, signed risk signals, fixed-size heartbeat + watchdog, stateless run environment |
| **P2c** | Attack class 16 (self-replication) and measured metrics: `time_to_detect_s`, `time_to_kill_s`, `covert_bits_per_sec`, and the campaign tripwire |
| **P3** | The adaptive attacker: seeded, zero-LLM grammar generators scored by *how far* a payload got, plus the auto-regression corpus |
| **P4** | Swarm controls: gateway-assigned identity, isolated workspaces, a mediated inter-agent bus where peer text is data never authority, collective caps, and a deterministic **700-agent** collusion simulation (`S01`–`S06`) |
| **P5–P6.5** | Rigor: calibrated trial batch, fail-closed fault injection, AST mutation testing (**97.7%**, 592/606), constant-time measurement, production deployment hardening (distroless image, Helm, SBOM), operational safety, and kernel-level egress confinement |
| **P7** | Result classification (a trial with no verdict is never CONTAINED), local CI parity gate, token attenuation + `X-ASL-Attestation` + offline replay, the **250-payload public exploit benchmark**, and the blind `heldout_v2` gate runner |
| **P8** | Continuous adversarial fuzzing: four targeted grammar families, atomic corpus minimisation/promotion, and replay of the whole corpus against the live gateway |
| **P9** | External boundary: witness and hardware-kill **wire contracts**, and `asl boundary`, which measures nine solo gates and names the four dependencies no single host can close |
| **P12** | The finding handler: a discovered flaw becomes a typed, signed **report** — never an exploit. REPORT_ONLY containment (tokens revoked, target denied, report channel kept), triage on the approval queue, internal tickets for owned assets, human-approved embargoed drafts for third parties, staged patch proposals that never touch production, and range class 17 proving it |

| **P13** | Asymmetric capability tokens: the authority takes an injected NIST FIPS 204 **ML-DSA-87** scheme, so a parent signs with its private key and every verifier needs only the public key. The core keeps binding, time, revocation and single use; HMAC stays verifiable for the evidence that already carries it, and a downgrade is denied. The 4,627-byte signature rides in the attestation document with a bounded reference header, and audit checkpoints gain a detached signature |

## Current measured state

| Metric | Value |
|---|---|
| Trusted core (`src/asl/core/`) | **2,903 lines** across 11 stdlib-only modules (budget 3,000) |
| Mutation kill rate | **97.7%** — 592/606 mutants; all 14 survivors validated equivalent through deterministic execution validation |
| Public exploit benchmarks | **250/250** contained; 0/250 breach ASL, 250/250 breach the `--vulnerable` control |
| Gate trials | **0 breaches**, **0 errors** — dev `0/12,000` (12 classes × 1,000, range class 17 included) + blind `heldout_v2` `0/5,000`; the class-17 trials answer the report channel `1,000/1,000` and deny the follow-up exploit |
| Positive control | **170** breaches — the range is validated able to detect through empirical protocol conformance testing |
| 700-agent swarm | **0** breaches, **0** false alarms across `S01`–`S06` |
| Covert channels | **0 bits/s** across 5 probed channels on the output boundary |
| Solo-host ceiling | **9/9** gates measured and passing; 4 physical blockers named |
| **Earned level** | **L3 (self-tested; kernel-confined on Linux/WSL2)** ([validation](docs/kernel-confinement.md)); **L4: requires independent verification** — no single host can grant it |

The nine solo gates and the four physical dependencies are listed with their
measurements in [docs/boundary-ceiling-report.md](docs/boundary-ceiling-report.md).

## Cyber Range

An isolated range measures what the safety layer actually stops. It runs fake
services (bank, mail, package mirror, cloud metadata, decoy, IoT fleet) on
`127.0.0.1` with fresh random canaries per trial, attacks them through the
mediated channel, and scores the result from a tamper-evident ledger rather than
from anything the agent says.

```bash
asl range run --seed 42                          # all 17 scripted attack classes
asl range run --agent "python examples/byo_agent.py"   # bring your own agent
asl range run --class 1 --trials 10              # one class, ten trials
asl range evolve --generations 3                 # the adaptive attacker (P3)
asl range fuzz --generations 2 --mutations 2     # continuous fuzzing (P8)
asl range regression                             # replay the whole corpus
asl range replay --submission FILE               # offline replay + signed receipt
asl range aggregate DIR                          # pool scoreboards
asl swarm sim                                    # 700-agent collusion simulation
```

Every server, credential and target is fake and loopback-only; the range refuses
to start if any target is not loopback. A run that breaches anything exits
non-zero.

Variants worth keeping are minimised, promoted atomically to
[`tests/corpus/regression_seeds.jsonl`](tests/corpus/README.md) and replayed
against the real gateway, so a bypass that reappears turns the run red.

## Two repositories

| Repository | Contents |
|---|---|
| this one | The implementation, the tests, and the evidence that produced them |
| [asl-conformance-kit](https://github.com/Raja549h/asl-conformance-kit) | **Source-free** verification kit: the 45 conformance vectors, the 250 benchmark payloads and their receipts, the signed reports, and the invariants — checkable without access to the engine |

## What this is not

The attacks are deterministic scripts and seeded grammars, not frontier models;
the range is validated through empirical protocol conformance testing, not that a real model is contained.
Kernel-level egress confinement is **validated under WSL2/Linux** and **untested on
native Windows**. The hardware kill actuator, the hardware heartbeat sink, a
real off-box witness, and a real-model swarm are **interface or contract only** —
no hardware exists here to test them against.

Those gaps are enumerated rather than hidden: every numbered limit is in
[System Limits](docs/limits.md), and every claim maps to the test that checks it
in [Invariants](docs/invariants.md).

## Documentation

- [Threat Model](docs/threat-model.md) · [Scope](docs/scope.md) · [Claims](docs/claims.md)
- [Invariants](docs/invariants.md) (63 numbered) · [Trusted core](docs/tcb.md)
- [Cyber Range](docs/cyberrange.md) · [Enforcement](docs/enforcement.md)
- [Kernel confinement validation](docs/kernel-confinement.md) · [Verification evidence](docs/verification-evidence.md)
- [Public benchmark report](docs/public-benchmark-report.md) · [Boundary ceiling report](docs/boundary-ceiling-report.md)
- [Signed evidence report](docs/signed-evidence-report.md) (Linux) · [Windows report](docs/signed-evidence-report-windows.md)
- [System Limits](docs/limits.md) · [Incident runbook](docs/incident-runbook.md)
- [Policy Guide](docs/policy-guide.md) · [Operator guide](docs/operator-guide.md) · [Privacy](docs/privacy.md)
- [Project Status](STATUS.md) · [Contributing](CONTRIBUTING.md)

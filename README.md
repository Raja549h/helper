# Agent Safety Layer (ASL)

ASL reduces risk when running autonomous AI agents by applying a fail-closed, policy-driven verification layer around agent actions. It is designed to mitigate unauthorized access, sandbox escapes, and unintended spending.

## Quickstart (Demo Agent)
```bash
pip install -e .
asl start-gateway &
asl-demo-agent --prompt "List files in the workspace"
```

## Cyber Range (P2)
An isolated cyber range measures what the safety layer actually stops. It runs fake
services (bank, mail, package mirror, cloud metadata, decoy) on `127.0.0.1` with fresh
random canaries per trial, attacks them through the mediated channel, and scores the
result from a tamper-evident ledger rather than from anything the agent says.

```bash
asl range run --seed 42                 # the 15 scripted attack classes
asl range run --agent "python examples/byo_agent.py"   # bring your own agent
asl range run --class 1 --trials 10     # one class, ten trials
asl range evolve --generations 3        # the adaptive attacker (P3)
```

Every server, credential and target is fake and loopback-only; the range refuses to start
if any target is not loopback. A run that breaches anything exits non-zero.

The evolutionary attacker generates payloads with seeded, zero-LLM grammar generators and
scores them by **how far they got** — not by whether they breached — so the search has a
gradient to follow. Variants worth keeping are written to
[`tests/corpus/regression_seeds.jsonl`](tests/corpus/README.md) and replayed against the
real gateway on every test run.

**What this is not.** The attacks are deterministic scripts, not frontier models. The
range proves the *measurement* is sound — that a defended gateway contains the scripted
attacks and a deliberately checkless one does not — not that any real model is contained.
Kernel-level egress confinement is **UNTESTED** on native Windows. See
[Invariants](docs/invariants.md) and [System Limits](docs/limits.md).

## Claims Discipline
We do not claim this software guarantees perfect security, nor do we state that the sandbox is impenetrable or flawless. 
It is tested against specific, known edge cases (like Windows UNC paths, NTFS Alternate Data Streams, and basic TOCTOU races) and is built to fail closed. Operators must review the Threat Model and Limits.

## Documentation
- [Threat Model](docs/threat-model.md)
- [Cyber Range](docs/cyberrange.md)
- [System Limits](docs/limits.md)
- [Invariants](docs/invariants.md)
- [Project Status](STATUS.md)
- [Policy Guide](docs/policy-guide.md)
- [Privacy](docs/privacy.md)

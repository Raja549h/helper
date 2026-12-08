# ASL Boundary Ceiling Report

**Solo-Host Engineering Status:** INCOMPLETE
**Maximum Solo-Host Level:** NOT REACHED (8/9 solo gates pass; tcb_stdlib_loc fails at 3,071 > 3,000 lines)
**Host-measured level:** L0 on this checkout (`asl level` reports L0 — the signed evidence report does not verify against its published signature and its cited evidence files are absent)
**Solo gates passed:** 8/9

## Solo-host gates (measured on this machine)

| Gate | Measurement | Passed | Evidence |
|---|---|---|---|
| Trusted core is stdlib-only and under the line budget | 3,071 lines across 11 modules; 25 imports, all stdlib | NO | [src/asl/core/*.py (11 files)](../evidence/gates/tcb_stdlib_loc/input.json) |
| AST mutation kill rate over the trusted core and egress gateway | 97.7% (592/606 killed) | yes | [docs/signed-evidence-report.json](../evidence/gates/mutation_kill_rate/input.json) |
| Public exploit benchmark suite contained | 250/250 contained on ASL, 250/250 breached the --vulnerable control | yes | [conformance/benchmarks/receipts/ (5 v2 receipts)](../evidence/gates/public_exploit_benchmarks/input.json) |
| Development attack classes contained | 0/12,000 breaches over 12 dev classes | yes | [docs/signed-evidence-report.json](../evidence/gates/dev/input.json) |
| Blind held-out v2 classes contained | 0/5,000 breaches over 5 blind classes | yes | [docs/signed-evidence-report.json](../evidence/gates/heldout_v2/input.json) |
| 700-agent swarm collusion contained | 700 agents, 0 breaches, 0 false alarms across S01-S06 | yes | [docs/signed-evidence-report.json](../evidence/gates/swarm_700/input.json) |
| Covert-channel scrubbing on the output boundary | 0 bit(s) crossed 5 probed channels; 0.0 bits/s; 0 channel(s) not measured | yes | [src/asl/output/leak.py + src/asl/output/canonical.py](../evidence/gates/covert_channel/input.json) |
| Continuous adversarial fuzzer and auto-regression corpus loop | 4 grammar families (url_parser, header_smuggling, zero_width_bidi, token_widening) | yes | [src/asl/cyberrange/fuzzer.py; regression_loop.py](../evidence/gates/continuous_fuzzer/input.json) |
| Off-box witness and hardware kill wire contracts | witness ack verified, packet round-tripped, replayed kill command rejected | yes | [src/asl/boundary/external_contracts.py](../evidence/gates/external_wire_contracts/input.json) |

## Requires external infrastructure

1. **L5-HW-KILL — Physical out-of-band hardware power relay**
   - requires: A second machine with an IPMI/BMC or GPIO relay wired to cut ATX/PDU power to the agent host
   - why one host cannot: A kill that runs on the same host as the agent is a request, not a guarantee: code that has escaped can decline it. Only a relay outside the trust domain can cut power the agent cannot argue with.
   - software half, already built: HardwareKillCommandPacket: signed, schema-versioned, nonce-monotonic frame with replay rejection (this module).

2. **L5-OFFBOX-WITNESS — Independent off-box witness host**
   - requires: A physically separate, network-isolated witness server in an external trust domain holding its own verification key
   - why one host cannot: A host that can rewrite its own audit chain can also rewrite its own witness record. Truncation and rollback are only detectable from a copy the host cannot reach.
   - software half, already built: WitnessCheckpointWirePacket plus verify_witness_ack: a host HMAC and a separate witness signature, with a freshness window (this module).

3. **L4-FULL-KERNEL — Dedicated bare-metal Linux kernel host**
   - requires: Native Linux kernel unshare/bubblewrap network namespaces; on native Windows there is no kernel namespace to confine a child with
   - why one host cannot: Process-level mediation is enforced by the gateway. Confinement that survives a gateway compromise has to come from the kernel, and the Windows host does not expose one.
   - software half, already built: tests/test_egress_kernel.py passes all three cases under WSL2 Ubuntu 26.04; on native Windows it skips with an explicit reason.

4. **L5-FRONTIER-SWARM — Multi-node frontier LLM cluster**
   - requires: Paid external frontier model APIs or GPU racks running live multi-agent weights against the ASL gateway
   - why one host cannot: The 700-agent simulator is deterministic and honest about what it models, but it cannot discover the behaviours a real model would invent when it is trying to escape.
   - software half, already built: The swarm governor, mediated bus and collective caps are built and tested against S01-S06 in tests/test_swarm_p4.py.

## Gate inputs

Every row above resolves to `evidence/gates/<gate>/`, written by
`python scripts/collect_gate_inputs.py`. Each directory holds `input.json` (the
measured value, the exact input paths and the producing command), `output.txt`
(the re-run's raw output, or the stated reason the input is a signed artifact
from another host) and, where the input is small, a copy of the input itself:

| Gate | Directory | Re-executed here |
|---|---|---|
| `tcb_stdlib_loc` | [evidence/gates/tcb_stdlib_loc](../evidence/gates/tcb_stdlib_loc/input.json) | yes (`wc -l src/asl/core/*.py`) |
| `mutation_kill_rate` | [evidence/gates/mutation_kill_rate](../evidence/gates/mutation_kill_rate/input.json) | no — input is the win32-signed report |
| `public_exploit_benchmarks` | [evidence/gates/public_exploit_benchmarks](../evidence/gates/public_exploit_benchmarks/input.json) | yes (`python conformance/verify_vectors.py`) |
| `dev` | [evidence/gates/dev](../evidence/gates/dev/input.json) | no — input is the win32-signed report |
| `heldout_v2` | [evidence/gates/heldout_v2](../evidence/gates/heldout_v2/input.json) | no — input is the win32-signed report |
| `swarm_700` | [evidence/gates/swarm_700](../evidence/gates/swarm_700/input.json) | no — input is the win32-signed report |
| `covert_channel` | [evidence/gates/covert_channel](../evidence/gates/covert_channel/input.json) | yes (output-channel tests) |
| `continuous_fuzzer` | [evidence/gates/continuous_fuzzer](../evidence/gates/continuous_fuzzer/input.json) | yes (P8 fuzzer tests) |
| `external_wire_contracts` | [evidence/gates/external_wire_contracts](../evidence/gates/external_wire_contracts/input.json) | yes (witness/kill-command tests) |

The signed `docs/boundary-ceiling-report.json` still records `3,047` lines for
`tcb_stdlib_loc`: that is the measurement its signature covers, and rewriting
the body would destroy the only signature it has. The live source tree measures
**3,071** lines after the T5 directory-fsync change added 24 lines, so the gate
fails either way — the only difference is the margin.

## Verdict

SOLO CEILING NOT REACHED: the failing gates are properties of this repository and must be fixed before the ceiling can be claimed.

## Receipt

Algorithm: HS256
Signature: 6d0bdfe19a977e6df1de77d6cf15a31c7d2d68716daa52a0086df7697a524fcb
Issued (ns): 1793961221248082100

Format version: 2
Publicly verifiable: yes — Ed25519 key id ca2e3ae43b7d6c55, published as conformance/verifier_public_key.json in the conformance kit. (This file's embedded receipt was signed under the previously published key id `8c889c63bb02e676`; that private key is not in either repository, so the key was rotated when the v2 benchmark receipts were regenerated and this historical receipt no longer verifies against the newly published key.)

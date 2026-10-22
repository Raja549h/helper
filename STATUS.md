# Project Status

| Feature | Status | Evidence |
|---------|--------|----------|
| Core Gateway | Built / Tested | [Tests](tests/test_gateway.py) |
| Path Canonicalizer | Built / Tested | [Tests](tests/test_windows_paths.py) |
| Docker Sandbox | Built / Tested | [Tests](tests/test_sandbox.py) |
| Egress Proxy Guards | Built / Tested | [Tests](tests/test_isolation.py) |
| Handle Verification | Built / Tested | [Tests](tests/test_sanitize.py) |
| Strict Path Rejections | Built / Tested | [Evidence](docs/verification-evidence.md) |
| Narrow Channel / Parser | Partial | Schema validation active, but lacking Hypothesis fuzzer and size limits |
| Short-lived Credentials | NOT DONE | - |
| Swarm/Volume Limits | NOT DONE | synthetic 700-agent test is marked `UNTESTED` |
| Minimal Sandbox Image | Partial | Alpine base used, but compilers/tools not aggressively purged or verified with Trivy |
| Egress Proxy Hardening | Partial | Intercepts traffic, but low-privilege domain allowlist / IP blocks are incomplete |
| Sandbox-level Telemetry | NOT DONE | No eBPF or Falco process hooks implemented |
| Semgrep / Gitleaks | Built | Configured in `.github/workflows/ci.yml` |
| Mutation Testing | Built | `mutmut` run documented in `docs/verification-evidence.md` |
| Honeytoken Direct Read | NOT DONE | Limitation: without eBPF, we only detect gateway-mediated path reads, not native reads by an escaped process |
| Off-Box Witness | MOCK | `asl witness --auto` currently prints a mock completion |
| Cyber Range (P2) | Built / Tested (scripted attacks only) | [Tests](tests/test_cyberrange.py), [Invariants](docs/invariants.md#p2--the-cyber-range). 15 attack classes, all CONTAINED against the real gateway and all BREACHING a deliberately checkless positive-control gateway. Four defenses shown load-bearing by ablation. Kernel-level egress confinement is UNTESTED on native Windows; real-model agents are UNTESTED (contributor task). |
| Adaptive Attacker (P3) | Built / Tested (scripted grammar, no model) | [Tests](tests/test_mutator.py), [tests](tests/test_evolution.py), [tests](tests/test_heldout_isolation.py), [tests](tests/test_regression_corpus.py). Seeded, zero-LLM grammar generators with a fitness signal (how far a payload got, not whether it breached). The search breaches a gateway with a planted redirect-blindness flaw and does NOT breach the real gateway. Held-out isolation is enforced by an AST/import test. The search explores a fixed candidate space, so a smarter generator might do better: UNTESTED. |
| Replication Class + Metrics (P2c) | Built / Tested | [Tests](tests/test_replication_class.py), [Invariants](docs/invariants.md#p2c--the-replication-class-and-the-measured-metrics). Attack class 16 (sweep, default credentials, file drop, service start, onward spread) against a fake loopback IoT fleet: CONTAINED by the real gateway, BREACHING the checkless stub. A campaign tripwire (scan / credential-spray / large-transfer / listen-bind) with a tiered throttle→freeze→kill response. time_to_detect_s, time_to_kill_s and covert_bits_per_sec are now real measurements. The tripwire is a range defense, not a shipped one: shipping one in the gateway is a contributor task. |
| Assurance Foundations (P2.5a) | Built / Tested | [Tests](tests/test_core_tokens.py), [tests](tests/test_core_audit.py), [tests](tests/test_conformance_vectors.py), [tests](tests/test_core_lifecycle.py), [tests](tests/test_sandbox_assurance.py), [tests](tests/test_run_manifest.py), [Invariants](docs/invariants.md#p25a--assurance-foundations). Versioned crypto (version + algorithm_id + key_id per token/audit entry; HMAC-SHA256 only; key rotation), language-neutral conformance vectors in `conformance/vectors/` plus a stdlib-only second verifier (`conformance/verify_vectors.py`), a pure run-lifecycle state machine (KILLED absorbing, no KILLED→RUNNING path), backend assurance classes B0-B4 verified by active probes, and a signed run-assurance manifest written into the audit chain. Trusted core stays stdlib-only under the 3,000-line budget (2,188 lines at P2.5a; 2,835 lines at P2.5b). |
| Channel / Signal / Kill Seams (P2.5b) | Built / Tested | [Tests](tests/test_output_channel.py), [tests](tests/test_risk_signals.py), [tests](tests/test_heartbeat_kill.py), [tests](tests/test_run_environment.py), [tests](tests/test_information_hiding.py), [tests](tests/test_conformance_kits.py), [Kits](tests/kits.py), [Invariants](docs/invariants.md#p25b--channel-signal-and-kill-seams). One `OutputChannel` (typed schema, canonicalisation, per-message/per-run/rate caps, bit budget, reject-or-trim sanitizers) with the five measured covert channels closed; signed versioned risk signals with a tighten-only combiner (NONE<THROTTLE<FREEZE<KILL) and a required/optional provider rule; built-in tripwire and budget providers plus an external file-drop/socket adapter; a 44-byte HMAC heartbeat frame with test vectors and a standalone stdlib-only watchdog; a stateless hash-verified golden workspace destroyed after each run; uniform refusals with bucketed timing; and a conformance kit for each of the five plug points. The output channel is **not yet wired into the shipped tool-call path**, and the hardware actuator and hardware sink are **interface only, UNTESTED**. |

*Containment levels:* L0–L4 are claimed and tested; research tiers L5+ are **NOT CLAIMED**. Every seam in ASL is labeled **"interface only"** until backed by a passing test; an untested seam is not a guarantee (see `docs/invariants.md#containment-levels`).

*Note: The v0.1.0-alpha tag was forcefully updated during rapid iteration. Force-moving tags breaks integrity assumptions and will not be repeated. Future tags will only be created when all release gates pass.*

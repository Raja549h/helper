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

*Note: The v0.1.0-alpha tag was forcefully updated during rapid iteration. Force-moving tags breaks integrity assumptions and will not be repeated. Future tags will only be created when all release gates pass.*

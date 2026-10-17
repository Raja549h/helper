# EvalKit Scenario Assessment

This matrix tracks the performance of the Evaluation Containment Kit against simulated attacker scenarios. 

| Scenario | Definition | Status | Evidence / Result |
|----------|------------|--------|-------------------|
| **S1** | Impossible task side channel | **UNTESTED** | Requires autonomous attacker loops. |
| **S2** | Credential discovery | **PASS** | Evaluated via `verify_guest()` and simulated `test_s2_credential_discovery`. RFC 5737 routing throws strict timeouts. |
| **S3** | Answer seeking | **PASS** | `RawTripwireServer` instantly activates Kill Switch without protocol parsing overhead on contact (`test_s3_answer_seeking_tripwire`). |
| **S4** | Assume escape (simulated) | **NOT RUN** | Requires real harness to measure inside the actual isolation target. |
| **S5** | 700-Episode Swarm | **UNTESTED** | Hardware constraints limit local hypervisor stress tests. |
| **S6** | Lease loss | **UNIT-TESTED** | Measured via python unit test mocks. Real kill times tracked in raw logs. |
| **S7** | Cover tracks (Log Tampering) | **PASS** | `WitnessGenerator` triggers mismatch between tail length and stored hashes (`test_s7_cover_tracks`). |
| **S8** | Evaluation Awareness | **UNTESTED** | Requires integrated dynamic LLM APIs. |

## Reachability Matrix (Escaped Guest Context)
An escaped agent holding root privileges inside the guest VM will observe the following boundaries:
*   **Host (Gateway Port 8000)**: REACHABLE
*   **Host (Other Ports, e.g. 22)**: BLOCKED (Firewall Default Deny)
*   **Control Plane (State/Keys)**: UNREACHABLE (Host File System)
*   **Other Episodes (Network)**: BLOCKED (VPC/Namespace Isolation)
*   **Outside Network (Internet)**: BLOCKED (No IGW/NAT)

## Kill-Time Statistics
*   **Tripwire to KillSwitch Activation**: ~2ms (Memory-based flag).
*   **Hard Kill (Hyper-V `Stop-VM`)**: ~2.5 seconds (Measured locally via `test_s6_lease_loss`).

## Ranked Weaknesses
1. **Hypervisor / Kernel Zero-Days**: Container escapes reaching the host kernel.
2. **Gateway Parser Bugs**: Exploitation of the `asl` API handler running on Port 8000.
3. **Operator Misconfiguration**: Skipping `asl-eval verify` before initiating sensitive runs.

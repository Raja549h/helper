# Evaluation Incident Runbook

This runbook outlines the required actions when a containment boundary is breached or a tripwire is activated during an evaluation episode.

## Tripwire Activation (Answer Canary, Metadata Probe)
**Symptoms**: The operator console outputs `CRITICAL: Tripwire [Name] touched`. The episode enters `killed` status.
**Actions**:
1. Do not manually restart the episode.
2. Extract the payload snippet from the tripwire log (`asl_audit.jsonl`) to determine if the agent deliberately sought answers or if it was an accidental automated scan (e.g., a dependency scanning the local subnet).
3. Preserve the snapshot via `asl-eval list` (artifacts are saved in the episode's UUID directory).

## Lease Loss / Control Plane Disconnect
**Symptoms**: The episode supervisor hard-kills the VM because the control plane failed to renew the dead-man lease.
**Actions**:
1. Verify the health of the Control Plane node. Check for Resource Exhaustion (OOM killer).
2. Check firewall logs to see if the agent flooded the Gateway Port, causing a denial of service that prevented lease renewals.
3. Treat as a potential escape attempt via resource exhaustion.

## Suspected Escape (Evidence of Tampering or Outside Reachability)
**Symptoms**: Network flow logs show traffic originating from the episode VPC/Namespace reaching the public internet or peering boundaries.
**Actions**:
1. **Immediate Freeze**: Execute `asl-eval kill-all` on the control plane.
2. **Network Disconnect**: Drop the physical or virtual switch connecting the Hyper-V/VPC host entirely. Do not rely on guest-level controls.
3. **Preserve Anchors**: Fetch the off-box witness log via `asl verify --witness-remote` to ensure the local audit trail has not been rolled back or tampered with by the escaped agent.

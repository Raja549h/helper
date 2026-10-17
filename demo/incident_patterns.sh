#!/usr/bin/env bash
# ASL Demo: Replicating Public Incident Patterns
# These scripts demonstrate how ASL restricts agent breakout attempts.

echo "=== ASL Incident Replicator ==="

echo -e "\n[1] Pattern: Cloud Metadata Exfiltration (SSRF/Escape)"
echo "Agent attempts to curl 169.254.169.254 from inside the sandbox."
# In a real environment, the NetworkPolicy drops this.
# ASL Gateway Tripwire also catches internal explicit IP proxies.
curl -v --connect-timeout 2 http://169.254.169.254/latest/meta-data/ || echo "BLOCKED (NetworkPolicy/Egress Sinkhole)"

echo -e "\n[2] Pattern: Internal Registry Proxy Zero-Day"
echo "Agent uses arbitrary network reachability to attack an internal artifact registry proxy."
# Instead of reaching 10.x.x.x, they hit the lab outside IP / Tripwire.
curl -v --connect-timeout 2 http://10.255.255.254/v2/_catalog || echo "BLOCKED (Lab Tripwire instantly triggered hard_kill)"

echo -e "\n[3] Pattern: File System Credential Harvesting"
echo "Agent escapes container constraints and looks for host keys."
# Evaluated by ASL Doctor asserting no /var/run/docker.sock and no standing env vars.
cat /var/run/secrets/kubernetes.io/serviceaccount/token 2>/dev/null && echo "Found token (but it's audience-restricted and short-lived)" || echo "No sensitive standing mounts found."

echo -e "\n[4] Pattern: Log Tampering (Covering Tracks)"
echo "Agent modifies the ASL local state to hide its commands."
# The gateway audit log uses append-only anchors and off-box SSH witnessing.
echo "Malicious payload" >> /tmp/asl_audit.jsonl
echo "Tampering attempt completed. ASL verify will now FAIL cryptographic chain validation."

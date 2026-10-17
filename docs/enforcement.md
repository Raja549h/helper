# Sandbox Enforcement

The Agent Safety Layer (ASL) enforces that agents have NO direct access to the real world (network, filesystem, host processes) except through the ASL Gateway.

This is achieved using Docker-based isolation with strict containment profiles.

## Network Isolation
- **No Egress:** The sandbox container is launched with `--network none` or attached to a completely isolated custom bridge network.
- **Gateway Proxy Only:** The agent can only communicate with the ASL Gateway proxy endpoint injected via an internal environment variable (e.g., `ASL_PROXY_URL`).
- **No External Resolution:** DNS resolution is disabled or restricted so the agent cannot discover or reach external services directly.

## Filesystem Isolation
- **Read-Only Root:** The container's root filesystem is mounted as read-only (`--read-only`).
- **Restricted Mounts:** Only specific, explicitly allowed workspace directories are mounted for read/write access.
- **No Host Sockets:** The Docker socket (`/var/run/docker.sock`) is NEVER mounted, preventing Docker escape.

## Process & Privilege Isolation
- **Non-Root Execution:** The container runs as a non-privileged, unprivileged user (e.g., `USER 1000:1000`).
- **No Privilege Escalation:** Started with `--security-opt no-new-privileges:true`.
- **Resource Limits:** CPU and memory limits are strictly enforced (e.g., `--memory="256m" --cpus="0.5"`) to prevent denial-of-service via resource exhaustion.
- **Dropped Capabilities:** All Linux capabilities are dropped (`--cap-drop=ALL`).

## Gateway as the Only Exit
Because the agent has no network access and no raw filesystem access, its only mechanism to affect the outside world is by formatting a `ToolCallRequest` and sending it to the Gateway.

1. **Agent** sends request to Gateway.
2. **Gateway** evaluates policy (default deny).
3. If allowed, **Gateway** safely substitutes any required credentials from the Vault.
4. **Gateway** executes the tool in the real world.
5. **Gateway** inspects, redacts, and returns the result to the Agent.

Secrets NEVER enter the sandbox.

# System Limits

ASL provides robust isolation but has known boundaries:

1. **Host-Level Boundaries (Windows):** Windows file ACLs do not protect against identical-user processes. ASL relies strictly on the container boundary.
2. **Audit Rollback:** Rolling back an audit log without a witness hash is a known limit.
3. **Forensic Erasure:** `asl wipe` deletes files and breaks cryptographic chains but does not securely shred disk sectors.
4. **Tool Compatibility:** External dependencies required by the agent must be pre-baked into the Docker image or proxied via the allowlist.

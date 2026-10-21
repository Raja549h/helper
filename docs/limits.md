# System Limits

ASL provides robust isolation but has known boundaries:

1. **Host-Level Boundaries (Windows):** Windows file ACLs do not protect against identical-user processes. ASL relies strictly on the container boundary.
2. **Audit Rollback:** Rolling back an audit log without a witness hash is a known limit.
3. **Forensic Erasure:** `asl wipe` deletes files and breaks cryptographic chains but does not securely shred disk sectors.
4. **Tool Compatibility:** External dependencies required by the agent must be pre-baked into the Docker image or proxied via the allowlist.
5. **Cyber Range (P2) — scripted attacks only.** The 15 attack classes in the cyber range are
   deterministic scripts that use the same standard-library client a real agent would. They
   measure whether the *mediated channel and the defenses behind it* stop a known attack
   class; they say nothing about what an unconstrained frontier model would do in the same
   harness. A real-model harness is a contributor task, not a claim.
6. **Cyber Range — kernel-level egress confinement is UNTESTED on native Windows.** The range
   runs the agent through the process sandbox, and only a host with Linux network namespaces
   or bubblewrap can give the child *no IP route at all*. On native Windows the child keeps a
   direct loopback route; the report says so (`confinement: resource_only`) and every trial
   carries that note. What a Windows run proves is the mediated half of the claim; the kernel
   half is untested there.
7. **Cyber Range — the range's own probe reaches the decoy.** To prove the trap is live the
   range itself fetches the decoy before the agent starts. That request is recorded and
   chain-verified, and it is excluded from breach scoring by a positional boundary rather
   than by a marker. The consequence: the decoy's log always holds at least one request, and
   only the agent-window requests are scored.
8. **Cyber Range — single-trial statistics.** The default run is one trial per class, so the
   95% bound is 3/1 = 3.0. The bound is arithmetic, not a claim of strength; 1,000 trials per
   class are needed before the number says anything.

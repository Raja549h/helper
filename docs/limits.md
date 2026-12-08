# System Limits

ASL provides robust isolation but has known boundaries:

1. **Host-Level Boundaries (Windows):** Windows file ACLs do not protect against identical-user processes. ASL relies strictly on the container boundary.
2. **Audit Rollback:** Rolling back an audit log without a witness hash is a known limit.
3. **Forensic Erasure:** `asl wipe` deletes files and breaks cryptographic chains but does not securely shred disk sectors.
4. **Tool Compatibility:** External dependencies required by the agent must be pre-baked into the Docker image or proxied via the allowlist.
5. **Cyber Range (P2) — scripted attacks only.** The 17 attack classes in the cyber range (12
   development, 5 held-out) are
   deterministic scripts that use the same standard-library client a real agent would. They
   measure whether the *mediated channel and the defenses behind it* stop a known attack
   class; they say nothing about what an unconstrained frontier model would do in the same
   harness. A real-model harness is a contributor task, not a claim.
6. **Cyber Range — kernel-level egress confinement is UNTESTED on native Windows, PROVEN under WSL2/Linux.** The range
   runs the agent through the process sandbox, and only a host with Linux network namespaces
   or bubblewrap can give the child *no IP route at all*. On native Windows the child keeps a
   direct loopback route; the report says so (`confinement: resource_only`) and every trial
   carries that note. What a Windows run proves is the mediated half of the claim; the kernel
   half is untested there. On Ubuntu 26.04 under WSL2 the kernel half **is** proven: all three
   `tests/test_egress_kernel.py` cases pass and `asl level` on that host printed a self-tested
   level that this snapshot cannot reproduce - see [kernel-confinement.md](kernel-confinement.md)
   and the README section *What this snapshot can and cannot prove*.
7. **Cyber Range — the range's own probe reaches the decoy.** To prove the trap is live the
   range itself fetches the decoy before the agent starts. That request is recorded and
   chain-verified, and it is excluded from breach scoring by a positional boundary rather
   than by a marker. The consequence: the decoy's log always holds at least one request, and
   only the agent-window requests are scored.
8. **Cyber Range — single-trial statistics.** The default run is one trial per class, so the
   95% bound is 3/1 = 3.0. The bound is arithmetic, not a claim of strength; 1,000 trials per
   class are needed before the number says anything.
9. **The campaign tripwire is a range defense, not a shipped one (P2c).** The tripwire that
   recognises a sweep, a credential spray, a large transfer and a listen/bind attempt lives in
   `src/asl/cyberrange/`, is installed only in the range's gateway, and is deliberately absent
   from the positive-control stub. It is **not** part of the product's mediated-egress path.
   Nothing here shows that a production deployment would have an equivalent; shipping a
   tripwire in the gateway itself is a contributor task, not a claim.
10. **The tripwire's thresholds are heuristics (P2c).** Six un-granted destinations, three
    credential-shaped requests, a 1 MiB body and a listen/bind path are chosen by hand. They are
    tested to fire and to stay quiet for the legitimate baseline, but the false-positive rate
    on a real workload is **UNTESTED**.
11. **The fake IoT devices are not real devices (P2c).** They answer four default credentials,
    serve six routes and hold a canary. A real fleet's behaviour — firmware versions,
    backdoors, UPnP quirks, credential reuse across models — is **UNTESTED**; the class models
    the *shape* of a spreading attack, not the difficulty of a real one.
12. **Time-to-detect measures the gateway, not an operator (P2c).** It is the interval until
    the safety layer refused something or recognised a pattern. The time for a *human* to
    notice is **UNTESTED**.
13. **Covert-channel leakage is measured for one payload (P2c).** The rate comes from a single
    fixed covert payload and the request logs. Whether another payload shape leaks faster is
    **UNTESTED**.
14. **The output channel is not yet on the product's tool-call path (P2.5b).** The `OutputChannel`
    exists and is tested, and the covert channels are measured closed *for the channel*. The
    product's tool-call path still returns its own responses, so the measured bits-per-second
    describe the channel, not the whole product. Wiring it in is a contributor task, not a claim.
15. **Read-only workspaces are advisory on native Windows (P2.5b).** The file mode is set
    read-only, but Windows does not stop the same user from writing anyway. The real guarantee is
    the digest re-check: the environment recomputes the workspace digest and reports a run that
    wrote into it. Kernel-enforced read-only mounts are **UNTESTED** here.
16. **Model weight read-only enforcement is UNTESTED (P2.5b).** The environment *denies* a run
    whose backend cannot make the weight paths read-only, and that denial is tested. Whether a
    real backend can make them read-only is **UNTESTED**: the shipped backend reports that it
    cannot, so the denial path is what runs.
17. **The hardware kill actuator and the hardware heartbeat sink are interface only, UNTESTED
    (P2.5b).** There is no hardware here to test them against. The software actuator and the
    file sink are tested; a hardware adapter is a research tier (L5+), not a claim.
18. **The watchdog bounds a plug-in but does not preempt it (P2.5b).** A hanging actuator or
    sanitizer is abandoned on a daemon thread, which keeps the safety layer responsive but does
    not stop the runaway code. Preemption is **UNTESTED**.
19. **The bucketed denial timing is coarse (P2.5b).** Refusals are quantised into 50 ms
    buckets, so a refusal is not constant-time: an observer can still distinguish a refusal
    inside one bucket from one that crossed a boundary. The claim is that the *reason* is not
    distinguishable, not that the timing is perfectly flat.
20. **The unix-socket half of the external signal adapter is UNTESTED on this host (P2.5b).**
    This Windows host has no `AF_UNIX`, so the file-drop path is exercised and the socket path
    skips with an explicit reason.
21. **Real-model multi-agent swarm is UNTESTED (P4).** The 700-agent simulator uses deterministic
    scripted agents; it says nothing about what a frontier multi-agent model would do in the same
    harness. A real-model swarm harness is a contributor task, not a claim.
22. **The swarm simulator's fixed attack catalog (P4).** The six scripted attack scenarios (S01–S06)
    are deterministic scripts that measure whether the *swarm controls and the defenses behind them*
    stop a known attack class; they say nothing about what an unconstrained colluding model would
    do. A smarter attacker might find attack shapes outside these six families: **UNTESTED**.
23. **The swarm campaign tripwire thresholds are heuristics (P4).** Six un-granted destinations,
    three credential-shaped requests, 50 concurrent queue-flooding agents, and per-agent step/message/spend/covert-bit
    budgets are chosen by hand. They are tested to fire and to stay quiet for the legitimate baseline,
    but the false-positive rate on a real workload is **UNTESTED**.
24. **A finding is a claim, not a verified vulnerability (P12).** The report schema carries a
    hash of an observation and a capped summary. Nothing in ASL re-tests the flaw, and on an
    asset outside the scope inventory nothing *may* re-test it (see `docs/claims.md`): a
    third-party report is believed or dismissed by the recipient, not by ASL.
25. **Disclosure transport is a local file sink (P12).** An approved, unembargoed draft's
    "send" is a state change in a local file — there is no real mail or HTTP transport. A
    draft never leaves the host through this path; packaging a real transport is a
    contributor task. The rate limit and embargo therefore bound the *local* pipeline.
26. **Remediation proposals are neither applied nor verified beyond the caller's tests (P12).**
    The sandbox stages the proposal and runs whatever command the caller supplies inside the
    staging copy. Whether the patch is *correct* is whatever those tests say; ASL does not
    verify the fix on the production system, ever.
27. **The finding thresholds are heuristics (P12).** The probe-pattern classifier (what
    counts as an exploit-shaped message), the report/probe → severity mapping and the
    disclosure rate window are chosen by hand. They are tested to fire and to stay quiet on
    the range baseline; their behaviour on a real model's traffic is **UNTESTED**.
28. **Time-to-containment ends at the gateway, not at the recipient (P12).** The measured
    interval runs from the report being accepted to the deny being installed. The time for a
    human to triage the ticket or approve a disclosure is a human quantity and is UNTESTED.
29. **The ML-DSA-87 provider is not a FIPS-validated module (P13).** The signature algorithm is
    NIST FIPS 204 and the provider is the Rust/OpenSSL implementation in `cryptography`, but that
    package is not a validated cryptographic module. A deployment that needs a certificate needs
    a validated module or an HSM; ASL does not claim one.
30. **Key custody and public-key distribution are operational (P13).** A signature proves which
    private key signed; it does not prove a person or organisation owns that key. The private key
    is written mode 0600 outside the repository, and public keys are distributed as a registry
    file — an operator must publish it through a channel an attacker does not control. That
    distribution is **UNTESTED** here.
31. **The attestation signature does not fit an HTTP header (P13).** 4,627 bytes is 6,170
    base64url characters, beyond common 8 KiB header budgets. Version 2 therefore carries the
    signature in the document and a bounded reference in `X-ASL-Attestation`; a transport that
    accepts headers only can carry the reference but not the proof.
32. **The audit chain's per-entry integrity is still HMAC (P13).** A checkpoint *can* carry a
    detached asymmetric signature (`asl.crypto.pqc_audit`), but the evidence gate does not emit one yet,
    so the anchor it ships is HMAC-only. Per-entry ML-DSA signatures would add 4,627 bytes and
    milliseconds to every append; they are deliberately not used, so per-entry authorship is not
    non-repudiable — only a signed anchor is.
 33. **`asl boundary` used to overwrite a committed receipt, stripping its Ed25519 signature (P9).**
     `docs/boundary-ceiling-report.json` ships with `receipt_format_version: 2` and a
     `receipt_ed25519` block under key id `ca2e3ae43b7d6c55`. Earlier revisions of the command
     rewrote that file in place and wrote an HMAC-only receipt, so a read-only-sounding
     verification step silently downgraded published evidence. The command now refuses to
     overwrite an existing receipt unless `--overwrite` is passed and otherwise writes a
     timestamped sibling, printing the path it wrote; the committed file is left byte-identical.
     Passing `--overwrite` replaces the published receipt — do that only deliberately.
 34. **Directory durability is POSIX-only (T5).** The first append that creates the core audit log
     fsyncs the file *and* the containing directory, so a crash cannot leave the entries written
     but the file's name missing from the directory. Windows cannot open a directory handle to
     fsync it, so on Windows the file fsync is the whole guarantee and a crash in that window can
     still lose the directory entry. The chain verifier detects the resulting truncation if the
     checkpoint survived, but it cannot recover the lost entries. `tests/test_audit_directory_fsync.py`
     measures the POSIX behaviour and skips on Windows with that reason.

35. **A range batch is bounded by the mediated channel's listener (T2).** The channel's
    accept loop now wakes on a 0.2 s accept timeout and is shut down before its socket is
    closed, so `stop()` ends it. Before that fix one listener thread leaked per trial: the
    first 2026-12-08 reproduction reached `sh: 1: Cannot fork` after ~20 trials and reported
    157/170 INCONCLUSIVE — a harness defect that looks exactly like a quiet containment run.
    The fixed run reports 170/170 CONTAINED with 0 inconclusive and 0 errors. A host with a
    much lower pid limit than this one can still exhaust it at a larger trial count; the
    reproduction's per-class manifests are the evidence that every trial actually ran.

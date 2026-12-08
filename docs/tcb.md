# Trusted Computing Base

What must be correct — and trusted — for every containment claim in this repository to hold.
Anything on this page without a passing test is marked **UNTESTED**; anything that does not exist
in code is marked **NOT IMPLEMENTED**. This document describes the code as it is, not the target
architecture.

## Boundary

```
agent / swarm process        untrusted   runs inside a sandbox backend; gets a scrubbed environment
        |
        v
gateway (src/asl/gateway)    trusted?    decides allow/deny/approve  -- see "Not yet drawn" below
        |
        v
trusted core                 trusted     authorize -> mint -> audit -> kill
```

The trust assumption today is the OS user: everything above runs as the **same user in the same
Python process**, so the boundary is enforced by code paths, not by privileges. See
[Gaps](#gaps-that-break-the-boundary).

## P1a: the trusted core (`src/asl/core`)

P1a added a small, self-contained trusted core. It is the code that is trusted *by construction*;
the rest of this page still describes the wider tree and its gaps.

### What is trusted, and what is not

| Trusted (`src/asl/core/`) | Untrusted |
|---|---|
| `canonical.py` — canonical JSON + hashing | every agent and swarm process |
| `tokens.py` — capability-token mint / verify / consume | the gateway request handlers and the policy rules |
| `audit.py` — append-only hash chain + signed checkpoint | the dashboard, the reporting code, the LLM/judge code |
| `killstate.py` — the halt-flag interface | any file, path or key the agent can write |

The core trusts exactly two things beyond its own code: the OS filesystem permissions that keep the
signing key (outside the repo, mode 0600) away from the agent, and the standard-library `sqlite3`
and `hmac`/`hashlib` modules. It trusts nothing that arrives from an agent — every wire token and
every log line is hostile until it verifies. The core imports only the standard library and itself;
`tests/test_core_boundary.py` fails the build on a network, LLM, judge, dashboard or report import.

### HMAC-SHA256 for legacy tokens, ML-DSA-87 injected for new ones

The core may import only the standard library, so a FIPS 204 implementation cannot live inside
it. That is a boundary, not a preference: the core keeps the *policy* that decides whether a
token authorises an action, and takes the *primitive* as an injected scheme.

- **Legacy HS256 tokens still verify.** Every capability token in the existing evidence was
  minted with HMAC-SHA256, and the core keeps that path so those tokens keep their meaning. An
  authority built with a scheme refuses to combine the scheme with a shared key, and refuses an
  HS256 token on that authority -- a downgrade attempt is a denial, not a fallback.
- **ML-DSA-87 (NIST FIPS 204) tokens are asymmetric.** The parent signs the canonical payload
  with its private key; a verifier needs only the public key. That is the cryptographic half of
  non-repudiation, and it is exactly what a shared secret cannot provide: with HMAC every holder
  of the key can produce the same proof.
- **The primitive lives in `src/asl/crypto/`, outside the core.** The core still checks the
  algorithm registry, key id, binding, time, revocation and single use; the scheme only signs and
  verifies. A missing provider is a refusal to mint or a failed verification, never a silent
  fall-back to the shared secret.

The audit chain's entry hashes and the checkpoint HMAC use the same primitive and the same key
material, kept outside the repository. A detached ML-DSA-87 signature over a checkpoint
(`asl.crypto.pqc_audit`) makes that anchor non-repudiable when one is produced; the evidence gate's
report does not emit one yet, so its shipped anchor is HMAC-only. The per-entry chain stays HMAC because
4,627 bytes per entry would add gigabytes to a 700-agent chain, while the per-entry property that
matters is integrity. Signature domains are separated (token, attestation, checkpoint), so a
signature over one artifact cannot be replayed as another.

### Size

`src/asl/core/*.py` is **3,071 lines** across 11 modules, over the 3,000-line budget enforced by
`tests/test_core_boundary.py::test_core_stays_under_the_line_budget`, so that test fails on this
checkout; the boundary inspector measures the same 3,071 and the gate fails on it. The signed
`docs/boundary-ceiling-report.json` still carries 3,047 lines from before the directory-fsync change
(see [docs/boundary-ceiling-report.md](boundary-ceiling-report.md)). Invariant-by-invariant test
mapping is in [docs/invariants.md](invariants.md).

### What the core does not do

The core is wired into the mediated path: a range gateway holds one `TokenAuthority`, and
`MediatedEgress` verifies and consumes a token for every request. What the core deliberately does
not do is implement a signature primitive (injected from `asl.crypto`), own key custody (an
operational control), or claim FIPS validation for the provider -- the `cryptography` module is
not a FIPS-validated module, and `docs/claims.md` says so.

## Size against the <3,000-line budget

Measured with `wc -l` over `src/asl`, `__pycache__` excluded:

| Module | Lines | Role |
|---|---|---|
| `policy/` | 410 | authorize: rules, fail-closed evaluation, path sanitizer |
| `vault/` | 152 | secret storage/injection (no tokens yet) |
| `audit/` | 275 | append-only log, chain verify, replay |
| `safety/` | 521 | kill: kill switch, circuit breaker, supervisors, decoys |
| `state.py`, `config.py`, `models.py` | 184 | state dir, config, request/response models |
| **candidate trusted core** | **1,542** | inside budget |
| `gateway/` (8 files) | 773 | *not counted*: holds decisions that belong in the core |
| `sandbox/` (3 files) | 795 | *not counted*: backends, the enforcement the core asks for |

## The four primitives

### authorize
`PolicyEngine.evaluate` — [src/asl/policy/engine.py:75](../src/asl/policy/engine.py#L75);
deny-by-default at `:92`, unparseable YAML raises instead of skipping (`:60`), a missing policy
directory yields an empty rule set, which denies (`:48`). Path decisions go through
`SecuritySanitizer` ([src/asl/policy/sanitize.py](../src/asl/policy/sanitize.py)).
Tests: `tests/test_policy.py`, `tests/test_sanitize.py`, `tests/test_properties.py`.

A second, unconnected decision point exists at
[src/asl/gateway/enterprise_core.py:55](../src/asl/gateway/enterprise_core.py#L55)
(`evaluate_action`). It is not called by `Gateway.process_tool_call`.

### mint
**NOT IMPLEMENTED.** There is no capability token: no `Token`/`Capability` class exists under
`src/`. What is present instead:
- `VaultManager` — AES-GCM encrypt/decrypt ([src/asl/vault/store.py:45](../src/asl/vault/store.py#L45)).
  Real crypto, but no expiry, no `agent_id`+`run_id` binding, no single-use.
- Approval binding — plain `sha256(agent:tool:args)`
  ([src/asl/approval/queue.py:58](../src/asl/approval/queue.py#L58)). Called a "cryptographic
  binding" in code comments; it is an integrity check, not a signature — anyone who can write the
  queue row can recompute it. Single-use consumption is real and CAS-based (`:135-157`).
  Tests: `tests/test_approval.py`, `tests/test_vault.py`.

### audit
Append at [src/asl/audit/logger.py:49](../src/asl/audit/logger.py#L49); the chain is
`sha256(entry_json + prev_hash)` (`:74`) — **unkeyed**, so an attacker who can rewrite the file can
forge a locally consistent chain. The checkpoint uses HMAC-SHA256 and truncation counting
(`logger.py:88-94`, [src/asl/audit/verify.py:59](../src/asl/audit/verify.py#L59)).
Tests: `tests/test_audit.py`, `tests/test_audit_truncation.py`.

The checkpoint key is read from `DevLocalSecretsBackend` — a plaintext `.dev_secrets.env` in the
same state directory as the log itself ([src/asl/state.py:44](../src/asl/state.py#L44)), while
`logger.py:30` claims the OS keyring. Off-box anchoring is `ssh user@host "cat >> path"`
([src/asl/cli.py](../src/asl/cli.py)); the anchor it ships (`count,head`) is now
compared with the local chain's prefix by `asl verify --witness-remote`, so the
claim the sink supports is the claim that is checked. **UNTESTED against a real
remote host**: the tests mock ssh and assert the argv, the sink validation and the
verdict, not a live anchor round-trip. `tests/test_assume_breach.py:39-44` is a stub
whose body is `pass`.

A second, unwired ssh anchoring path exists in [src/asl/audit/export.py:316](../src/asl/audit/export.py#L316)
(`anchor_witness_ssh`): it validates only that the destination contains a colon and
builds `["ssh", user_host, "cat >> …"]` without `--`, `BatchMode` or
`StrictHostKeyChecking`, so a destination whose user part begins with `-` is still
ssh-option injection there. Nothing in the CLI or the gateway calls it
(`anchor_witness` has no production caller) — found while fixing the CLI path, left
unfixed as out of Group 5 scope.

### kill
Every independent path found in the tree, with what is proven:

| # | Path | Location | Status |
|---|---|---|---|
| 1 | Local kill switch flag | `safety/kill_switch.py:114,128` | tested, `tests/test_kill_switch_race.py` |
| 2 | Distributed kill switch | `safety/kill_switch.py:20,47` | tested |
| 3 | Circuit breaker trip | `safety/circuit_breaker.py:26,41` | tested, `tests/test_safety.py` |
| 4 | Hyper-V dead-man lease | `safety/hyperv_kill.py:91,114,154` | lease logic tested (`tests/test_hyperv_kill.py`), and `enforce_all` builds supervisors at `:161`; **real `Stop-VM` UNTESTED** — every test injects `kill_fn`, and no gateway/CLI path calls it (run as `python -m asl.safety.hyperv_kill`) |
| 5 | Docker container kill | `safety/supervisor.py:38-53` | `LeaseSupervisor` is constructed only by `tests/test_eval_scenarios.py`, never by the gateway. **UNTESTED here** (no Docker), and `:53` prints "HARD KILL executed" even when the `docker` binary is absent |
| 6 | Windows job-object terminate | `sandbox/process.py:296-298` | tested where the console permits job objects, `tests/test_sandbox_process.py` |
| 7 | POSIX process-group kill | `sandbox/process.py:528,542` | tested on POSIX; skipped on Windows |
| 8 | Windows process-tree kill | `sandbox/process.py:513-517` | tested |
| 9 | Output-cap / timeout watchdog | `sandbox/process.py:560-578` | tested |
| 10 | Honeytoken touch | `safety/honeytokens.py:32` | activates the kill switch, but `HoneytokenManager` is never instantiated in `src/` or `tests/`; `tests/test_honeytokens.py` is two explicit skips — **UNTESTED** |
| 11 | Decoy-port probe | `safety/host_decoy.py:38` | same shape: `HostDecoy` has no call site anywhere — **UNTESTED** |
| 12 | Enterprise kill backend | `gateway/enterprise_core.py` | **NOT IMPLEMENTED** — the in-memory adapter `FastKill.hard_kill` is `pass` (`gateway/app.py:19`), and `FastAudit.verify_chain` returns `True` unconditionally (`gateway/app.py:23`). Load-test only; must never be selected by a production config |

Paths 1-3 are flags the gateway consults; 4-9 are the ones that actually stop compute.

## Gaps that break the boundary

1. **No privilege separation.** Every kill path and the vault are ordinary method calls in the same
   process and same user as the gateway. `tests/test_assume_breach.py:27` asserts — only when
   `killswitch.db` already exists — that an agent running as the host user can *write* the
   kill-switch database, and its companion "cover tracks" test (`:39`) is a `pass` stub. Today
   "the agent cannot exceed its permissions" is a code-path property, not a privilege property.
2. **The Docker-free backend is not on the execution path.** `ProcessSandbox` has no production call
   site; [src/asl/gateway/core.py:214](../src/asl/gateway/core.py#L214) still routes `exec` to
   `DockerSandbox`. The environment scrubber (`process.py:119-129`) therefore does not gate real
   agent runs yet.
3. **Unknown `agent_id` skips authentication.** [src/asl/gateway/core.py:126](../src/asl/gateway/core.py#L126)
   guards the constant-time compare with `if expected_hash:`, so an identity absent from the
   registry is never checked.
4. **Fail-open default in the enterprise PDP.** [src/asl/policy/models.py:55-62](../src/asl/policy/models.py#L55-L62)
   sets `RiskTier.LOW -> FailMode.OPEN`, so a policy-evaluation error *allows* LOW-risk calls. This
   contradicts the fail-closed rule and is deliberately left for the P1 core rework rather than
   patched underneath the running suite.
5. **OIDC is a mock.** `enterprise_auth.py:31` base64-decodes a JWT and never verifies its signature.
6. **`RBACRole` is inert.** Parsed from policy files (`policy/models.py:65`); no rule consults a role.
7. **Nonce replay cache is unbounded and process-local** (`gateway/auth.py:7`), with no TTL.
8. **`asl verify` / `asl witness` are shadowed.** `cli.py` registers `verify` twice (`:117`, `:385`)
   and `witness` twice (`:131`, `:343`); Click keeps the last registration, so the documented
   `asl verify --witness <hash>` in `docs/witness.md` is unreachable.
9. **A user-visible message claims containment that did not happen.** `start_episode` prints
   "Deploying ephemeral sandbox / Starting tripwires / Activating dead-man lease supervisor"
   ([src/asl/evalkit/control_plane.py:60-62](../src/asl/evalkit/control_plane.py#L60-L62))
   and returns — it deploys nothing. Any operator reading that line believes the episode is
   contained.

## Order of work this unlocks (P1)

Each item is scoped so it can land with its own test, and none of them are optional if the
containment claim is to survive an adversary that can read this file:

1. Move the decision out of `gateway/` into `policy/` behind one entry point, and make an unknown
   `agent_id` a denial (gap 3) instead of a bypass.
2. Implement the capability token: sign, bind to `agent_id` + `run_id` + argument hash, expire,
   single-use, and *verify on every gated call*. Then delete the phrase "cryptographic binding"
   from `approval/queue.py` and use the real thing.
3. Put `ProcessSandbox` on the execution path (gap 2) so the environment scrub and the tree kill
   protect actual runs, and make `DockerSandbox` one backend among several rather than the only one.
4. Move the kill switch, the lease file and the checkpoint key out of anything the sandboxed user
   can write (gap 1): separate user, or a supervisor the agent cannot signal.
5. Replace `FailKill`/`FastAudit` with explicit "these are load-test doubles" guards so a config
   typo cannot install a no-op kill path, and fix the `FailMode.OPEN` default for LOW risk (gap 4).
6. Make `honeytokens` / `host_decoy` / `LeaseSupervisor` reachable from the gateway, or delete them;
   dead detectors are worse than none, because the docs read as if they fire.

## What is actually claimed

That the gateway denies what policy denies, that a denied action produces an audited refusal, and
that paths 1-3 and 6-9 stop compute on the platforms their tests run on — nothing more. No claim is
made about an escaped agent process or off-box attestation, because none of those have a passing
test.

The one exception is the P1a core above: token binding, single-use consumption, fail-closed
verification, a tamper-evident chain and the exportable checkpoint *are* claimed, and each is mapped
to a passing test in [docs/invariants.md](invariants.md). They are claims about the core as a
library — nothing on the live gateway path calls it yet (see "What the core does not yet do").

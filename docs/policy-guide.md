# Policy Guide

ASL policies are defined in JSON or YAML.

- **Default Deny:** If an action isn't strictly allowed, it is blocked.
- **Strict Canonicalization:** Any Windows path with invalid colons, UNC `\\?\` prefixes, or trailing spaces will raise a `ValueError`.
- **Egress Allowlist:** Only specific external IPs/domains are permitted.

## Evaluation order

Rules are matched across every policy file in the directory (files load in
sorted order), and the result does not depend on that order. Any matching rule
wins in this precedence:

1. `deny`
2. `require_approval`
3. `allow`

If nothing matches, the call is denied by default.

**Do not write a catch-all `tool: "*"` deny rule.** Because any matching DENY
beats every matching ALLOW, a wildcard deny silently blocks every allow rule in
the same directory -- including the ones that were supposed to open it up.
Default deny is already the engine's behaviour when no rule matches, so an empty
`rules: []` file is the correct way to express it. Write narrow DENY rules for
what must never run, and ALLOW rules for what may.

To configure, edit `~/.asl/policy/default.yaml` and set explicit constraints.

## Secret grants (`secret_access`)

Tool arguments may contain `{{secret:KEY}}` placeholders. The gateway expands them
only when the policy grants that **tool** that **key**, so allowing a tool to run
and allowing it to spend a credential are two separate decisions:

```yaml
version: "1.0"
name: payments

rules:
  - id: allow-exec
    match: { tool: "exec" }
    action: allow

secret_access:
  - tool: "exec"            # exact name or glob, same syntax as match.tool
    keys: ["stripe_key"]    # exact vault key names; no globs
```

- **No `secret_access` section means no secret is ever expanded.** An allowed tool
  that names a key no rule grants is refused with `Secret injection failed`; the
  placeholder is never handed to the tool as a value.
- The gateway opens the vault named by `ASL_VAULT_KEY` / `vault_path`. With no key
  configured there is nothing to expand, so a call that names any secret is refused
  the same way rather than executed with a literal `{{secret:...}}` in its arguments.
- `keys` are exact names. `keys: ["*"]` is not a wildcard -- it is a key literally
  named `*`, which will not match anything.
- A grant for `tool: "*"` applies to every tool; prefer naming the tool.
- Refusals are indistinguishable: a key that does not exist and a key that exists
  but is not granted produce the same message, and the vault is consulted in both
  cases. Probing names to enumerate a vault returns nothing.
- Anything the agent did manage to spend is redacted from the result in raw, hex,
  base64 (standard and URL-safe, padded and unpadded) and URL-encoded forms before
  it leaves the gateway.

### Where the grant sits in the decision

A grant is a second key on the same door, not a shortcut through it:

- Rule evaluation runs first (`allow` / `require_approval` / `deny`, with
  `deny > require_approval > allow` across every policy file). A tool that is not
  allowed to run never reaches injection, so no `secret_access` rule can smuggle a
  call past a DENY.
- Injection happens after that decision, on the argument tree the decision was made
  about -- the same canonicalised, digest-checked tree, so a placeholder cannot be
  swapped in after the policy has looked away.
- `require_approval` does not imply a grant. An operator approving a call approves
  the action; the (tool, key) pair is still checked against `secret_access` when the
  arguments are expanded, and an ungranted pair is still refused.
- Grants are additive and order-independent, like rules: any `secret_access` entry
  in any policy file that matches the tool glob and names the key exactly is a
  grant. There is no "deny this grant" form -- remove the rule instead.

### Creating the keys a grant names

The names in `secret_access` are vault entries, and the vault is keyed by
`ASL_VAULT_KEY` (a base64 32-byte master key, from the environment only -- never an
argument, because a key on a command line lands in the process list and shell history):

```bash
export ASL_VAULT_KEY=$(python -c "import secrets,base64;print(base64.b64encode(secrets.token_bytes(32)).decode())")
asl vault set stripe_key      # reads the value with a hidden prompt, never from argv
asl vault list                # key names only; values are never listed
asl vault rotate-key          # re-seals every row; aborts without writing if any row will not open
```

With no `ASL_VAULT_KEY`, the gateway has no vault: a call that names any secret is
refused with `Secret injection failed` rather than executed with a literal
`{{secret:KEY}}` in its arguments.

### What the operator is told, and what the agent is told

- The agent gets one fixed string, `Secret injection failed`, for every refusal:
  ungranted key, missing key, over-depth placeholder tree, unopenable vault row. It
  never learns which of those happened, and never sees a value or an exception text.
- The gateway log gets the names and the reason -- tool, key, whether the key
  existed -- and never the secret material. That is where a denied grant is
  investigated.
- A secret that *was* spent is registered with the redactor at the moment of
  injection, so it is stripped from the result in every encoding before the output
  channel sees it.

Re-keying a vault is an operator action: `asl vault rotate-key` reads the new
base64 master key from `ASL_VAULT_NEW_KEY` (or prompts for it) and re-seals every
row in place, aborting without a write if any row will not open.

## Execution: where the command runs, and what a refusal costs

A policy decision is not an execution. After the rules, any required approval and
the secret grants, the call still needs an executor, and ASL will only use one it
can confine. **There is no mock executor and no fallback result.** Every call ends
in one of three states, and each says so:

| State | What the agent sees |
|-------|---------------------|
| executed | the real output, with everything it spent redacted |
| refused by the selected backend | `success: false`, `Command refused by the sandbox backend` |
| nothing here can carry the call out | **`HTTP 501 Tool execution not implemented by this proxy`** |

The last row is what an unexecutable call used to be: a `200` whose `result` was a
mock string nobody had produced, which every test, report and human approval
downstream of it then reasoned about as if it were an outcome. Hardening item 5.5
removed that path; `ToolNotImplementedError` is now the only way a call can be
unexecutable, and it is raised for the two cases where there genuinely is nothing
to run -- arguments that are not a mapping, and a call with no `cmd`.

A backend that is *available but cannot confine this run* does not answer 501; it
refuses, and the refusal is reported as a refusal: the host cannot enforce the
resource caps, the pinned image has no docker to start it, the state directory
overlaps the working tree. The reason -- which names host paths and capabilities --
goes to the operator log, never to the caller.

The backend is operator configuration, evaluated in this order and never chosen by
the agent's request:

1. `ASL_UNSAFE_LOCAL=true` -- `LocalExecutor`. The agent's command line runs on
   the host with **no confinement at all**: no resource cap, no scrubbed
   environment, no filesystem boundary. It logs a warning, and the report
   generator marks a run that used it `UNSAFE`. It is a development escape hatch,
   and no shipped `Dockerfile`, `deploy/`, `contrib/` or workflow sets it -- there
   is a repository test that fails if one ever does.
2. `ASL_SANDBOX_IMAGE_DIGEST=sha256:…` -- the pinned container: `--network none`,
   read-only rootfs, unprivileged user. If the host has no docker, the call is
   refused. Asking for a container and then silently running on the host would let
   the run claim a containment it never had.
3. Neither set (the default) -- `ProcessSandbox`, confined by this OS's own
   primitives: job objects / rlimits, scrubbed environment, wall-clock and output
   caps. It refuses to start when the host cannot enforce the limits it was asked
   to hold.

What the agent is told: `501` or `Command refused by the sandbox backend`, both in
fixed words, with no backend name, no host path and no exception text. What the log
is told: the tool, the backend that was selected, and the reason it refused.

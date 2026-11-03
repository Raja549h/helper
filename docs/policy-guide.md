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

Re-keying a vault is an operator action: `asl vault rotate-key` reads the new
base64 master key from `ASL_VAULT_NEW_KEY` (or prompts for it) and re-seals every
row in place, aborting without a write if any row will not open.

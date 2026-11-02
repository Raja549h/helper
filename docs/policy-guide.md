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

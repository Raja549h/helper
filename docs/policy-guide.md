# Policy Guide

ASL policies are defined in JSON or YAML.

- **Default Deny:** If an action isn't strictly allowed, it is blocked.
- **Strict Canonicalization:** Any Windows path with invalid colons, UNC `\\?\` prefixes, or trailing spaces will raise a `ValueError`.
- **Egress Allowlist:** Only specific external IPs/domains are permitted.

To configure, edit `~/.asl/policy/default.yaml` and set explicit constraints.

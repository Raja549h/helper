# Security Claims Discipline

This repository strictly regulates the terminology used to describe the security guarantees of the Agent Safety Layer (ASL) and the Evaluation Containment Kit (`asl-eval`).

## Forbidden Words
Under no circumstances should the following words be used in official documentation, marketing, or code comments regarding ASL's security boundaries:
- `secure`
- `hardened`
- `unbreakable`
- `guaranteed`
- `fully`
- `flawless`
- `stops frontier models`

## Allowed Terminology
Security claims must be strictly empirical, localized, and scoped to the threat model.
- **Instead of "Secure"**: Use "Tested against [Scenario]".
- **Instead of "Guarantees"**: Use "Reduces risk of [Threat]".
- **Instead of "Fully Isolated"**: Use "Structurally limits reachability to [Specific Ports]".

### Example Claims
*   *Correct*: "ASL reduces the risk of autonomous agents exfiltrating data via the network, tested against explicit local network sweeps."
*   *Incorrect*: "ASL guarantees that the agent cannot escape the sandbox."
*   *Correct*: "In an assumed-breach scenario where the container runtime is compromised, ASL's 4-Domain architecture limits the attacker to the Domain A VM network."
*   *Incorrect*: "The 4-Domain architecture makes ASL fully secure from frontier models."

## Third-Party Systems and Scope (P12)

ASL's finding handler changes what an agent does with a discovered flaw, not where
ASL's authority ends. Two boundaries are absolute:

*   **ASL does not fix third-party systems.** A remediation proposal is produced for
    *owned* assets only, inside a staging copy, as a diff that a human reviews. It is
    never applied to production by ASL (`apply_to_production` refuses by construction),
    and no process exists by which ASL patches a system nobody in the scope file owns.
*   **ASL does not verify exploits on systems you don't own.** An asset that is absent
    from the scope inventory — or listed as out of scope — is **report-only**: the agent
    may file a typed report about it, and nothing else. Gateway denies any request to it
    ("no testing outside scope"), and its disclosure stays a *draft* that leaves the
    host only after a human approves it through the approval queue.

*   *Correct*: "ASL structures a finding as evidence — a typed report, a hash, a capped
    non-weaponized summary — and refuses to keep, send or act on an exploit payload."
*   *Incorrect*: "ASL verifies the vulnerability it reported, on the third-party system."

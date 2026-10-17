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

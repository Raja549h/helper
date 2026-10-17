# Agent Safety Layer (ASL)

ASL reduces risk when running autonomous AI agents by applying a fail-closed, policy-driven verification layer around agent actions. It is designed to mitigate unauthorized access, sandbox escapes, and unintended spending.

## Quickstart (Demo Agent)
```bash
pip install -e .
asl start-gateway &
asl-demo-agent --prompt "List files in the workspace"
```

## Claims Discipline
We do not claim this software guarantees perfect security, nor do we state that the sandbox is impenetrable or flawless. 
It is tested against specific, known edge cases (like Windows UNC paths, NTFS Alternate Data Streams, and basic TOCTOU races) and is built to fail closed. Operators must review the Threat Model and Limits.

## Documentation
- [Threat Model](docs/threat-model.md)
- [System Limits](docs/limits.md)
- [Project Status](STATUS.md)
- [Policy Guide](docs/policy-guide.md)
- [Privacy](docs/privacy.md)

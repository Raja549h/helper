# Windows Hyper-V Reference Architecture

This architecture relies on the scripts in this directory's `scripts/` to establish a strict boundary on a single Windows host.

The dead-man supervisor has one implementation and one entry point: `python -m asl.safety.hyperv_kill` (source at `src/asl/safety/hyperv_kill.py`). `scripts/04-supervisor-task.ps1` registers it as a SYSTEM scheduled task; there is no contrib copy of the module to keep in sync.

## Architecture Guidelines
1. **Network**: Use an Internal Virtual Switch without NAT. The Windows host must enforce `New-NetFirewallRule` default-deny on the switch's subnet.
2. **VM Configuration**: Disable all Hyper-V Integration Services (Clipboard, File sharing, KVP exchange).
3. **Control Plane**: The ASL Gateway (`mcp.py`) runs on the Windows Host. The VM can only reach port `8000`.
4. **Offline Dependencies**: The VHDX must be pre-baked with all required LLM tools and libraries. Do not mount host directories.

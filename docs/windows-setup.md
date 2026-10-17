# Windows Setup and Hardening

The Agent Safety Layer (ASL) uses the local Windows environment carefully. Note that Windows file ACLs and the OS Credential Manager **do not** protect against malicious processes running as the exact same user. True isolation requires a sandbox container boundary (Docker/WSL2 or a Hyper-V VM).

## Pre-requisites
- **Docker Desktop**: Required for isolation tests and actual sandbox capabilities. 
- **WSL2**: Recommended as the backend for Docker Desktop. 

## State Directory ACLs
Currently, your state directory (`%LOCALAPPDATA%\asl`) has the following inherited ACLs:
- `NT AUTHORITY\SYSTEM`: Full Control
- `BUILTIN\Administrators`: Full Control
- `[Current User]`: Full Control

Since the ASL CLI runs as the current user, it has full control. A maliciously instructed agent running locally (without a container) *as the current user* can modify this directory unless explicitly sandboxed.
Always use `--unsafe-local` explicitly when you intend to bypass Docker isolation.

## Advanced Container Runtimes (gVisor & VM Tier)

### gVisor inside WSL2
If you want enhanced syscall isolation on Windows via Docker:
1. Ensure you are using the WSL2 backend for Docker Desktop.
2. Inside your WSL2 Ubuntu distro, install `runsc` (gVisor).
3. Configure `/etc/docker/daemon.json` inside WSL to use `runsc`.
4. ASL will automatically use this runtime if configured as default in Docker.

*Note: Automated tests for gVisor are skipped/marked UNTESTED if WSL2 or Docker are not present on the host.*

### Hyper-V VM Tier
For enterprise-grade absolute isolation, use a dedicated Hyper-V Virtual Machine rather than WSL2/Docker containers.
To set this up manually:
1. Open PowerShell as Administrator.
2. Run `Enable-WindowsOptionalFeature -Online -FeatureName Microsoft-Hyper-V -All`.
3. Provision an Ubuntu VM and run ASL's endpoint from within the VM.
*(Automated provisioning of this is not implemented; it is an architectural reference).*

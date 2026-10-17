import pytest
from unittest.mock import patch

from asl.sandbox.docker import DockerSandbox

@pytest.mark.docker
def test_docker_sandbox_run(tmp_path):
    workdir = tmp_path / "work"
    workdir.mkdir()
    result = DockerSandbox.run_tool_command("alpine", "echo hello", workdir=str(workdir))
    assert "hello" in result

@pytest.mark.docker
def test_docker_sandbox_timeout():
    result = DockerSandbox.run_tool_command("alpine", "sleep 100")
    assert "timed out" in result

@pytest.mark.docker
def test_docker_sandbox_error():
    result = DockerSandbox.run_tool_command("alpine", "badcmd")
    assert "Error (code" in result or "not found" in result


def test_sandbox_guard_rejects_state_dir():
    from asl.sandbox.docker import check_mount_overlap, SandboxGuardError
    from asl.state import get_state_dir
    state_dir = get_state_dir()
    import pytest
    with pytest.raises(SandboxGuardError):
        check_mount_overlap(str(state_dir))
        
def test_sandbox_guard_rejects_insecure_mounts():
    from asl.sandbox.docker import DockerSandbox, SandboxGuardError
    import pytest
    # docker.sock
    with pytest.raises(SandboxGuardError, match="Insecure sandbox config requested"):
        DockerSandbox.run_tool_command("alpine", "ls", workdir="/var/run/docker.sock")
        
    # privileged
    with pytest.raises(SandboxGuardError, match="Insecure sandbox config requested"):
        DockerSandbox.run_tool_command("alpine", "ls", workdir="--privileged")

import os
@pytest.mark.skipif(os.name != 'nt', reason="Windows specific mount guards")
def test_windows_docker_mount_guards(monkeypatch):
    from asl.sandbox.docker import check_mount_overlap, SandboxGuardError
    monkeypatch.setenv("USERPROFILE", "C:\\Users\\TestUser")
    
    with pytest.raises(SandboxGuardError, match="Cannot mount Docker named pipe"):
        check_mount_overlap("//./pipe/docker_engine")
        
    with pytest.raises(SandboxGuardError, match="Cannot mount WSL filesystem paths"):
        check_mount_overlap("\\\\wsl$\\Ubuntu")
        
    with pytest.raises(SandboxGuardError, match="Cannot mount entire drive"):
        check_mount_overlap("C:\\")
        
    with pytest.raises(SandboxGuardError, match="Cannot mount user profile directory"):
        check_mount_overlap("C:\\Users\\TestUser")
        
    with pytest.raises(ValueError, match="REJECTED: Path traversal"):
        check_mount_overlap("C:\\Users\\TestUser\\..\\TestUser")
        
    with pytest.raises(SandboxGuardError, match="Cannot mount parent of user profile directory"):
        check_mount_overlap("C:\\Users")

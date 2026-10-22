import pytest

from asl.sandbox.docker import DockerSandbox


@pytest.mark.docker
def test_sandbox_network_isolation_to_host():
    """
    Test that the sandboxed process cannot reach the host using host.docker.internal.
    """
    cmd = "wget -qO- --timeout=2 http://host.docker.internal || curl -s --max-time 2 http://host.docker.internal || echo FAILED_TO_REACH"
    result = DockerSandbox.run_tool_command("alpine", cmd)
    assert "FAILED_TO_REACH" in result or "timed out" in result or "Error" in result


@pytest.mark.docker
def test_sandbox_network_isolation_to_gateway():
    """
    Test that the sandboxed process cannot reach the default docker gateway.
    """
    cmd = "wget -qO- --timeout=2 http://172.17.0.1 || curl -s --max-time 2 http://172.17.0.1 || echo FAILED_TO_REACH"
    result = DockerSandbox.run_tool_command("alpine", cmd)
    assert "FAILED_TO_REACH" in result or "timed out" in result or "Error" in result


@pytest.mark.docker
def test_sandbox_cannot_reach_ollama():
    """
    Test that the sandboxed process cannot reach local Ollama port (11434).
    """
    cmd = "nc -z -w 2 host.docker.internal 11434 || echo FAILED_TO_REACH"
    result = DockerSandbox.run_tool_command("alpine", cmd)
    assert "FAILED_TO_REACH" in result or "timed out" in result or "Error" in result

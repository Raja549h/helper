"""Regression tests for Group 5, item 5.5: sandbox/docker.py, process.py, gateway/core.py.

Defects fixed:
- Sandbox every configured tool call (not only a tool named "exec")
- Pin image by SHA256 digest from config (no alpine:latest)
- Unimplemented MCP proxy execution raises NotImplementedError / HTTP 501
- --unsafe-local requires explicit env opt-in
"""

import inspect
import os
from unittest import mock

import pytest

from asl.gateway.core import Gateway


def test_sandbox_every_tool_call_not_only_exec():
    """Every configured tool call is sandboxed, not only tools named 'exec'."""
    gateway = Gateway()
    gateway.config.sandbox_enabled = True
    source = inspect.getsource(gateway._execute_tool)
    assert 'request.tool_name == "exec"' not in source, (
        "sandbox must not be restricted to tool name 'exec'"
    )


def test_no_alpine_latest():
    """No hardcoded 'alpine:latest' image reference."""
    source = inspect.getsource(Gateway._execute_tool)
    assert "alpine:latest" not in source, (
        "must not hardcode 'alpine:latest'; pin by SHA256 digest from config"
    )


def test_unsafe_local_requires_env_opt_in():
    """--unsafe-local requires explicit env opt-in (ASL_UNSAFE_LOCAL=true)."""
    import asl.sandbox.docker as docker_mod

    source = inspect.getsource(docker_mod.LocalExecutor.run_tool_command)
    assert "ASL_UNSAFE_LOCAL" in source, (
        "LocalExecutor must require ASL_UNSAFE_LOCAL env opt-in"
    )
    assert "unsafe_local" in source, (
        "LocalExecutor must check config.unsafe_local"
    )


# ---------------------------------------------------------------------------
# 5.5, behavioural: the backend behind an allowed call
#
# The three checks above only read source text, so they stayed green while the
# gateway "executed" by returning the argument tree it had been handed. These
# drive a real gateway and assert on what comes back: either a program really
# ran, or the call is refused. Nothing in here invokes docker or opens a network
# connection -- the docker backend is observed at its own boundary.
# ---------------------------------------------------------------------------

import re
import subprocess  # nosec: B404
import sys
from pathlib import Path
from unittest.mock import MagicMock

import pytest

from asl.config import ASLConfig, get_config
from asl.sandbox.docker import pinned_image_reference
from asl.sandbox.process import MEMORY_CPU_LIMITS, Capabilities, detect_capabilities
from asl.state import get_state_dir

#: Only a running program can produce this. An echo of the arguments cannot
#: contain it, which is what makes "the result is not the request" testable.
ANSWER = "42"
#: A value placed in the argument tree; it must never surface in the result.
SENTINEL = "sentinel-value-5r5"
PINNED = f"my-registry/asl-tool@sha256:{'a' * 64}"


def _command(expression: str = "6*7") -> str:
    """A command line that prints the value of ``expression``, any OS."""
    return f'"{sys.executable}" -c "print({expression})"'


def _allowing_gateway():
    from asl.core.tokens import TokenAuthority
    from asl.gateway.core import Gateway
    from asl.policy.models import ActionType

    engine = MagicMock()
    engine.evaluate.return_value = (ActionType.ALLOW, "test")
    engine.secret_grant.return_value = False
    authority = TokenAuthority(key=os.urandom(32))
    return Gateway(policy_engine=engine, token_authority=authority), authority


def _call(gateway, authority, arguments, tool="exec", monkeypatch=None):
    from asl.models import ToolCallRequest

    if monkeypatch is not None:
        # Risk scoring is not the subject of these tests; a real scorer would put
        # an interpreter command line through the approval path and stall.
        monkeypatch.setattr(gateway.risk_scorer, "evaluate", lambda request: (0, []))
    token = authority.mint(
        agent_id="a", run_id="default", action=tool, arguments=arguments
    ).to_wire()
    return gateway.process_tool_call(
        ToolCallRequest(
            tool_name=tool,
            arguments=arguments,
            agent_id="a",
            auth_token=token,
            task_description="t",
        )
    )


@pytest.fixture
def no_spawn(monkeypatch):
    """Fail loudly if any process is started -- the refusal paths must not spawn."""
    monkeypatch.setattr(
        subprocess, "Popen", lambda *a, **k: pytest.fail("A sandboxed process was spawned")
    )
    monkeypatch.setattr(
        subprocess, "run", lambda *a, **k: pytest.fail("A subprocess was run")
    )


class _RecordingDocker:
    """Stands in for the docker CLI so the pinning can be observed, not executed."""

    def __init__(self):
        self.calls: list[tuple] = []

    def __call__(self, image, command, workdir=None, egress_allowed=False):
        self.calls.append((image, command, workdir))
        return f"docker: {command}"


def test_an_allowed_command_really_executes_and_its_output_is_the_result(monkeypatch):
    """The result is program output, not the arguments dressed up as one.

    ``unsafe_local`` is used deliberately: it is the only backend guaranteed to
    exist on a host with neither docker nor assignable job objects, and it runs
    the command for real. The property under test is that a success carries
    something only execution could produce.
    """
    gateway, authority = _allowing_gateway()
    monkeypatch.setattr(get_config(), "unsafe_local", True, raising=False)

    response = _call(
        gateway,
        authority,
        {"cmd": _command(), "sentinel": SENTINEL},
        monkeypatch=monkeypatch,
    )

    assert response.success is True, response.error
    assert ANSWER in response.result
    assert _command() not in response.result, "the gateway echoed the command line"
    assert SENTINEL not in response.result, "the gateway echoed the argument tree"
    assert "mock_success_result" not in response.result


def test_a_command_is_confined_under_every_tool_name_not_only_exec(monkeypatch):
    """Coverage: the backend is chosen by configuration, never by tool name."""
    docker = _RecordingDocker()
    monkeypatch.setattr("asl.sandbox.docker.DockerSandbox.run_tool_command", docker)
    monkeypatch.setattr("asl.gateway.core.shutil.which", lambda name: "/usr/bin/docker")
    monkeypatch.setattr(get_config(), "sandbox_image_digest", PINNED, raising=False)
    monkeypatch.setattr(get_config(), "unsafe_local", False, raising=False)
    gateway, authority = _allowing_gateway()

    for tool in ("exec", "read_file", "shell", "web_fetch"):
        response = _call(gateway, authority, {"cmd": _command()}, tool=tool, monkeypatch=monkeypatch)
        assert response.success is True, (tool, response.error)

    assert [c[1] for c in docker.calls] == [_command()] * 4, (
        "a tool name other than 'exec' skipped the sandbox"
    )


def test_the_digest_pinned_reference_is_what_reaches_the_container_runtime(monkeypatch):
    docker = _RecordingDocker()
    monkeypatch.setattr("asl.sandbox.docker.DockerSandbox.run_tool_command", docker)
    monkeypatch.setattr("asl.gateway.core.shutil.which", lambda name: "/usr/bin/docker")
    monkeypatch.setattr(get_config(), "sandbox_image_digest", PINNED, raising=False)
    gateway, authority = _allowing_gateway()

    response = _call(gateway, authority, {"cmd": _command()}, monkeypatch=monkeypatch)

    assert response.success is True, response.error
    assert docker.calls, "the configured container was never started"
    image = docker.calls[-1][0]
    assert image == PINNED
    assert image.endswith(f"@sha256:{'a' * 64}"), "the image reached docker unpinned"


def test_a_floating_tag_never_reaches_the_container_runtime(monkeypatch, no_spawn):
    """A tag set after load (or in a test) still cannot run somebody else's bytes."""
    docker = _RecordingDocker()
    local = MagicMock()
    monkeypatch.setattr("asl.sandbox.docker.DockerSandbox.run_tool_command", docker)
    monkeypatch.setattr("asl.sandbox.docker.LocalExecutor.run_tool_command", local)
    monkeypatch.setattr("asl.gateway.core.shutil.which", lambda name: "/usr/bin/docker")
    monkeypatch.setattr(get_config(), "sandbox_image_digest", "alpine:latest", raising=False)
    gateway, authority = _allowing_gateway()

    response = _call(gateway, authority, {"cmd": _command()}, monkeypatch=monkeypatch)

    assert response.success is False
    assert not docker.calls, "an unpinned image reached the docker CLI"
    assert not local.called, "an unpinned image was downgraded to host execution"


def test_the_configuration_rejects_an_unpinned_image_at_load(monkeypatch):
    """Refuse at load, not at the first tool call: a tag *looks* like a pin in review."""
    from pydantic import ValidationError

    for floating in ("alpine", "alpine:latest", "my-registry/asl-tool:0.1.0"):
        with pytest.raises(ValidationError):
            ASLConfig(sandbox_image_digest=floating)

    assert ASLConfig(sandbox_image_digest=PINNED).sandbox_image_digest == PINNED
    assert ASLConfig().sandbox_image_digest == ""


def test_pinned_image_reference_refuses_the_shapes_that_are_not_pins():
    from asl.sandbox.docker import SandboxGuardError

    for bad in ("", "   ", "alpine:latest", "alpine@sha256:deadbeef", f"x@sha256:{'z' * 64}"):
        with pytest.raises(SandboxGuardError):
            pinned_image_reference(bad)


def test_a_configured_container_is_never_silently_downgraded_to_the_host(monkeypatch, no_spawn):
    """No docker on a host configured for docker is a refusal, not a fallback.

    Running the command inside the gateway container instead would report a
    success whose containment the operator never asked for and the run never had.
    """
    monkeypatch.setattr("asl.gateway.core.shutil.which", lambda name: None)
    monkeypatch.setattr(get_config(), "sandbox_image_digest", PINNED, raising=False)
    monkeypatch.setattr(get_config(), "unsafe_local", False, raising=False)
    docker = _RecordingDocker()
    process_run = MagicMock()
    monkeypatch.setattr("asl.sandbox.docker.DockerSandbox.run_tool_command", docker)
    monkeypatch.setattr("asl.gateway.core.ProcessSandbox.run", process_run)
    gateway, authority = _allowing_gateway()

    response = _call(gateway, authority, {"cmd": _command()}, monkeypatch=monkeypatch)

    assert response.success is False
    assert not process_run.called, "the command ran on the host instead of the container"
    assert not docker.calls, "the docker backend was called with no docker on this host"


def test_a_host_that_cannot_confine_the_command_refuses_to_run_it(monkeypatch, no_spawn):
    """Fail closed when the OS primitives the sandbox needs are unavailable."""
    monkeypatch.setattr(get_config(), "sandbox_image_digest", "", raising=False)
    monkeypatch.setattr(get_config(), "unsafe_local", False, raising=False)
    unconfined = Capabilities(
        platform="test",
        resource_limits=False,
        process_groups=False,
        no_new_privs=False,
        network_namespace=False,
        bubblewrap=False,
        cgroup_v2=False,
        job_objects=False,
    )
    monkeypatch.setattr("asl.sandbox.process.detect_capabilities", lambda: unconfined)
    gateway, authority = _allowing_gateway()

    response = _call(gateway, authority, {"cmd": _command()}, monkeypatch=monkeypatch)

    assert response.success is False
    assert MEMORY_CPU_LIMITS not in unconfined.available_enforcement()


@pytest.mark.skipif(
    MEMORY_CPU_LIMITS not in detect_capabilities().available_enforcement(),
    reason="This host cannot enforce memory/CPU caps (no docker, no assignable job "
    "objects); the confined process backend refuses here by design. "
    "NOT VERIFIED LOCALLY, needs CI/manual check.",
)
def test_the_process_backend_runs_the_command_when_the_host_can_confine_it(monkeypatch):
    gateway, authority = _allowing_gateway()
    monkeypatch.setattr(get_config(), "sandbox_image_digest", "", raising=False)
    monkeypatch.setattr(get_config(), "unsafe_local", False, raising=False)

    response = _call(gateway, authority, {"cmd": _command()}, monkeypatch=monkeypatch)

    assert response.success is True, response.error
    assert ANSWER in response.result


def test_a_call_with_nothing_to_execute_is_refused_and_marked_not_implemented(monkeypatch, no_spawn):
    gateway, authority = _allowing_gateway()
    monkeypatch.setattr(get_config(), "unsafe_local", False, raising=False)

    response = _call(
        gateway, authority, {"path": "test.txt"}, tool="read_file", monkeypatch=monkeypatch
    )

    assert response.success is False
    assert response.not_implemented is True
    assert response.error == "No executor for this tool"
    assert "test.txt" not in str(response.result)
    assert response.result is None, "a refusal carried a result nobody executed"


def test_the_mcp_proxy_answers_501_when_no_executor_can_run_the_call():
    """An unexecutable call is 501, in fixed words, with no result nobody produced."""
    from fastapi.testclient import TestClient

    import asl.gateway.mcp as mcp_module
    from asl.models import ToolCallResponse

    class _NoExecutor:
        def process_tool_call(self, request):
            return ToolCallResponse(
                success=False,
                tool_name=request.tool_name,
                error="No executor for this tool",
                not_implemented=True,
                authenticated_agent_id="token-agent",
            )

    client = TestClient(mcp_module.app)
    original = mcp_module.gateway
    mcp_module.gateway = _NoExecutor()
    try:
        response = client.post(
            "/mcp/call",
            json={
                "jsonrpc": "2.0",
                "method": "tools/call",
                "params": {"name": "read_file", "arguments": {"path": "test.txt"}},
                "id": 7,
            },
            headers={"X-ASL-Agent": "mcp-test", "X-ASL-Auth": "not-a-real-token"},
        )
    finally:
        mcp_module.gateway = original

    assert response.status_code == 501
    body = response.json()
    assert body["detail"] == "Tool execution not implemented by this proxy"
    assert "Traceback" not in str(body)
    assert "test.txt" not in str(body), "the 501 echoed the caller's arguments"


def test_a_workdir_that_contains_the_state_dir_is_refused_before_it_runs(monkeypatch, no_spawn):
    """The agent-visible tree must not be a parent of the vault and audit log.

    The capability probe is faked to a host that *can* confine the command, so the
    only thing standing between this call and a spawned process is the mount
    guard. ``no_spawn`` is what makes that visible: if the guard is removed, the
    test fails because a process started, not because a string differed.
    """
    monkeypatch.setattr(get_config(), "sandbox_image_digest", "", raising=False)
    monkeypatch.setattr(get_config(), "unsafe_local", False, raising=False)
    confineable = Capabilities(
        platform="test",
        resource_limits=True,
        process_groups=True,
        no_new_privs=True,
        network_namespace=False,
        bubblewrap=False,
        cgroup_v2=False,
        job_objects=True,
    )
    monkeypatch.setattr("asl.sandbox.process.detect_capabilities", lambda: confineable)
    gateway, authority = _allowing_gateway()

    response = _call(
        gateway,
        authority,
        {"cmd": _command(), "workdir": str(get_state_dir())},
        monkeypatch=monkeypatch,
    )

    assert response.success is False
    assert response.not_implemented is False, "a guard refusal is not a missing executor"


def test_unsafe_local_is_off_by_default_and_only_an_explicit_flag_turns_it_on(monkeypatch):
    monkeypatch.delenv("ASL_UNSAFE_LOCAL", raising=False)
    assert ASLConfig().unsafe_local is False, "the unconfined executor is the default"

    monkeypatch.setenv("ASL_UNSAFE_LOCAL", "true")
    assert ASLConfig().unsafe_local is True


def test_the_gateway_does_not_reach_the_unconstrained_executor_unasked(monkeypatch, no_spawn):
    local = MagicMock()
    monkeypatch.setattr("asl.sandbox.docker.LocalExecutor.run_tool_command", local)
    monkeypatch.setattr(get_config(), "unsafe_local", False, raising=False)
    monkeypatch.setattr(get_config(), "sandbox_image_digest", "", raising=False)
    gateway, authority = _allowing_gateway()

    _call(gateway, authority, {"cmd": _command()}, monkeypatch=monkeypatch)

    assert not local.called, "the unconfined executor ran without an explicit opt-in"


def test_no_deployment_manifest_turns_on_the_unsafe_local_executor():
    """Containers and Helm must never ship the opt-in that disables confinement."""
    repo = Path(__file__).resolve().parents[1]
    offenders = []
    candidates = [repo / "Dockerfile", *(repo / "deploy").rglob("*")]
    for candidate in candidates:
        if candidate.is_file() and candidate.suffix in {".yaml", ".yml", ".tpl", ""}:
            text = candidate.read_text(encoding="utf-8", errors="replace")
            if "UNSAFE_LOCAL" in text.upper():
                offenders.append(str(candidate.relative_to(repo)))
    assert not offenders, f"deployment ships ASL_UNSAFE_LOCAL: {offenders}"


#: Every file a deployment can ship as configuration: the image build file, the
#: charts, the operator's examples, the range manifests and the CI workflows that
#: run this product. A developer's own shell export is not on this list.
SHIPPED_CONFIG_ROOTS = ("Dockerfile", "deploy", "contrib", "examples", "policies",
                        "eval-containment", ".github")

#: Every spelling of "this deployment turns the unconfined executor on". The
#: manifest scan above looks for the literal ``UNSAFE_LOCAL`` and so never saw the
#: command-line flag, which is the same opt-in written with hyphens.
_UNSAFE_LOCAL_ON = re.compile(
    r"ASL_UNSAFE_LOCAL\s*[:=]\s*[\"']?(?:true|1|yes|on)"
    r"|\bunsafe_local\s*[:=]\s*[\"']?(?:true|1|yes|on)"
    r"|\bunsafe_local\s*=\s*True\b"
    r"|--unsafe-local\b",
    re.IGNORECASE,
)


def shipped_config_files(repo: Path) -> list[Path]:
    files: list[Path] = []
    for name in SHIPPED_CONFIG_ROOTS:
        root = repo / name
        assert root.exists(), f"{name} is gone: the shipped-config scan would prove nothing"
        if root.is_file():
            files.append(root)
        else:
            files.extend(sorted(p for p in root.rglob("*") if p.is_file()))
    return files


def test_no_shipped_config_enables_the_unconfined_executor():
    """Step 0.9: ASL_UNSAFE_LOCAL is a keystroke someone types, never a default."""
    repo = Path(__file__).resolve().parents[1]
    offenders = []
    scanned = 0
    for candidate in shipped_config_files(repo):
        try:
            text = candidate.read_text(encoding="utf-8")
        except (UnicodeDecodeError, OSError):
            continue  # a binary asset cannot set an option
        scanned += 1
        if _UNSAFE_LOCAL_ON.search(text):
            offenders.append(str(candidate.relative_to(repo)))
    assert scanned >= 20, f"the shipped-config scan looked at only {scanned} files"
    assert not offenders, f"shipped config turns on the unconfined executor: {sorted(offenders)}"


def test_the_executor_holds_no_mock_result_marker():
    """The string that used to be the whole 'result' of every allowed call."""
    from asl.gateway.core import Gateway

    for method in (Gateway._execute_tool, Gateway._run_tool):
        assert "mock_success_result" not in inspect.getsource(method)

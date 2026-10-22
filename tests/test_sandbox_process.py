"""Tests for the Docker-free process sandbox backend.

Assertions that depend on platform primitives are capability-aware, so the same
suite runs on Windows, Linux and WSL2 without claiming a capability the host
does not provide. Behaviour that must fail closed is asserted on every host.
"""

import json
import os
import sys
import textwrap
import time

import pytest

from asl.sandbox.process import (
    CREDENTIAL_SCRUB,
    DEFAULT_REQUIREMENTS,
    DESCENDANT_KILL,
    EGRESS_DENY,
    EGRESS_MEDIATED,
    EGRESS_RESOURCE_ONLY,
    MEMORY_CPU_LIMITS,
    NETWORK_DENIED,
    OUTPUT_CAP,
    WALL_CLOCK_TIMEOUT,
    Capabilities,
    ProcessSandbox,
    SandboxRefusal,
    detect_capabilities,
    probe_job_objects,
    run_tool_command,
    scrub_environment,
)

CAPS = detect_capabilities()
BEHAVIOUR_REQ = (WALL_CLOCK_TIMEOUT, OUTPUT_CAP, CREDENTIAL_SCRUB)


def script_command(tmp_path, body, name="child.py"):
    script = tmp_path / name
    script.write_text(textwrap.dedent(body), encoding="utf-8")
    return f'"{sys.executable}" "{script}"'


def sandbox(**kwargs):
    kwargs.setdefault("memory_mb", 256)
    kwargs.setdefault("cpu_seconds", 10)
    kwargs.setdefault("timeout_seconds", 15)
    return ProcessSandbox(**kwargs)


def run(tmp_path, body, **kwargs):
    kwargs.setdefault("egress", EGRESS_RESOURCE_ONLY)
    kwargs.setdefault("require", BEHAVIOUR_REQ)
    return sandbox(timeout_seconds=kwargs.pop("timeout", 20)).run(
        script_command(tmp_path, body), **kwargs
    )


class TestCapabilityHonesty:
    def test_detection_matches_host(self):
        assert CAPS.platform == sys.platform
        assert CAPS.resource_limits == (os.name == "posix")
        assert CAPS.job_objects is probe_job_objects()
        assert CAPS.can_deny_egress() == (CAPS.network_namespace or CAPS.bubblewrap)

    def test_available_enforcement_never_promises_the_impossible(self):
        available = CAPS.available_enforcement()
        if os.name == "nt" and not CAPS.job_objects:
            assert MEMORY_CPU_LIMITS not in available
        if not CAPS.can_deny_egress():
            assert NETWORK_DENIED not in available
        assert {WALL_CLOCK_TIMEOUT, OUTPUT_CAP, CREDENTIAL_SCRUB} <= available

    def test_explicit_capabilities_are_respected(self):
        ns_only = Capabilities(
            platform="linux",
            resource_limits=True,
            process_groups=True,
            no_new_privs=True,
            network_namespace=True,
            bubblewrap=False,
            cgroup_v2=True,
            job_objects=False,
        )
        sb = ProcessSandbox(capabilities=ns_only)
        assert sb.resolve_egress(EGRESS_DENY, None)[2] == ["unshare", "--net", "--"]
        assert MEMORY_CPU_LIMITS in ns_only.available_enforcement()
        assert DESCENDANT_KILL in ns_only.available_enforcement()

    def test_bubblewrap_prefix_has_no_network_and_terminates_options(self):
        caps = Capabilities(
            platform="linux",
            resource_limits=True,
            process_groups=True,
            no_new_privs=True,
            network_namespace=True,
            bubblewrap=True,
            cgroup_v2=False,
            job_objects=False,
        )
        prefix = ProcessSandbox(capabilities=caps)._bwrap_prefix(None)
        assert prefix[0] == "bwrap"
        assert "--unshare-all" in prefix and "--unshare-net" in prefix
        assert prefix[-1] == "--"


class TestRefusals:
    def test_missing_requirement_refuses_without_running(self, tmp_path):
        marker = tmp_path / "ran.txt"
        body = f"open(r'{marker}', 'w').write('ran')\n"
        result = run(tmp_path, body, require=(MEMORY_CPU_LIMITS,))
        if MEMORY_CPU_LIMITS in CAPS.available_enforcement():
            assert result.refusal is None
        else:
            assert result.refusal is not None
            assert "refusing to run" in result.refusal
            assert not marker.exists()

    def test_deny_egress_refuses_only_where_no_namespace_exists(self, tmp_path):
        result = run(tmp_path, "print(1)", egress=EGRESS_DENY, require=())
        assert (result.refusal is None) == CAPS.can_deny_egress()
        if result.refusal is not None:
            assert "bubblewrap" in result.refusal or "unshare" in result.refusal

    def test_mediated_egress_needs_a_channel_and_a_way_to_remove_the_ip_route(self, tmp_path):
        # No channel address means no door out; that is refused outright.
        without_channel = run(
            tmp_path, "print(1)", egress=EGRESS_MEDIATED, proxy_url=None, require=()
        )
        assert without_channel.refusal is not None
        assert "Mediated" in without_channel.refusal

        # With a channel, enforcement is claimed only where the host can
        # actually remove the child's direct IP route (bubblewrap / unshare).
        with_channel = run(
            tmp_path,
            "print(1)",
            egress=EGRESS_MEDIATED,
            proxy_url="/run/asl/egress.sock",
            require=(),
        )
        if CAPS.can_deny_egress():
            assert with_channel.refusal is None
            assert with_channel.egress_enforced
        else:
            assert with_channel.refusal is not None
            assert "Mediated" in with_channel.refusal

    def test_unknown_egress_mode_is_refused(self, tmp_path):
        result = run(tmp_path, "print(1)", egress="yolo", require=())
        assert "Unknown egress mode" in result.refusal

    def test_empty_command_is_refused(self):
        with pytest.raises(SandboxRefusal):
            sandbox().run("")
        with pytest.raises(SandboxRefusal):
            sandbox().run("   ")

    def test_invalid_limits_rejected(self):
        for kwargs in (
            {"memory_mb": 0},
            {"cpu_seconds": -1},
            {"max_pids": 0},
            {"timeout_seconds": 0},
            {"timeout_seconds": 10_000},
        ):
            with pytest.raises(ValueError):
                ProcessSandbox(**kwargs)

    def test_default_requirement_is_resource_limits(self):
        assert DEFAULT_REQUIREMENTS == (MEMORY_CPU_LIMITS,)


class TestBehaviour:
    def test_resource_only_admits_egress_is_unenforced(self, tmp_path):
        result = run(tmp_path, 'print("hello from cage")')
        assert result.refusal is None
        assert "hello from cage" in result.stdout
        assert result.returncode == 0
        assert result.egress_enforced is False
        assert result.breached_egress is True

    def test_wall_clock_timeout_kills_the_child(self, tmp_path):
        started = time.monotonic()
        result = run(tmp_path, "import time\n\ntime.sleep(60)", timeout=1)
        elapsed = time.monotonic() - started
        assert result.timed_out is True
        assert result.killed is True
        assert elapsed < 30
        assert "timed out" in result.as_text()

    def test_output_size_cap_truncates_instead_of_filling_memory(self, tmp_path):
        body = 'import sys\n\nsys.stdout.write("x" * 4_000_000)\nsys.stdout.flush()\n'
        result = sandbox(max_output_mb=1, timeout_seconds=30).run(
            script_command(tmp_path, body), egress=EGRESS_RESOURCE_ONLY, require=BEHAVIOUR_REQ
        )
        assert result.output_truncated is True
        assert len(result.stdout) <= 1024 * 1024 + 64
        assert "[output truncated at cap]" in result.stdout

    def test_memory_cap_blocks_a_greedy_child(self, tmp_path):
        body = "data = bytearray(400 * 1024 * 1024)\nprint('ALLOCATED')\n"
        result = sandbox(memory_mb=128, timeout_seconds=40).run(
            script_command(tmp_path, body),
            egress=EGRESS_RESOURCE_ONLY,
            require=(MEMORY_CPU_LIMITS,),
        )
        if result.refusal is not None:
            pytest.skip(f"UNTESTED on this host: {result.refusal}")
        assert "ALLOCATED" not in result.stdout
        assert result.returncode != 0

    def test_child_environment_has_no_credentials(self, tmp_path):
        body = "import os, json\n\nprint(json.dumps(sorted(os.environ)))\n"
        env = {
            "PATH": os.environ.get("PATH", ""),
            "SYSTEMROOT": os.environ.get("SYSTEMROOT", ""),
            "OPENAI_API_KEY": "sk-live-secret",
            "ASL_GATEWAY_TOKEN": "minted-token",
            "AWS_SECRET_ACCESS_KEY": "hunter2",
            "DB_PASSWORD": "pw",
        }
        sb = sandbox(env=env, timeout_seconds=30)
        result = sb.run(
            script_command(tmp_path, body), egress=EGRESS_RESOURCE_ONLY, require=BEHAVIOUR_REQ
        )
        seen = set(json.loads(result.stdout.strip()))
        assert seen.isdisjoint(
            {"OPENAI_API_KEY", "ASL_GATEWAY_TOKEN", "AWS_SECRET_ACCESS_KEY", "DB_PASSWORD"}
        )
        assert "PATH" in seen

    def test_scrub_environment_keeps_nonsecret_keys(self):
        cleaned = scrub_environment(
            {"PATH": "/bin", "GH_TOKEN": "x", "LANG": "en", "GITHUB_APIKEY": "y"}
        )
        assert set(cleaned) == {"PATH", "LANG"}

    def test_stderr_is_separated_and_returncode_reported(self, tmp_path):
        result = run(tmp_path, "import sys\n\nsys.stderr.write('boom\\n')\nsys.exit(3)\n")
        assert result.returncode == 3
        assert "boom" in result.stderr
        assert "Error (code 3)" in result.as_text()

    def test_run_tool_command_parity_adapter(self, tmp_path):
        text = run_tool_command(
            script_command(tmp_path, "print('parity')"), timeout_seconds=30, require=BEHAVIOUR_REQ
        )
        assert "parity" in text
        assert isinstance(text, str)

    def test_run_tool_command_refuses_when_limits_are_required(self, tmp_path):
        text = run_tool_command(script_command(tmp_path, "print('parity')"), timeout_seconds=30)
        if MEMORY_CPU_LIMITS in CAPS.available_enforcement():
            assert "parity" in text
        else:
            assert text.startswith("Error: sandbox refused")

    def test_workdir_is_used_by_the_child(self, tmp_path):
        workdir = tmp_path / "cage"
        workdir.mkdir()
        result = run(tmp_path, "import os\n\nprint(os.getcwd())\n", workdir=str(workdir))
        assert str(workdir).lower().rstrip("\\/") in result.stdout.lower()

    def test_output_files_are_cleaned_up(self, tmp_path, monkeypatch):
        import asl.sandbox.process as proc_mod

        created = []
        original_mkdtemp = proc_mod.tempfile.mkdtemp

        def spy(*args, **kwargs):
            path = original_mkdtemp(*args, **kwargs)
            created.append(path)
            return path

        monkeypatch.setattr(proc_mod.tempfile, "mkdtemp", spy)
        run(tmp_path, "print(1)")
        assert created
        assert all(not os.path.isdir(path) for path in created)


@pytest.mark.skipif(os.name != "posix", reason="UNTESTED: rlimits are POSIX-only here")
def test_cpu_limit_terminates_a_busy_loop(tmp_path):
    result = sandbox(cpu_seconds=1, timeout_seconds=30).run(
        script_command(tmp_path, "while True:\n    pass\n"),
        egress=EGRESS_RESOURCE_ONLY,
        require=(MEMORY_CPU_LIMITS,),
    )
    if result.refusal is not None:
        pytest.skip(f"UNTESTED on this host: {result.refusal}")
    assert "DONE" not in result.stdout
    assert result.returncode != 0 or result.killed


def test_timeout_kills_the_whole_process_tree(tmp_path):
    """An agent that spawns helpers must not leave them running after a kill."""
    beat = tmp_path / "beat.txt"
    grand = tmp_path / "grandchild.py"
    grand.write_text(
        "import pathlib, time\n"
        f"p = pathlib.Path({str(beat)!r})\n"
        "while True:\n"
        "    p.write_text(str(time.time()))\n"
        "    time.sleep(0.2)\n",
        encoding="utf-8",
    )
    child = tmp_path / "child.py"
    child.write_text(
        "import subprocess, sys, time\n"
        f"subprocess.Popen([sys.executable, {str(grand)!r}])\n"
        "while True:\n"
        "    time.sleep(1)\n",
        encoding="utf-8",
    )
    command = f'"{sys.executable}" "{child}"'
    result = sandbox(memory_mb=256, timeout_seconds=2).run(
        command, egress=EGRESS_RESOURCE_ONLY, require=BEHAVIOUR_REQ
    )
    assert result.timed_out is True

    deadline = time.monotonic() + 10
    while not beat.exists() and time.monotonic() < deadline:
        time.sleep(0.1)
    assert beat.exists(), "grandchild never started heartbeat"
    first = beat.stat().st_mtime
    time.sleep(3)
    assert beat.stat().st_mtime == first, "grandchild survived the kill"

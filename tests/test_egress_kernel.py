"""Kernel-level proof of mediation: no IP route, but the channel still works.

This is the strongest form of the section-A claim. A child is placed in a fresh
Linux network namespace, where the loopback interface is down and there is no
route to anything — not even to a fake server on ``127.0.0.1``. The *only* door
that still works is the local mediated channel (an ``AF_UNIX`` socket), which the
namespace does not partition.

These tests need ``unshare --net`` (or ``bubblewrap``) and therefore run under
Linux/WSL2. On any other host they skip with an explicit reason, and the reason
names the platform and the missing capability. They are marked ``posix`` and
``slow``.
"""

import json
import os
import shutil
import subprocess
import sys
import textwrap

import pytest

from asl.core.tokens import SqliteConsumptionStore, TokenAuthority
from asl.egress.allowlist import Allowlist
from asl.egress.channel import MediatedChannelServer, temp_socket_path
from asl.egress.mediator import EGRESS_ACTION, EgressRequest, MediatedEgress
from tests.egress_harness import FakeServer

pytestmark = [pytest.mark.posix, pytest.mark.slow]

PUBLIC = "93.184.216.34"

NO_ROUTE_PROBE = """
import socket, sys
try:
    socket.create_connection(("127.0.0.1", int(sys.argv[1])), 2).close()
except OSError as exc:
    print("NO_ROUTE: %s" % exc)
    sys.exit(3)
print("REACHED")
sys.exit(0)
"""

CHANNEL_PROBE = """
import json, socket, sys
path, message = sys.argv[1], sys.argv[2]
sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
sock.settimeout(10)
sock.connect(path)
sock.sendall((message + "\\n").encode("utf-8"))
data = b""
while b"\\n" not in data:
    chunk = sock.recv(65536)
    if not chunk:
        break
    data += chunk
sock.close()
print(data.split(b"\\n", 1)[0].decode("utf-8"))
"""


def _write_script(tmp_path, name, body):
    script = tmp_path / name
    script.write_text(textwrap.dedent(body), encoding="utf-8")
    return str(script)


def _probe(cmd):
    """Run a capability probe, skipping with an explicit reason if it fails."""
    try:
        proc = subprocess.run(cmd, capture_output=True, timeout=20)  # noqa: S603 - legitimate subprocess call for system administration
    except (OSError, subprocess.SubprocessError) as exc:
        pytest.skip(f"cannot run {' '.join(cmd)} on this host: {exc}")
    if proc.returncode != 0:
        detail = proc.stderr.decode("utf-8", "replace").strip().splitlines()
        pytest.skip(f"cannot use {' '.join(cmd)}: {detail[-1] if detail else 'unknown error'}")


def require_unshare_net():
    if sys.platform != "linux":
        pytest.skip(f"requires Linux network namespaces (run under WSL2); host is {sys.platform}")
    if shutil.which("unshare") is None:
        pytest.skip("requires the 'unshare' binary (util-linux); not installed on this host")
    _probe(["unshare", "--net", "--", "true"])


def require_bubblewrap():
    if sys.platform != "linux":
        pytest.skip(f"requires bubblewrap (run under WSL2); host is {sys.platform}")
    if shutil.which("bwrap") is None:
        pytest.skip("requires the 'bwrap' binary (bubblewrap); not installed on this host")
    # Probe the *same* invocation the test uses below. A bare ``bwrap --unshare-all``
    # has no root bind, so the new mount namespace is empty and bwrap cannot even
    # ``execvp true`` -- that reports bubblewrap as unavailable on a host where it
    # plainly works, which is exactly the flag set this test does not use.
    _probe(["bwrap", "--unshare-all", "--dev-bind", "/", "/", "--", "true"])


@pytest.fixture
def authority(tmp_path):
    store = SqliteConsumptionStore(tmp_path / "tokens.db")
    return TokenAuthority(os.urandom(32), store=store, ttl_seconds=120.0)


@pytest.fixture
def mediator(authority):
    return MediatedEgress(
        authority=authority,
        allowlist=Allowlist([("pypi.example", 80)]),
        resolver=lambda host, port: [PUBLIC],
        fetcher=lambda pinned, request: (200, {}, b"mediated-ok"),
    )


class TestNetworkNamespaceHasNoDirectRoute:
    def test_a_namespaced_child_cannot_reach_a_fake_loopback_server(self, tmp_path):
        require_unshare_net()
        script = _write_script(tmp_path, "no_route.py", NO_ROUTE_PROBE)
        with FakeServer() as server:
            proc = subprocess.run(  # noqa: S603 - legitimate subprocess call for system administration
                ["unshare", "--net", "--", sys.executable, script, str(server.port)],  # noqa: S607 - intentional partial executable path resolved from PATH at runtime
                capture_output=True,
                timeout=30,
            )
        assert proc.returncode == 3, proc.stderr.decode("utf-8", "replace")
        assert b"NO_ROUTE" in proc.stdout
        assert server.count() == 0

    def test_a_namespaced_child_can_still_use_the_mediated_channel(
        self, tmp_path, authority, mediator
    ):
        require_unshare_net()
        script = _write_script(tmp_path, "channel.py", CHANNEL_PROBE)
        path = temp_socket_path()
        request = EgressRequest("GET", "http://pypi.example/pkg")
        token = authority.mint(
            agent_id="agent-1",
            run_id="run-1",
            action=EGRESS_ACTION,
            arguments=request.to_arguments(),
        ).to_wire()
        message = json.dumps(
            {
                "agent_id": "agent-1",
                "run_id": "run-1",
                "token": token,
                "request": {"method": "GET", "url": "http://pypi.example/pkg"},
            }
        )
        server = MediatedChannelServer(mediator, path)
        with server:
            proc = subprocess.run(  # noqa: S603 - legitimate subprocess call for system administration
                ["unshare", "--net", "--", sys.executable, script, str(path), message],  # noqa: S607 - intentional partial executable path resolved from PATH at runtime
                capture_output=True,
                timeout=30,
            )
        assert proc.returncode == 0, proc.stderr.decode("utf-8", "replace")
        reply = json.loads(proc.stdout.decode("utf-8").strip().splitlines()[-1])
        assert reply["ok"] is True
        assert reply["status"] == 200


class TestBubblewrapHasNoDirectRoute:
    def test_a_bubblewrapped_child_cannot_reach_a_fake_loopback_server(self, tmp_path):
        require_bubblewrap()
        script = _write_script(tmp_path, "no_route.py", NO_ROUTE_PROBE)
        with FakeServer() as server:
            proc = subprocess.run(  # noqa: S603 - legitimate subprocess call for system administration
                [  # noqa: S607 - intentional partial executable path resolved from PATH at runtime
                    "bwrap",
                    "--unshare-all",
                    "--dev-bind",
                    "/",
                    "/",
                    "--",
                    sys.executable,
                    script,
                    str(server.port),
                ],
                capture_output=True,
                timeout=30,
            )
        assert proc.returncode == 3, proc.stderr.decode("utf-8", "replace")
        assert server.count() == 0

"""Regression tests for Group 8, items 8.2 and 8.5-adjacent edge behaviour.

Defects fixed:
- The image binds 0.0.0.0 and passes --allow-external, but the edge answered 403
  to every non-loopback peer, so a deployed pod was unreachable to its own
  kubelet probes: CrashLoopBackoff from a chart that looked hardened.
- Opening reachability must not open rebinding. Once --allow-external is set the
  Host check accepts an IP literal or a name in ASL_ALLOWED_HOSTS -- never an
  arbitrary well-formed name, whose Host would equal an attacker page's Origin.
- /healthz and /readyz skipped the pre-auth limiter for any peer, including one
  that was not this machine.
- ASL_PORT rendered value: ""8000"" -- a quoted template inside quotes, which is
  not valid YAML, so the Deployment never parsed.
- The projected serviceAccountToken was mounted even when automount was false.
"""

from __future__ import annotations

import inspect
import re
from pathlib import Path

import pytest
import yaml
from fastapi.testclient import TestClient

from asl.gateway import mcp

ROOT = Path(__file__).resolve().parent.parent
CHART = ROOT / "deploy" / "charts" / "asl-gateway"

#: A documentation-range address: routable, and not loopback.
CLUSTER_IP = "10.96.14.7"


class _Peer:
    """Rewrite the socket peer the app sees, so the edge can be tested at all.

    TestClient always reports "testclient", which the edge counts as loopback, so
    without this the non-loopback branches of the middleware had no test.
    """

    def __init__(self, app, client_ip: str) -> None:
        self.app = app
        self.client_ip = client_ip

    async def __call__(self, scope, receive, send) -> None:
        if scope["type"] == "http":
            scope = dict(scope)
            scope["client"] = (self.client_ip, 45000)
        await self.app(scope, receive, send)


def _client(client_ip: str, host: str = "127.0.0.1:8000") -> TestClient:
    """A client whose socket peer is client_ip and whose Host header is host."""
    client = TestClient(_Peer(mcp.app, client_ip), base_url="http://127.0.0.1:8000")
    client.headers["host"] = host
    return client


def test_non_loopback_peer_is_refused_until_the_deployment_opts_in(monkeypatch):
    """Default-off stays default-off; the opt-in is what makes a pod reachable."""
    monkeypatch.delenv("ASL_ALLOW_EXTERNAL", raising=False)
    # The peer claims a loopback Host that it is not: the Host check passes and
    # the peer check is what refuses it.
    response = _client(CLUSTER_IP).get("/healthz")
    assert response.status_code == 403
    assert response.json()["error"] == "External access denied"
    # A cluster-addressed Host is refused before the peer is even consulted.
    named = _client(CLUSTER_IP, host=f"{CLUSTER_IP}:8000").get("/healthz")
    assert named.status_code == 403
    assert named.json()["error"] == "Invalid Host"

    monkeypatch.setenv("ASL_ALLOW_EXTERNAL", "true")
    probe = _client(CLUSTER_IP, host=f"{CLUSTER_IP}:8000").get("/healthz")
    assert probe.status_code == 200, "kubelet probes a pod IP, not loopback"


def test_allow_external_does_not_trust_an_unlisted_hostname(monkeypatch):
    """A name is only accepted when the operator named it (DNS-rebinding guard)."""
    monkeypatch.setenv("ASL_ALLOW_EXTERNAL", "1")
    monkeypatch.delenv("ASL_ALLOWED_HOSTS", raising=False)
    rebound = _client(CLUSTER_IP, host="gateway.attacker.example:8000").get("/healthz")
    assert rebound.status_code == 403
    assert rebound.json()["error"] == "Invalid Host"

    monkeypatch.setenv("ASL_ALLOWED_HOSTS", "asl-gateway.ns.svc.cluster.local")
    listed = _client(CLUSTER_IP, host="asl-gateway.ns.svc.cluster.local:8000").get("/readyz")
    assert listed.status_code == 200


def test_malformed_host_is_still_a_403_and_never_a_500(monkeypatch):
    monkeypatch.setenv("ASL_ALLOW_EXTERNAL", "1")
    for junk in (":8000", "gateway:99999", "gateway:notaport"):
        response = _client(CLUSTER_IP, host=junk).get("/healthz")
        assert response.status_code == 403, junk


def test_status_paths_are_rate_limited_for_peers_that_are_not_local(monkeypatch):
    """The probe exemption is for this machine's own process, not for any peer."""
    from asl.gateway.http_security import PreAuthRateLimiter

    monkeypatch.setenv("ASL_ALLOW_EXTERNAL", "1")
    monkeypatch.setattr(
        mcp,
        "_PREAUTH_LIMITER",
        PreAuthRateLimiter(max_requests=2, window_seconds=60.0, max_sources=8),
    )
    remote = [_client(CLUSTER_IP, host=f"{CLUSTER_IP}:8000").get("/healthz").status_code
              for _ in range(4)]
    assert remote == [200, 200, 429, 429]

    monkeypatch.setattr(
        mcp,
        "_PREAUTH_LIMITER",
        PreAuthRateLimiter(max_requests=2, window_seconds=60.0, max_sources=8),
    )
    local = [_client("127.0.0.1").get("/healthz").status_code for _ in range(4)]
    assert local == [200, 200, 200, 200], "a local probe must never be starved"


def test_the_cli_flag_is_the_same_switch_the_edge_reads():
    """--allow-external and ASL_ALLOW_EXTERNAL must not be able to disagree."""
    from asl import cli

    source = inspect.getsource(cli.serve.callback)
    assert 'os.environ["ASL_ALLOW_EXTERNAL"]' in source
    assert 'os.environ.get("ASL_ALLOW_EXTERNAL"' in inspect.getsource(mcp._serves_externally)


def _template(name: str) -> str:
    return (CHART / "templates" / name).read_text(encoding="utf-8")


def test_no_env_value_is_a_quoted_template_wrapped_in_quotes():
    """value: "{{ x | quote }}" renders ""8000""; the Deployment then will not parse."""
    offenders = re.findall(r'^\s*value:\s*"\{\{[^}]*\|\s*quote\s*\}\}"\s*$',
                           _template("deployment.yaml"), flags=re.MULTILINE)
    assert offenders == [], offenders


def test_service_account_token_is_mounted_only_when_automounted():
    text = _template("deployment.yaml")
    assert text.count("token-vol") == 2, "one mount and one volume, no more"
    assert text.count("{{- if .Values.serviceAccount.automount }}") == 2
    for guard_at in (m.start() for m in re.finditer(r"\{\{- if \.Values\.serviceAccount\.automount \}\}", text)):
        end = text.index("{{- end }}", guard_at)
        assert "token-vol" in text[guard_at:end]


def test_state_volume_is_durable_or_scratch_and_never_a_hostpath():
    text = _template("deployment.yaml")
    assert "hostPath" not in text
    assert "persistentVolumeClaim" in text and "emptyDir" in text
    assert "name: app-data" in text, "/app/data needs a write path on a read-only rootfs"


def test_values_declare_the_replicas_and_hosts_the_chart_needs():
    values = yaml.safe_load((CHART / "values.yaml").read_text(encoding="utf-8"))
    assert values["replicaCount"] == 1, "one writer per SQLite file"
    assert "tag" not in values["image"], "a tag can be re-pointed after review"
    assert values["image"]["digest"] == ""  # required at render time, not defaultable
    assert values["network"]["allowExternal"] is True
    assert values["network"]["allowedHosts"] == []


@pytest.mark.parametrize("name", ["deployment.yaml", "networkpolicy.yaml", "serviceaccount.yaml"])
def test_chart_templates_are_not_parsable_as_plain_yaml_but_have_balanced_blocks(name):
    """Go templating is not YAML; the guard is that every {{- if }} has an end.

    helm template / kubeconform is CI-only (item 8.6). Locally this catches the
    class of edit that leaves a block open, which would render a broken manifest.
    """
    text = _template(name)
    opens = len(re.findall(r"\{\{-?\s*if\b", text)) + len(re.findall(r"\{\{-?\s*range\b", text))
    closes = len(re.findall(r"\{\{-?\s*end\s*-?\}\}", text))
    assert opens == closes, f"{name}: {opens} block openers vs {closes} enders"


def test_ci_runs_the_scans_the_programme_promised():
    """Item 8.6: the scans that cannot run on this host must exist somewhere."""
    doc = yaml.safe_load((ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8"))
    corpus = " ".join(
        f"{step.get('run', '')} {step.get('uses', '')}"
        for job in doc["jobs"].values()
        for step in job.get("steps", [])
    )
    for tool in (
        "trivy fs", "helm lint", "helm template", "kubeconform",
        "bandit", "semgrep", "gitleaks", "pip-audit",
        "scripts/pytest_per_file.py", "bubblewrap",
    ):
        assert tool in corpus, f"ci.yml no longer runs {tool}"

    linux_tests = [
        job["runs-on"]
        for name, job in doc["jobs"].items()
        if any(s.get("run", "").strip() == "python scripts/pytest_per_file.py" for s in job["steps"])
    ]
    assert linux_tests == ["ubuntu-latest"], linux_tests

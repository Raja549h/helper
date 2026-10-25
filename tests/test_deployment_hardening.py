"""Deployment hardening validation (P6.2).

Covers: Helm chart network policy (zero direct egress), SBOM generation,
signing key outside the repo with mode 0600, and --require-hashes lock
verification. These tests run offline without a Docker daemon.
"""

from __future__ import annotations

import json
import stat
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parent.parent
CHART = ROOT / "deploy" / "charts" / "asl-gateway"


def _read_template(name: str) -> str:
    return (CHART / "templates" / name).read_text(encoding="utf-8")


def test_network_policy_default_deny_egress() -> None:
    """Every egress must be explicitly allowed; the baseline policy denies all."""
    text = _read_template("networkpolicy.yaml")
    assert "{{- if .Values.network.strictNetworkPolicy }}" in text
    assert "kind: NetworkPolicy" in text
    assert "name: {{ .Release.Name }}-default-deny" in text
    assert "policyTypes:" in text
    assert "- Ingress" in text
    assert "- Egress" in text
    # The default-deny block (lines up to the first ---) must have NO egress key.
    start = text.index("name: {{ .Release.Name }}-default-deny")
    end = text.index("---", start)
    default_deny_segment = text[start:end]
    assert "egress:" not in default_deny_segment, (
        "default-deny must have zero egress rules (no egress key at all)"
    )


def test_gateway_network_policy_no_direct_egress() -> None:
    """The gateway NetworkPolicy allows only DNS and egress-gateway HTTPS;
    no direct pod-to-external egress."""
    text = _read_template("networkpolicy.yaml")
    assert "name: {{ .Release.Name }}-gateway-ingress" in text
    assert "port: 53" in text, "DNS (port 53) must be allowed for mediated resolution"
    # No ipBlock-based direct egress to the internet anywhere in the template.
    assert "ipBlock" not in text, "no direct ipBlock egress allowed"


def test_sbom_script_exists_and_runs() -> None:
    sbom = ROOT / "scripts" / "sbom.py"
    assert sbom.exists(), "SBOM generation script must exist"
    result = subprocess.run(  # noqa: S603 - runs the trusted sbom.py script
        [sys.executable, str(sbom), "--requirements", str(ROOT / "requirements" / "requirements.txt")],
        capture_output=True,
        text=True,
        cwd=str(ROOT),
    )
    assert result.returncode == 0, f"sbom.py failed: {result.stderr}"
    sbom_data = json.loads(result.stdout)
    assert "components" in sbom_data
    assert sbom_data["component_count"] > 0
    # Every component must have a name, version, and a sha256 hash.
    for comp in sbom_data["components"]:
        assert comp["name"]
        assert comp["version"]
        assert comp["hashes"]
        for h in comp["hashes"]:
            assert h["alg"] == "SHA-256"
            assert h["content"]


def test_sbom_is_reproducible() -> None:
    """Two runs of sbom.py against the same lock must produce identical output."""
    sbom = ROOT / "scripts" / "sbom.py"
    lock = ROOT / "requirements" / "requirements.txt"
    out1 = subprocess.run(  # noqa: S603 - runs the trusted sbom.py script
        [sys.executable, str(sbom), "--requirements", str(lock)],
        capture_output=True, text=True, cwd=str(ROOT),
    )
    out2 = subprocess.run(  # noqa: S603 - runs the trusted sbom.py script
        [sys.executable, str(sbom), "--requirements", str(lock)],
        capture_output=True, text=True, cwd=str(ROOT),
    )
    assert out1.returncode == 0 and out2.returncode == 0
    # generated_at differs; normalize it before comparing.
    d1 = json.loads(out1.stdout)
    d2 = json.loads(out2.stdout)
    d1.pop("generated_at", None)
    d2.pop("generated_at", None)
    assert d1 == d2, "SBOM must be reproducible"


def test_signing_key_outside_repo() -> None:
    """The core signing key (core_signing.key) must not be committed to the repo."""
    gitignore = (ROOT / ".gitignore").read_text(encoding="utf-8")
    assert "core_signing.key" in gitignore
    assert "*.key" in gitignore
    # The file itself must not exist inside the repository tree.
    key_path = ROOT / "core_signing.key"
    assert not key_path.exists(), "signing key must not be inside the repo"


def test_signing_key_mode_0600() -> None:
    """When the signing key exists outside the repo, it must be mode 0600."""
    if sys.platform == "win32":
        pytest.skip("Windows does not enforce Unix-style file permissions")
    from asl.core.tokens import core_key_path

    key_path = core_key_path()
    if key_path.exists():
        mode = stat.S_IMODE(key_path.stat().st_mode)
        assert mode == 0o600, f"signing key mode is {oct(mode)}, expected 0600"


def test_check_locks_passes() -> None:
    """The lock check (--require-hashes property) must pass offline."""
    result = subprocess.run(  # noqa: S603 - runs the trusted check_locks.py script
        [sys.executable, str(ROOT / "scripts" / "check_locks.py")],
        capture_output=True,
        text=True,
        cwd=str(ROOT),
    )
    assert result.returncode == 0, f"check_locks.py failed: {result.stdout}\n{result.stderr}"
    assert "lock check passed" in result.stdout


def test_deployment_has_security_context() -> None:
    """The Helm deployment must enforce runAsNonRoot, readOnlyRootFilesystem,
    dropped capabilities, and a seccomp profile."""
    text = _read_template("deployment.yaml")
    assert "kind: Deployment" in text
    # Helm template expressions reference values.yaml, which sets these to true.
    assert "runAsNonRoot: {{ .Values.securityContext.runAsNonRoot }}" in text
    assert "readOnlyRootFilesystem: {{ .Values.containerSecurityContext.readOnlyRootFilesystem }}" in text
    assert "capabilities:" in text
    assert "drop: {{ .Values.containerSecurityContext.capabilities.drop }}" in text
    assert "seccompProfile:" in text
    assert "type: {{ .Values.securityContext.seccompProfile.type }}" in text
    # The state directory is mounted from a volume, never baked into the image.
    assert "ASL_STATE_DIR" in text
    assert "persistentVolumeClaim" in text


def test_values_yaml_sets_hardened_defaults() -> None:
    """values.yaml must default to the hardened security posture."""
    values_path = CHART / "values.yaml"
    values = yaml.safe_load(values_path.read_text(encoding="utf-8"))
    assert values["securityContext"]["runAsNonRoot"] is True
    assert values["containerSecurityContext"]["readOnlyRootFilesystem"] is True
    assert "ALL" in values["containerSecurityContext"]["capabilities"]["drop"]
    assert values["securityContext"]["seccompProfile"]["type"] == "RuntimeDefault"
    assert values["network"]["strictNetworkPolicy"] is True
    assert values["network"]["strictEgressPolicy"] is True
    assert values["serviceAccount"]["automount"] is False

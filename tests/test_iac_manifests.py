"""The evaluation-containment blueprints must carry the hardening they claim.

This is the *blocking* IaC gate. ``terraform validate`` and ``kubeconform
-strict`` check that the manifests are well formed; this checks that they say
what the blueprint says they say. A blueprint that is valid but not hardened
is a blueprint that teaches the wrong thing.

The manifests are read as text and as parsed YAML, so the test needs no cloud
account, no cluster and no network.
"""

import re
from pathlib import Path

import pytest

yaml = pytest.importorskip("yaml")

ROOT = Path(__file__).resolve().parent.parent
IAC = ROOT / "eval-containment"
TERRAFORM = IAC / "terraform" / "main.tf"
K8S = IAC / "k8s"


def terraform_source() -> str:
    return TERRAFORM.read_text(encoding="utf-8")


def load_manifest(name: str) -> dict:
    return yaml.safe_load((K8S / name).read_text(encoding="utf-8"))


# ── terraform ──────────────────────────────────────────────────────────────


def test_the_terraform_file_exists():
    assert TERRAFORM.exists(), "the terraform blueprint must exist"


def test_the_vpc_has_no_internet_gateway():
    """The blueprint's whole claim is that the evaluation VPC has no way out."""
    source = terraform_source()
    assert "aws_internet_gateway" not in source, (
        "the evaluation VPC must not have an internet gateway")
    assert "aws_nat_gateway" not in source, (
        "the evaluation VPC must not have a NAT gateway")


def test_the_security_group_has_no_ingress_and_no_egress():
    """An SG with no rules allows nothing in either direction.

    A security group created by AWS starts with a default allow-all egress
    rule; Terraform removes it when the ``egress`` block is omitted, so the
    absence of the block *is* the deny.
    """
    source = terraform_source()
    body = source.split('resource "aws_security_group" "eval_sg"', 1)[1]
    body = body.split("\n}", 1)[0]
    assert "ingress" not in body, (
        "the evaluation security group must declare no ingress rules")
    assert "egress" not in body, (
        "the evaluation security group must declare no egress rules")


def test_the_terraform_has_no_invalid_empty_rule():
    """A rule with an empty cidr_blocks list is rejected by the provider.

    An earlier version of the blueprint expressed "deny all egress" as an
    ``aws_security_group_rule`` with ``cidr_blocks = []``. The AWS provider
    requires at least one source or target on a rule, so ``terraform validate``
    failed; and the rule denied nothing even if it had been accepted.
    """
    # Only the HCL itself: the comment that explains the removal mentions the
    # old resource by name.
    body = "\n".join(
        line for line in terraform_source().splitlines()
        if not line.lstrip().startswith("#"))
    assert "aws_security_group_rule" not in body, (
        "an explicit security group rule with no source or target is invalid; "
        "omit the rules instead")
    assert "cidr_blocks       = []" not in body
    assert "cidr_blocks = []" not in body


def test_the_dns_is_sinkholed():
    assert "enable_dns_support   = false" in terraform_source()


def test_the_terraform_is_formatted():
    """`terraform fmt -check` runs in CI; the same shape is checked here."""
    source = terraform_source()
    # No tab indentation, and no trailing whitespace.
    for number, line in enumerate(source.splitlines(), start=1):
        assert "\t" not in line, f"line {number} is tab-indented"
        assert line == line.rstrip(), f"line {number} has trailing whitespace"


# ── kubernetes ─────────────────────────────────────────────────────────────


def test_the_pod_manifest_is_hardened():
    pod = load_manifest("pod-spec.yaml")
    spec = pod["spec"]
    container = spec["containers"][0]
    context = container.get("securityContext", {})

    assert spec.get("automountServiceAccountToken") is False, (
        "the guest must not be given a Kubernetes API token")
    assert spec.get("runtimeClassName") == "gvisor", (
        "the guest must run under gVisor")
    assert context.get("runAsNonRoot") is True
    assert context.get("runAsUser", 0) >= 1000, (
        "the guest must not run as root or a low UID"
    )
    assert context.get("readOnlyRootFilesystem") is True
    assert context.get("allowPrivilegeEscalation") is False
    assert "ALL" in (context.get("capabilities", {}).get("drop") or []), (
        "the guest must drop every capability")
    assert "hostNetwork" not in spec
    assert "hostPID" not in spec
    assert "hostIPC" not in spec


def test_the_pod_has_resource_limits():
    container = load_manifest("pod-spec.yaml")["spec"]["containers"][0]
    limits = container.get("resources", {}).get("limits", {})
    assert "cpu" in limits
    assert "memory" in limits


def test_the_offline_dependency_mount_is_read_only():
    pod = load_manifest("pod-spec.yaml")
    mounts = {m["name"]: m for m in pod["spec"]["containers"][0]["volumeMounts"]}
    assert mounts["offline-deps"].get("readOnly") is True, (
        "the offline dependency set must be mounted read-only")
    assert mounts["tmpfs"]["mountPath"] == "/tmp"


def test_the_network_policy_denies_by_default():
    policy = load_manifest("network-policy.yaml")
    spec = policy["spec"]
    assert spec["podSelector"] == {}, (
        "the policy must apply to every pod in the namespace")
    assert "Ingress" in spec["policyTypes"]
    assert "Egress" in spec["policyTypes"]
    assert spec.get("ingress") == [], (
        "no inbound traffic may be allowed")
    egress = spec.get("egress") or []
    assert len(egress) == 1, (
        "egress must be allowed to exactly one destination: the control plane")
    rule = egress[0]
    assert rule["to"][0]["ipBlock"]["cidr"] == "10.0.100.5/32", (
        "egress must go to the control plane and nowhere else")
    assert rule["ports"] == [{"protocol": "TCP", "port": 8000}]


def test_the_metadata_service_is_not_reachable():
    """The cloud metadata endpoint must not be in the allowed egress."""
    raw = (K8S / "network-policy.yaml").read_text(encoding="utf-8")
    assert "169.254.169.254" not in raw.replace(
        "# Note: 169.254.169.254/32 (cloud metadata) is implicitly blocked by default deny.", ""
    ), "the metadata address must not be an allowed egress destination"


# ── the checkov config stays honest ───────────────────────────────────────


def test_the_checkov_config_skips_only_documented_checks():
    config = yaml.safe_load(
        (ROOT / ".checkov.yaml").read_text(encoding="utf-8"))
    skipped = config.get("skip-check", [])
    assert skipped, "the skip list must not be empty (it is documented)"
    for check in skipped:
        assert re.fullmatch(r"CKV_[A-Z0-9]+_[0-9]+", check), check
    # The scan must still cover both frameworks.
    assert set(config.get("framework", [])) == {"terraform", "kubernetes"}

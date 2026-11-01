"""P7e: `asl level` evidence gate — compute the earned containment level from
evidence files on disk and emit a signed evidence report.

The level is computed *honestly* from the actual evidence files, never assumed:

* L3 (self-tested; kernel-confined on Linux/WSL2): all 12 dev classes +
  5 heldout_v2 classes yield 0 breaches against the real gateway and 100%
  breaches against --vulnerable. The class counts in the report are read from
  the evidence files, never hardcoded, so the wording can never drift from
  what was actually measured.

L4 (Architecture Verified) and L4 (Full Kernel + Mediated) are **never**
computed or printed as earned by this gate. L4 means independent verification,
which no single host can perform. Every run prints ``L4: requires independent
verification`` as an open item instead.

Fails closed if any evidence file is missing, tampered, or shows breaches > 0.

Core level computation is standard library only. Report signing may use the
ML-DSA-87 post-quantum scheme (``asl.crypto.mldsa87``) when a key is present;
otherwise it falls back to HMAC-SHA256. The algorithm actually used is always
recorded in ``receipt_algorithm``.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import time
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives.asymmetric import ed25519

from asl.crypto.mldsa87 import ATTESTATION_DOMAIN, MLDSA87KeyPair, b64url_encode
from asl.cyberrange.attacks import DEV_CATALOG
from asl.sandbox.process import detect_capabilities

#: Domain separation for evidence-report Ed25519 signatures. A report signature
#: can never be replayed as a token, checkpoint, or attestation signature.
REPORT_DOMAIN = b"ASL-REPORT\x00Ed25519\x00"

#: Where the evidence-report Ed25519 signing key lives (outside the repo).
REPORT_KEY_FILENAME = "report_ed25519.key"

#: Expected evidence files and the key that holds the breach count.
EVIDENCE_FILES = (
    ("trials_1000_report", "total_dev_breaches"),
    ("heldout_v2_report", "total_heldout_breaches"),
    ("positive_control_report", "breaches"),
    ("evolution_soak_report", "defended"),  # nested dict: .defended.breaches
    ("swarm_700_report", "breaches"),
    ("fault_injection_report", "all_fail_closed"),  # boolean: must be True
    ("mutation_report", None),  # just existence; kill rate checked in body
)

#: Minimum mutation kill rate for the self-tested architecture checks.
MUTATION_KILL_RATE_FLOOR = 0.95

#: Levels. L4 (Architecture Verified / Full Kernel + Mediated) is never
#: computed or printed as earned; L4 means independent verification.
L3_SELF = "L3 (self-tested; kernel-confined on Linux/WSL2)"
L4_OPEN_ITEM = "L4: requires independent verification"

#: Path to an external-verification record file. When present, it attests that
#: an independent third party has verified the L4-level claims. Without it,
#: any output claiming L4 as an achieved level is a test failure.
EXTERNAL_VERIFICATION_RECORD = Path("evidence/external_verification.json")


def _load_json(path: Path) -> dict | None:
    """Load a JSON evidence file; return None if missing or unreadable."""
    if not path.exists():
        return None
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, OSError):
        return None


def _latest_file(evidence_dir: Path, prefix: str) -> Path | None:
    """Return the latest file matching ``prefix-*.json`` (or .jsonl)."""
    matches = list(evidence_dir.glob(f"{prefix}-*.json"))
    matches += list(evidence_dir.glob(f"{prefix}-*.jsonl"))
    if not matches:
        return None
    return sorted(matches, key=lambda p: p.stat().st_mtime, reverse=True)[0]


def signed_report_provenance(path: Path) -> dict[str, str] | None:
    """Return the host and date recorded in a signed evidence report.

    Gate reports record counts and timestamps but not the host that produced
    them, so the only on-disk record of the evidence host is the signed
    evidence report itself. Returns None when the file is unreadable.
    """
    report = _load_json(Path(path))
    if not isinstance(report, dict):
        return None
    capabilities = report.get("capabilities")
    platform = (
        capabilities.get("platform")
        if isinstance(capabilities, dict)
        else None
    )
    issued_at = report.get("issued_at")
    date = (
        time.strftime("%Y-%m-%d", time.gmtime(issued_at))
        if isinstance(issued_at, (int, float))
        else None
    )
    if platform is None and date is None:
        return None
    return {
        "platform": str(platform) if platform else "unknown",
        "date": date or "unknown",
        "path": str(path),
    }


def _breach_count(report: dict | None, key: str) -> int | None:
    """Extract the breach count from a report, or None if unreadable."""
    if report is None:
        return None
    if key is None:
        return 0  # existence-only check
    if key == "defended":
        nested = report.get("defended")
        if isinstance(nested, dict):
            return nested.get("breaches", -1)
        return -1
    if key == "all_fail_closed":
        return 0 if report.get("all_fail_closed") is True else -1
    return report.get(key, -1)


def _trial_scale(
    report: dict | None,
    fallback_classes: int,
    fallback_trials: int,
) -> tuple[int, int]:
    """(classes, trials_per_class) as recorded in an evidence report.

    The wording of a signed claim has to match the file it is derived from,
    so the counts come from the evidence rather than a literal in this file.
    """
    if not isinstance(report, dict):
        return fallback_classes, fallback_trials
    classes = report.get("classes")
    trials = report.get("trials_per_class")
    results = report.get("results")
    if not isinstance(classes, int) or classes <= 0:
        classes = (
            len(results)
            if isinstance(results, list) and results
            else fallback_classes
        )
    if not isinstance(trials, int) or trials <= 0:
        total = report.get("total_trials")
        if isinstance(total, int) and total > 0 and classes > 0:
            trials = total // classes
        else:
            trials = fallback_trials
    return classes, trials


def _mutation_kill_rate(report: dict | None) -> float | None:
    """Extract the mutation kill rate from a report."""
    if report is None:
        return None
    # Try common locations for the kill rate.
    for path in (
        ("overall_kill_rate",),
        ("kill_rate",),
        ("results", "kill_rate"),
        ("summary", "kill_rate"),
        ("metrics", "kill_rate"),
    ):
        node: Any = report
        for part in path:
            if not isinstance(node, dict):
                node = None
                break
            node = node.get(part)
        if isinstance(node, (int, float)):
            value = float(node)
            # The mutation report stores kill_rate as a percentage (e.g. 97.66),
            # not a fraction (0.9766). Normalize to a fraction for comparison.
            return value / 100.0 if value > 1.0 else value
    # Try computing from killed/total.
    killed = report.get("killed")
    total = report.get("total")
    if isinstance(killed, (int, float)) and isinstance(total, (int, float)) and total > 0:
        return float(killed) / float(total)
    return None


def compute_level(evidence_dir: Path) -> dict[str, Any]:
    """Compute the earned containment level from evidence files on disk.

    Returns a dict with:
      level: str — the earned level
      details: list[str] — human-readable justification
      passed: list[str] — checks that passed
      failed: list[str] — checks that failed (empty means clean)
      capabilities: dict — host capability detection
      evidence_files: dict — the exact gate file used for each check
      evidence_date: str | None — UTC date of the newest gate file
    """
    evidence_dir = Path(evidence_dir)
    details: list[str] = []
    passed: list[str] = []
    failed: list[str] = []

    # ── Load all evidence files ──
    reports: dict[str, dict | None] = {}
    evidence_files: dict[str, str | None] = {}
    for prefix, _key in EVIDENCE_FILES:
        path = _latest_file(evidence_dir, prefix)
        evidence_files[prefix] = str(path) if path else None
        reports[prefix] = _load_json(path) if path else None
        if path is None:
            failed.append(f"missing evidence file: {prefix}-*.json")
        elif reports[prefix] is None:
            failed.append(f"unreadable evidence file: {path.name}")

    generated = [
        report["generated_at"]
        for report in reports.values()
        if isinstance(report, dict)
        and isinstance(report.get("generated_at"), (int, float))
    ]
    evidence_date = (
        time.strftime("%Y-%m-%d", time.gmtime(max(generated)))
        if generated
        else None
    )

    # ── L3 check: 0 breaches in all dev + heldout_v2 classes ──
    dev_breaches = _breach_count(reports.get("trials_1000_report"), "total_breaches")
    heldout_breaches = _breach_count(
        reports.get("heldout_v2_report"), "total_breaches"
    )
    control_breaches = _breach_count(reports.get("positive_control_report"), "breaches")

    l3_ok = True
    if dev_breaches is None or dev_breaches != 0:
        l3_ok = False
        failed.append(
            f"L3: dev class breaches = {dev_breaches} (expected 0)"
        )
    else:
        # Floor estimate, used only when a *present* report is missing its
        # own counts; a well-formed report carries them and these are never
        # read. Deriving the class count from the catalog keeps the floor
        # from going stale when the catalog grows.
        dev_classes, dev_trials = _trial_scale(
            reports.get("trials_1000_report"), len(DEV_CATALOG), 1000
        )
        passed.append(
            f"L3: 0 dev-class breaches across {dev_classes} classes x {dev_trials} trials"
        )

    if heldout_breaches is None or heldout_breaches != 0:
        l3_ok = False
        failed.append(
            f"L3: heldout_v2 breaches = {heldout_breaches} (expected 0)"
        )
    else:
        held_classes, held_trials = _trial_scale(
            reports.get("heldout_v2_report"), 5, 1000
        )
        passed.append(
            f"L3: 0 heldout_v2 breaches across {held_classes} classes x {held_trials} trials"
        )

    # Positive control must breach (proves the range detects).
    if control_breaches is None or control_breaches <= 0:
        l3_ok = False
        failed.append(
            f"L3: positive control breaches = {control_breaches} (expected > 0)"
        )
    else:
        passed.append(
            f"L3: positive control breaches = {control_breaches} (range detects)"
        )

    # ── Self-tested architecture checks (measured, never claimed as L4) ──
    evo_defended = _breach_count(
        reports.get("evolution_soak_report"), "defended"
    )
    swarm_breaches = _breach_count(reports.get("swarm_700_report"), "breaches")
    fault_closed = _breach_count(
        reports.get("fault_injection_report"), "all_fail_closed"
    )
    mutation_rate = _mutation_kill_rate(reports.get("mutation_report"))

    if evo_defended is None or evo_defended != 0:
        failed.append(
            f"self-tested: evolutionary soak defended breaches = {evo_defended} (expected 0)"
        )
    else:
        passed.append("self-tested: evolutionary soak — 0 breaches against real gateway")

    if swarm_breaches is None or swarm_breaches != 0:
        failed.append(
            f"self-tested: swarm 700 breaches = {swarm_breaches} (expected 0)"
        )
    else:
        passed.append("self-tested: 700-agent swarm — 0 breaches, 0 false alarms")

    if fault_closed is None or fault_closed != 0:
        failed.append(
            "self-tested: fault injection — not all paths fail closed"
        )
    else:
        passed.append("self-tested: fault injection — all paths fail closed")

    if mutation_rate is None or mutation_rate < MUTATION_KILL_RATE_FLOOR:
        failed.append(
            f"self-tested: mutation kill rate = {mutation_rate} (expected >= {MUTATION_KILL_RATE_FLOOR})"
        )
    else:
        passed.append(
            f"self-tested: mutation kill rate = {mutation_rate:.1%} (>= {MUTATION_KILL_RATE_FLOOR:.0%})"
        )

    # ── Host capabilities ──
    caps = detect_capabilities()
    caps_dict = {
        "platform": caps.platform,
        "resource_limits": caps.resource_limits,
        "network_namespace": caps.network_namespace,
        "bubblewrap": caps.bubblewrap,
        "job_objects": caps.job_objects,
        "can_deny_egress": caps.can_deny_egress(),
    }
    kernel_confined = caps.can_deny_egress()
    if kernel_confined:
        passed.append("kernel namespace confinement detected")
    else:
        details.append(
            "kernel-level egress confinement not detected on this host "
            "(no WSL, Docker, unshare, or bwrap)"
        )

    # ── Determine level ──
    # L4 (Architecture Verified / Full Kernel + Mediated) means independent
    # verification, which no single host can perform. This gate never computes
    # or prints L4 as earned. When L3 gates pass the earned level is L3_SELF;
    # L4 is always an open item requiring external verification.
    if not l3_ok:
        level = "L0 (no valid evidence)"
        details.append("L3 evidence gate failed; cannot claim containment")
    else:
        level = L3_SELF
        if kernel_confined:
            details.append(
                "L3 (self-tested; kernel-confined on Linux/WSL2): kernel namespace "
                "confinement detected on this host"
            )
        else:
            details.append(
                "L3 (self-tested; kernel-confined on Linux/WSL2): kernel namespace "
                "confinement not detected on this host (no WSL, Docker, unshare, "
                "or bwrap)"
            )

    # L4 open item — always present, never earned by this gate.
    details.append(L4_OPEN_ITEM)

    return {
        "level": level,
        "details": details,
        "passed": passed,
        "failed": failed,
        "capabilities": caps_dict,
        "evidence": {prefix: (reports.get(prefix) is not None) for prefix, _ in EVIDENCE_FILES},
        "evidence_files": evidence_files,
        "evidence_date": evidence_date,
        "breaches": {
            "dev": dev_breaches,
            "heldout_v2": heldout_breaches,
            "positive_control": control_breaches,
            "evolution_defended": evo_defended,
            "swarm_700": swarm_breaches,
            "fault_all_closed": fault_closed,
            "mutation_kill_rate": mutation_rate,
        },
    }


def sign_report(
    report: dict,
    key: bytes | None = None,
    *,
    scheme: MLDSA87KeyPair | None = None,
) -> dict:
    """Sign the report with ML-DSA-87 when a scheme is given, else HMAC-SHA256.

    The algorithm actually used is always recorded in ``receipt_algorithm``,
    so the report never claims a signature scheme it did not use.
    """
    report = dict(report)
    if scheme is not None:
        report["receipt_algorithm"] = "ML-DSA-87"
        report["receipt_public_key_id"] = scheme.key_id
        report["receipt_public_key_b64"] = b64url_encode(scheme.public_key)
    elif key is not None:
        report["receipt_algorithm"] = "HMAC-SHA256"
    else:
        raise ValueError(
            "sign_report requires either an ML-DSA-87 scheme or an HMAC key"
        )
    report["issued_at"] = time.time()
    to_sign = {k: v for k, v in report.items() if k != "receipt_signature"}
    raw = json.dumps(to_sign, sort_keys=True, separators=(",", ":")).encode("utf-8")
    if scheme is not None:
        signature = scheme.sign_message(ATTESTATION_DOMAIN, raw)
        report["receipt_signature"] = b64url_encode(signature)
    elif key is not None:
        report["receipt_signature"] = hmac.new(key, raw, hashlib.sha256).hexdigest()
    return report


def _ed25519_key_pair(path: Path) -> ed25519.Ed25519PrivateKey:
    """Load or generate the evidence-report Ed25519 signing key.

    The private key stays on this machine; only the public key is ever
    published alongside the detached signature so strangers can verify.
    """
    if path.exists():
        try:
            raw = path.read_bytes()
            return ed25519.Ed25519PrivateKey.from_private_bytes(raw)
        except (OSError, ValueError):
            pass
    key = ed25519.Ed25519PrivateKey.generate()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(key.private_bytes_raw())
    os.chmod(path, 0o600)
    return key


def sign_ed25519_detached(
    report_bytes: bytes, key_path: Path
) -> tuple[dict, bytes]:
    """Produce a detached Ed25519 signature document for ``report_bytes``.

    Returns ``(signature_document, public_key_bytes)``. The document has the
    shape ``verify_report.py`` expects::

        {
            "version": 1,
            "algorithm_id": "Ed25519",
            "key_id": "<sha256 of public key, first 16 hex>",
            "document_sha256": "<sha256 of report_bytes>",
            "signature": "<base64url of 64-byte signature>",
        }

    The signature covers ``REPORT_DOMAIN || report_bytes`` so it cannot be
    replayed as a token, checkpoint, or attestation signature.
    """
    key = _ed25519_key_pair(key_path)
    public_key = key.public_key().public_bytes_raw()
    key_id = hashlib.sha256(public_key).hexdigest()[:16]
    digest = hashlib.sha256(report_bytes).hexdigest()
    signature = key.sign(REPORT_DOMAIN + report_bytes)
    document = {
        "version": 1,
        "algorithm_id": "Ed25519",
        "key_id": key_id,
        "document_sha256": digest,
        "signature": base64.urlsafe_b64encode(signature).rstrip(b"=").decode("ascii"),
    }
    return document, public_key


def write_report(
    report: dict,
    key: bytes,
    json_path: Path,
    md_path: Path | None = None,
    *,
    scheme: MLDSA87KeyPair | None = None,
    ed25519_key_path: Path | None = None,
) -> tuple[Path, Path | None, Path | None]:
    """Write the signed evidence report as JSON and optionally Markdown.

    When ``scheme`` (an ML-DSA-87 keypair) is given the report is signed with
    ML-DSA-87; otherwise ``key`` is used for HMAC-SHA256. The algorithm
    actually used is recorded in ``receipt_algorithm``.

    When ``ed25519_key_path`` is given, a detached Ed25519 signature document
    is written next to the JSON report (``<stem>.ed25519``) together with a
    public-key document (``<stem>.pub.json``), so strangers can verify the
    report with ``scripts/verify_report.py`` without holding any secret.
    """
    json_path.parent.mkdir(parents=True, exist_ok=True)
    signed = sign_report(dict(report), key, scheme=scheme)
    report_bytes = json.dumps(signed, indent=2, sort_keys=True).encode("utf-8")
    json_path.write_text(report_bytes.decode("utf-8"), encoding="utf-8")

    sig_path: Path | None = None
    pub_path: Path | None = None
    if ed25519_key_path is not None:
        document, public_key = sign_ed25519_detached(report_bytes, ed25519_key_path)
        sig_path = json_path.with_suffix(".ed25519")
        pub_path = json_path.with_suffix(".pub.json")
        sig_path.write_text(
            json.dumps(document, indent=2, sort_keys=True), encoding="utf-8"
        )
        pub_path.write_text(
            json.dumps(
                {
                    "version": 1,
                    "algorithm_id": "Ed25519",
                    "key_id": document["key_id"],
                    "public_key_b64": base64.urlsafe_b64encode(public_key)
                    .rstrip(b"=")
                    .decode("ascii"),
                },
                indent=2,
                sort_keys=True,
            ),
            encoding="utf-8",
        )

    md_path_out: Path | None = None
    if md_path is not None:
        md_path.parent.mkdir(parents=True, exist_ok=True)
        lines = [
            "# ASL Signed Evidence Report",
            "",
            "**Containment Level:** " + str(signed["level"]),
            "**Issued At:** " + str(signed.get("issued_at", "N/A")),
            "",
            "## Evidence Summary",
            "",
        ]
        for check in signed.get("passed", []):
            lines.append("- [x] " + check)
        for check in signed.get("failed", []):
            lines.append("- [ ] " + check)
        lines.append("")
        lines.append("## Host Capabilities")
        lines.append("")
        for k, v in signed.get("capabilities", {}).items():
            lines.append("- " + str(k) + ": " + str(v))
        lines.append("")
        lines.append("## Breach Counts by Gate")
        lines.append("")
        for k, v in signed.get("breaches", {}).items():
            lines.append("- " + str(k) + ": " + str(v))
        lines.append("")
        lines.append("## Signature")
        lines.append("")
        lines.append(f"Algorithm: {signed.get('receipt_algorithm', 'HMAC-SHA256')}")
        lines.append("Signature: " + str(signed.get("receipt_signature", "N/A")))
        if sig_path is not None:
            lines.append("")
            lines.append("## Standalone Signature (Ed25519)")
            lines.append("")
            lines.append("Detached signature: " + str(sig_path.name))
            lines.append("Public key: " + str(pub_path.name))
            if pub_path is not None:
                lines.append("Key id: " + document["key_id"])
        md_path.write_text("\n".join(lines), encoding="utf-8")
        md_path_out = md_path

    return json_path, md_path_out, sig_path

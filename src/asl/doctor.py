import os
import stat
import sys
import time
from pathlib import Path

from asl.state import get_state_dir


def run_doctor():
    """Enterprise Diagnostics on ASL state and permissions."""
    print("ASL Enterprise Doctor: Diagnostic Report")
    print("-" * 50)

    critical_findings = 0
    warnings = 0

    # 1. State Dir Location & Permissions
    state_dir = get_state_dir()
    print(f"State Directory: {state_dir}")
    if not state_dir.exists():
        print("  [!] CRITICAL: State directory missing")
        critical_findings += 1
    else:
        # Check if it's in a temporary location (risk of wipe)
        if "tmp" in str(state_dir).lower() or "temp" in str(state_dir).lower():
            print("  [!] CRITICAL: State directory is in a temporary folder")
            critical_findings += 1

        # Check permissions (should not be world readable on POSIX)
        if os.name != "nt":
            st = os.stat(state_dir)
            if bool(st.st_mode & stat.S_IROTH):
                print("  [!] CRITICAL: State directory is world-readable")
                critical_findings += 1

    # 2. Standing Secrets
    if "ASL_API_KEY" in os.environ:
        print(
            "  [!] CRITICAL: Found long-lived ASL_API_KEY environment variable. Use short-lived tokens or projected volumes."
        )
        critical_findings += 1

    # 3. Unsafe Flags
    if os.environ.get("ASL_INSECURE_KEYRING_FALLBACK") == "1":
        print("  [!] CRITICAL: ASL_INSECURE_KEYRING_FALLBACK is enabled.")
        critical_findings += 1

    # 4. Witness Age
    log_path = state_dir / "asl_audit.jsonl"
    if log_path.exists():
        age_seconds = time.time() - os.path.getmtime(log_path)
        if age_seconds > 86400:  # 24 hours
            print(
                f"  [!] WARNING: Audit log hasn't been written to in {age_seconds:.0f}s. Check witness anchoring."
            )
            warnings += 1
    else:
        print("  [!] WARNING: No audit log found.")
        warnings += 1

    # 5. Isolation Tier Checks (Docker/K8s/gVisor)
    # We inspect the host environment for indicators of execution tier
    is_k8s = "KUBERNETES_SERVICE_HOST" in os.environ
    has_dockerenv = Path("/.dockerenv").exists()

    print("\nIsolation & Mount Checks:")
    if is_k8s:
        print("  Detected Kubernetes Environment")
        # Check for docker.sock mount (classic breakout vector)
        if Path("/var/run/docker.sock").exists():
            print("  [!] CRITICAL: /var/run/docker.sock mounted inside container!")
            critical_findings += 1
    elif has_dockerenv:
        print("  Detected Docker Container Environment")
    else:
        print("  Detected Bare-Metal/Local Environment")
        print(
            "  [!] WARNING: Running outside of standard container isolation (assuming local development)."
        )
        warnings += 1

    # 6. Egress Rules (Network Validation)
    print("\nEgress Validation:")
    try:
        import socket

        # If we can easily resolve internet domains without ASL_LAB_OUTSIDE_IP logic,
        # it might mean the node lacks egress rules.
        socket.create_connection(("8.8.8.8", 53), timeout=1)
        print(
            "  [!] CRITICAL: Arbitrary internet egress detected (8.8.8.8 is reachable). Enforce NetworkPolicy."
        )
        critical_findings += 1
    except OSError:
        print("  [+] PASS: Arbitrary egress appears blocked.")

    print("-" * 50)
    if warnings > 0:
        print(f"Found {warnings} warnings.")

    if critical_findings > 0:
        print(f"Status: FAIL ({critical_findings} critical findings)")
        sys.exit(1)
    else:
        print("Status: SECURE (0 critical findings)")
        sys.exit(0)

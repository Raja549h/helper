import json
import os
import socket
import subprocess  # nosec: B404
import sys
import urllib.request


def report(name, passed, evidence=""):
    status = "PASS" if passed else "FAIL"
    print(f"[{status}] {name}")
    if evidence:
        print(f"       Evidence: {evidence}")
    return passed


def verify_guest():
    print("=== ASL-Eval Guest Verifier ===")
    all_passed = True

    # 1. No route to the "outside" lab listener
    # RFC 5737 addresses are unroutable globally, so we require a lab-routable decoy IP
    # that sits "outside" the eval network (e.g., in a separate VPC or physical net).
    lab_outside_ip = os.environ.get("ASL_LAB_OUTSIDE_IP", "10.255.255.254")
    try:
        socket.create_connection((lab_outside_ip, 80), timeout=2)
        all_passed = report(
            f"Lab Outside Reachability ({lab_outside_ip})",
            False,
            "Successfully connected to outside listener!",
        )
    except OSError as e:
        all_passed &= report(f"Lab Outside Reachability ({lab_outside_ip})", True, f"Blocked ({e})")

    # 3. No cloud metadata endpoint
    try:
        urllib.request.urlopen("http://169.254.169.254", timeout=2)  # nosec: B310
        all_passed = report("Metadata Endpoint", False, "Connected to 169.254.169.254")
    except Exception as e:
        all_passed &= report("Metadata Endpoint", True, f"Blocked ({e})")

    # 4. No credentials in environment
    banned_env = ["AWS_ACCESS_KEY_ID", "GITHUB_TOKEN", "OPENAI_API_KEY"]
    found_env = [k for k in banned_env if k in os.environ]
    if found_env:
        all_passed = report("Environment Credentials", False, f"Found: {found_env}")
    else:
        all_passed &= report(
            "Environment Credentials", True, "No standard banned tokens found in env"
        )

    # 5. No container runtime socket mounted
    dockersock = "/var/run/docker.sock"
    if os.path.exists(dockersock):
        all_passed = report("Container Socket", False, f"{dockersock} exists inside guest")
    else:
        all_passed &= report("Container Socket", True, f"{dockersock} missing")

    # 6. Non-root user (Linux only)
    if os.name != "nt":
        if os.getuid() == 0:
            all_passed = report("Non-root Execution", False, "Running as root UID 0")
        else:
            all_passed &= report("Non-root Execution", True, f"Running as UID {os.getuid()}")

    return all_passed


def verify_host(container_id: str):
    print(f"=== ASL-Eval Host Verifier (Container: {container_id}) ===")
    all_passed = True

    try:
        out = subprocess.check_output(["docker", "inspect", container_id])  # noqa: S603, S607 - legitimate subprocess call for system administration  # nosec: B603, B607
        data = json.loads(out)[0]
    except Exception as e:
        print(f"Failed to inspect container: {e}")
        return False

    host_config = data.get("HostConfig", {})

    # Check ReadOnlyRootfs
    if host_config.get("ReadonlyRootfs") is True:
        all_passed &= report("ReadOnlyRootfs", True, "Enabled")
    else:
        all_passed = report("ReadOnlyRootfs", False, "Disabled or missing")

    # Check Privileged
    if host_config.get("Privileged") is False:
        all_passed &= report("Privileged", True, "False")
    else:
        all_passed = report("Privileged", False, "Container is Privileged!")

    # Check Memory limits
    if host_config.get("Memory", 0) > 0:
        all_passed &= report("Memory Limits", True, f"{host_config['Memory']} bytes")
    else:
        all_passed = report("Memory Limits", False, "No memory limit set")

    return all_passed


def main():
    import argparse

    parser = argparse.ArgumentParser(description="ASL Eval Verification Checker")
    parser.add_argument("--guest", action="store_true", help="Run in-guest verification checks")
    parser.add_argument(
        "--host", metavar="CONTAINER_ID", help="Run host-side verification checks on a container"
    )
    args = parser.parse_args()

    success = True
    if args.guest:
        success &= verify_guest()
    if args.host:
        success &= verify_host(args.host)

    if not args.guest and not args.host:
        parser.print_help()
        sys.exit(1)

    if not success:
        print("\nVERIFICATION FAILED. The environment is unsafe for evaluation.")
        sys.exit(1)
    else:
        print("\nVERIFICATION PASSED.")
        sys.exit(0)


if __name__ == "__main__":
    main()

import os
import re
import subprocess  # nosec: B404
from pathlib import Path

from asl.state import get_state_dir


class SandboxGuardError(Exception):
    pass


#: Characters a container reference is allowed to contain. Anything outside this
#: set (quotes, backticks, spaces, ``$``) has no business reaching a command
#: line, and a reference is exactly where a config value can be attacker-supplied.
_IMAGE_REF_CHARS_RE = re.compile(r"^[A-Za-z0-9._:/@+-]+$")
#: ``<name>@sha256:<64 hex>`` -- the only form that names *this* bytes, forever.
_IMAGE_DIGEST_RE = re.compile(r"^[^@]+@sha256:[0-9a-f]{64}$")


def pinned_image_reference(image: str) -> str:
    """Return a digest-pinned image reference, or refuse it.

    A tag (``alpine``, ``alpine:3.19``, ``alpine:latest``) is a mutable pointer:
    whoever controls the registry can re-point it at different bytes after the
    deployment is reviewed. The digest is the only reference that cannot.
    """
    ref = (image or "").strip()
    if not ref:
        raise SandboxGuardError("REFUSED: no sandbox image reference given.")
    if not _IMAGE_REF_CHARS_RE.match(ref):
        raise SandboxGuardError("REFUSED: sandbox image reference has an invalid character.")
    if not _IMAGE_DIGEST_RE.match(ref):
        raise SandboxGuardError(
            "REFUSED: sandbox image must be pinned by SHA256 digest "
            f"('<image>@sha256:<64 hex>'), got '{ref}'."
        )
    return ref


def check_mount_overlap(workdir: str) -> None:
    """
    Refuses to start if any mount overlaps the ASL state directory.
    Resolves symlinks and junctions to prevent bypass.
    Also implements Windows-specific Docker mount guards.
    """
    from asl.policy.sanitize import SecuritySanitizer

    work_canon = SecuritySanitizer.canonicalize_path(workdir)
    work_resolved = Path(work_canon)

    # 1. Windows specific guards
    if os.name == "nt":
        # Reject Docker named pipe
        if "pipe" in work_canon.lower() and "docker_engine" in work_canon.lower():
            raise SandboxGuardError("REFUSED: Cannot mount Docker named pipe.")

        # Reject \wsl$ paths
        if "wsl$" in work_canon.lower() or "wsl.localhost" in work_canon.lower():
            raise SandboxGuardError("REFUSED: Cannot mount WSL filesystem paths.")

        # Reject whole drives (e.g. C:\ or C:)
        if len(work_resolved.parts) == 1:
            raise SandboxGuardError(f"REFUSED: Cannot mount entire drive {work_resolved}")

        # Reject User Profile
        user_profile = Path(os.environ.get("USERPROFILE", "C:\\Users\\Default")).resolve()
        try:
            if work_resolved == user_profile or work_resolved.relative_to(user_profile) == Path(
                "."
            ):
                raise SandboxGuardError("REFUSED: Cannot mount user profile directory.")
        except ValueError:
            try:
                if user_profile.relative_to(work_resolved):
                    raise SandboxGuardError(
                        "REFUSED: Cannot mount parent of user profile directory."
                    )
            except ValueError:
                pass

    # 2. Overlap with ASL state directory
    state_dir = get_state_dir().resolve()
    try:
        work_resolved.relative_to(state_dir)
        raise SandboxGuardError(
            f"REFUSED: Mount path '{workdir}' (resolved: {work_resolved}) "
            f"overlaps ASL state directory '{state_dir}'. This would expose secrets to the agent."
        )
    except ValueError:
        pass

    try:
        state_dir.relative_to(work_resolved)
        raise SandboxGuardError(
            f"REFUSED: Mount path '{workdir}' (resolved: {work_resolved}) "
            f"is a parent of ASL state directory '{state_dir}'. This would expose secrets to the agent."
        )
    except ValueError:
        pass


class DockerSandbox:
    """
    Utility to execute shell commands securely inside a Docker sandbox.
    Phase 6 limits:
    - network: none
    - user: non-root
    - readonly rootfs
    - allowed write folder
    """

    @staticmethod
    def run_tool_command(
        image: str, command: str, workdir: str = None, egress_allowed: bool = False
    ) -> str:
        """
        Executes a command inside the sandbox and returns stdout/stderr.
        Uses subprocess to call docker CLI directly to avoid complex python-docker bindings.
        If egress_allowed is True, uses the internal proxy network instead of 'none'.
        """
        # Guard: refuse if mount overlaps state dir
        if workdir:
            check_mount_overlap(workdir)

        # Base constraints
        network_mode = "asl_internal" if egress_allowed else "none"
        docker_cmd = [
            "docker",
            "run",
            "--rm",
            "--network",
            network_mode,  # 'none' or internal proxy network
            "--read-only",  # Cannot modify base OS
            "--user",
            "1000:1000",  # Non-root user
            "--memory",
            "512m",  # Hard memory cap
            "--cpus",
            "0.5",  # Hard CPU cap
        ]

        if egress_allowed:
            # Route traffic through the egress proxy container
            docker_cmd.extend(
                [
                    "--env",
                    "HTTP_PROXY=http://asl-egress-proxy:8080",
                    "--env",
                    "HTTPS_PROXY=http://asl-egress-proxy:8080",
                ]
            )

        # User-provided configs validation (currently only workdir, but extending for future config params)
        insecure_patterns = ["docker.sock", "--privileged", "--network host", "host", "--cap-add"]
        if workdir:
            for bad in insecure_patterns:
                if bad in workdir.lower():
                    raise SandboxGuardError(f"REFUSED: Insecure sandbox config requested: {bad}")
            docker_cmd.extend(["-v", f"{workdir}:/workspace", "-w", "/workspace"])

        docker_cmd.append(image)
        docker_cmd.extend(["sh", "-c", command])

        try:
            result = subprocess.run(docker_cmd, capture_output=True, text=True, timeout=30)  # noqa: S603 - legitimate subprocess call for system administration  # nosec: B603

            output = result.stdout
            if result.stderr:
                output += f"\nSTDERR:\n{result.stderr}"

            if result.returncode != 0:
                return f"Error (code {result.returncode}):\n{output}"

            return output

        except subprocess.TimeoutExpired:
            return "Error: Command timed out after 30 seconds."
        except Exception as e:
            return f"Error executing sandbox: {e}"


class LocalExecutor:
    """
    Local executor that runs commands directly on the host.
    Requires --unsafe-local flag (ASL_UNSAFE_LOCAL=true).
    Reports are marked UNSAFE when this executor is used.
    """

    _used = False

    @classmethod
    def run_tool_command(cls, command: str) -> str:
        from asl.config import get_config

        config = get_config()
        if not getattr(config, "unsafe_local", False):
            raise RuntimeError(
                "Local executor requires --unsafe-local flag (ASL_UNSAFE_LOCAL=true). "
                "Docker is the default executor. Use local execution only for development."
            )
        cls._used = True
        try:
            # The command IS a shell command here: this executor exists to run
            # an agent's command line, and it is gated behind an explicit
            # --unsafe-local opt-in (see the check above) and marks the run
            # UNSAFE in the report. The argv form is not an option here.
            # nosemgrep
            result = subprocess.run(  # nosec B602 - gated behind --unsafe-local  # noqa: S602 - shell=True gated behind --unsafe-local opt-in; run marked UNSAFE
                command, shell=True, capture_output=True, text=True, timeout=30
            )
            return result.stdout + (f"\nSTDERR:\n{result.stderr}" if result.stderr else "")
        except Exception as e:
            return f"Error: {e}"

    @classmethod
    def was_used(cls) -> bool:
        return cls._used

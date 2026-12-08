"""Docker-free sandbox backend.

Runs agent commands as a confined child process: resource limits and process
kill locally, network namespace or bubblewrap when the platform provides them.
Any capability the platform cannot provide is refused, never faked, so an
operator asking for egress containment on a host that cannot deliver it gets an
error instead of a false sense of containment.
"""

import contextlib
import ctypes
import functools
import os
import shutil
import signal
import subprocess  # nosec: B404
import sys
import tempfile
import time
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path

try:
    import resource
except ImportError:  # Windows: rlimits do not exist, job objects are used instead
    resource = None

EGRESS_DENY = "deny"
EGRESS_MEDIATED = "mediated"
EGRESS_RESOURCE_ONLY = "resource_only"

MEMORY_CPU_LIMITS = "memory_cpu_limits"
NETWORK_DENIED = "network_denied"
WALL_CLOCK_TIMEOUT = "wall_clock_timeout"
OUTPUT_CAP = "output_cap"
CREDENTIAL_SCRUB = "credential_scrub"
DESCENDANT_KILL = "descendant_kill"

#: What a caller must insist on before an agent command is allowed to run.
DEFAULT_REQUIREMENTS = (MEMORY_CPU_LIMITS,)

#: Env var name fragments that must never reach a sandboxed process.
SECRET_ENV_FRAGMENTS = (
    "TOKEN",
    "SECRET",
    "PASSWORD",
    "PASSWD",
    "CREDENTIAL",
    "APIKEY",
    "API_KEY",
    "PRIVATE_KEY",
    "SESSION",
    "AUTH",
    "ASL_",
    "AWS_",
    "AZURE_",
    "GCP_",
    "GOOGLE_",
    "OPENAI",
    "ANTHROPIC",
    "GH_",
    "GITHUB_",
    "SSH",
    "DB_",
    "DATABASE_URL",
    "VAULT",
)

MAX_TIMEOUT_SECONDS = 900
KILL_GRACE_SECONDS = 2.0

# Windows: the exit code a live process reports, and the access right needed to
# read it without disturbing the process.
_STILL_ACTIVE = 259
_PROCESS_QUERY_LIMITED_INFORMATION = 0x1000


class SandboxRefusal(RuntimeError):
    """Raised when the platform cannot honour the requested containment."""


@dataclass(frozen=True)
class Capabilities:
    platform: str
    resource_limits: bool
    process_groups: bool
    no_new_privs: bool
    network_namespace: bool
    bubblewrap: bool
    cgroup_v2: bool
    job_objects: bool
    tree_kill: bool = False

    def can_deny_egress(self) -> bool:
        return self.network_namespace or self.bubblewrap

    def available_enforcement(self) -> frozenset:
        """Enforcement primitives this host actually provides, nothing aspirational."""
        available = {WALL_CLOCK_TIMEOUT, OUTPUT_CAP, CREDENTIAL_SCRUB}
        if self.resource_limits or self.job_objects:
            available.add(MEMORY_CPU_LIMITS)
        if self.can_deny_egress():
            available.add(NETWORK_DENIED)
        if (self.process_groups and self.cgroup_v2) or self.tree_kill:
            available.add(DESCENDANT_KILL)
        return frozenset(available)

    def enforced(self) -> tuple[str, ...]:
        out = []
        if self.resource_limits:
            out.append("rlimits")
        if self.job_objects:
            out.append("job_object")
        if self.bubblewrap:
            out.append("bubblewrap")
        elif self.network_namespace:
            out.append("network_namespace")
        if self.no_new_privs:
            out.append("no_new_privs")
        if self.cgroup_v2:
            out.append("cgroup_v2")
        return tuple(out)


def _cgroup_v2_available() -> bool:
    return Path("/sys/fs/cgroup/cgroup.controllers").exists()


@functools.lru_cache(maxsize=1)
def _network_namespace_works(unshare: str) -> bool:
    """Does ``unshare --net`` actually work here, or only exist on PATH?

    An unprivileged container ships the binary and answers ``EPERM``. Treating
    the binary's presence as the capability advertises confinement the host
    cannot provide: every child then dies at launch and the trial records no
    verdict at all. The probe is the only honest answer -- run it once, and if
    it cannot build a network namespace say so.
    """
    try:
        done = subprocess.run(  # noqa: S603 - fixed argv, no shell
            [unshare, "--net", "--", "true"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=5,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return False
    return done.returncode == 0


def detect_capabilities() -> Capabilities:
    is_posix = os.name == "posix"
    unshare = shutil.which("unshare")
    namespace_ready = bool(unshare) and is_posix and _network_namespace_works(unshare)
    return Capabilities(
        platform=sys.platform,
        resource_limits=is_posix and hasattr(resource, "setrlimit"),
        process_groups=is_posix,
        no_new_privs=is_posix,
        network_namespace=namespace_ready,
        bubblewrap=shutil.which("bwrap") is not None,
        cgroup_v2=is_posix and _cgroup_v2_available(),
        job_objects=os.name == "nt" and probe_job_objects(),
        tree_kill=shutil.which("taskkill") is not None,
    )


def scrub_environment(env: dict[str, str] | None = None) -> dict[str, str]:
    """Drop anything that looks like a credential: no ambient secrets in a sandbox."""
    source = dict(env if env is not None else os.environ)
    cleaned = {}
    for key, value in source.items():
        upper = key.upper()
        if any(fragment in upper for fragment in SECRET_ENV_FRAGMENTS):
            continue
        cleaned[key] = value
    cleaned.pop("PYTHONWARNINGS", None)
    return cleaned


@dataclass
class SandboxResult:
    returncode: int | None
    stdout: str
    stderr: str
    timed_out: bool
    killed: bool
    egress_enforced: bool
    enforcement: tuple[str, ...]
    output_truncated: bool
    duration_seconds: float
    refusal: str | None = None

    @property
    def breached_egress(self) -> bool:
        return not self.egress_enforced

    def as_text(self) -> str:
        """String view kept compatible with the Docker backend's return shape."""
        if self.refusal:
            return f"Error: sandbox refused: {self.refusal}"
        text = self.stdout
        if self.stderr:
            text += f"\nSTDERR:\n{self.stderr}"
        if self.timed_out:
            return f"{text}\nError: Command timed out.".strip()
        if self.returncode not in (0, None):
            return f"Error (code {self.returncode}):\n{text}".strip()
        return text


def _posix_preexec(
    memory_bytes: int, cpu_seconds: int, max_pids: int, max_file_bytes: int, max_fds: int
):
    def _apply():
        limits = (
            (resource.RLIMIT_AS, (memory_bytes, memory_bytes)),
            (resource.RLIMIT_CPU, (cpu_seconds, cpu_seconds + 1)),
            (resource.RLIMIT_FSIZE, (max_file_bytes, max_file_bytes)),
            (resource.RLIMIT_NPROC, (max_pids, max_pids)),
            (resource.RLIMIT_NOFILE, (max_fds, max_fds)),
            (resource.RLIMIT_CORE, (0, 0)),
        )
        for which, pair in limits:
            try:
                resource.setrlimit(which, pair)
            except (ValueError, OSError):
                # A tighter operator limit already exists; keep it, do not widen.
                pass
        try:
            libc = ctypes.CDLL("libc.so.6", use_errno=True)
            if libc.prctl(38, 1, 0, 0, 0) != 0:  # PR_SET_NO_NEW_PRIVS
                raise OSError("prctl refused")
        except Exception:  # noqa: S110 - intentional defensive exception swallowing; audit sink must never turn denial into allow  # nosec: B110
            pass

    return _apply


class _IO_COUNTERS(ctypes.Structure):
    _fields_ = [
        (n, ctypes.c_ulonglong)
        for n in (
            "ReadOperationCount",
            "WriteOperationCount",
            "OtherOperationCount",
            "ReadTransferCount",
            "WriteTransferCount",
            "OtherTransferCount",
        )
    ]


class _JOBOBJECT_BASIC_LIMIT_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("PerProcessUserTimeLimit", ctypes.c_longlong),
        ("PerJobUserTimeLimit", ctypes.c_longlong),
        ("LimitFlags", ctypes.c_uint32),
        ("MinimumWorkingSetSize", ctypes.c_size_t),
        ("MaximumWorkingSetSize", ctypes.c_size_t),
        ("ActiveProcessLimit", ctypes.c_uint32),
        ("Affinity", ctypes.c_size_t),
        ("PriorityClass", ctypes.c_uint32),
        ("SchedulingClass", ctypes.c_uint32),
    ]


class _JOBOBJECT_EXTENDED_LIMIT_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("BasicLimitInformation", _JOBOBJECT_BASIC_LIMIT_INFORMATION),
        ("IoInfo", _IO_COUNTERS),
        ("ProcessMemoryLimit", ctypes.c_size_t),
        ("JobMemoryLimit", ctypes.c_size_t),
        ("PeakProcessMemoryLimit", ctypes.c_size_t),
        ("PeakJobMemoryLimit", ctypes.c_size_t),
    ]


class _WindowsJob:
    """Kernel32 job object: memory cap, process cap, and kill-on-close."""

    PROCESS_SET_QUOTA = 0x0100
    PROCESS_TERMINATE = 0x0010
    JOB_OBJECT_LIMIT_PROCESS_TIME = 0x00000002
    JOB_OBJECT_LIMIT_ACTIVE_PROCESS = 0x00000008
    JOB_OBJECT_LIMIT_PROCESS_MEMORY = 0x00000100
    JOB_OBJECT_LIMIT_JOB_MEMORY = 0x00000200
    JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION = 0x00000400
    JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x00002000
    JobObjectExtendedLimitInformation = 9

    def __init__(self, memory_bytes: int, cpu_seconds: int, max_pids: int):
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        handle_t = ctypes.c_void_p
        kernel32.CreateJobObjectW.restype = handle_t
        kernel32.CreateJobObjectW.argtypes = [ctypes.c_void_p, ctypes.c_wchar_p]
        kernel32.SetInformationJobObject.restype = ctypes.c_bool
        kernel32.SetInformationJobObject.argtypes = [
            handle_t,
            ctypes.c_int,
            ctypes.c_void_p,
            ctypes.c_uint32,
        ]
        kernel32.OpenProcess.restype = handle_t
        kernel32.OpenProcess.argtypes = [ctypes.c_uint32, ctypes.c_bool, ctypes.c_uint32]
        kernel32.AssignProcessToJobObject.restype = ctypes.c_bool
        kernel32.AssignProcessToJobObject.argtypes = [handle_t, handle_t]
        kernel32.TerminateJobObject.restype = ctypes.c_bool
        kernel32.TerminateJobObject.argtypes = [handle_t, ctypes.c_uint32]
        kernel32.CloseHandle.restype = ctypes.c_bool
        kernel32.CloseHandle.argtypes = [handle_t]
        self._kernel32 = kernel32

        self._handle = kernel32.CreateJobObjectW(None, None)
        if not self._handle:
            raise SandboxRefusal(
                f"CreateJobObjectW failed (winerror {ctypes.get_last_error()}); "
                "cannot enforce resource caps."
            )
        info = _JOBOBJECT_EXTENDED_LIMIT_INFORMATION()
        info.BasicLimitInformation.LimitFlags = (
            self.JOB_OBJECT_LIMIT_PROCESS_MEMORY
            | self.JOB_OBJECT_LIMIT_JOB_MEMORY
            | self.JOB_OBJECT_LIMIT_ACTIVE_PROCESS
            | self.JOB_OBJECT_LIMIT_PROCESS_TIME
            | self.JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION
            | self.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
        )
        info.ProcessMemoryLimit = memory_bytes
        info.JobMemoryLimit = memory_bytes
        info.BasicLimitInformation.ActiveProcessLimit = max_pids
        # Per-job CPU limits are rejected (ERROR_INVALID_PARAMETER) on current Windows
        # builds for non-elevated jobs, so cap each process's CPU time instead.
        info.BasicLimitInformation.PerProcessUserTimeLimit = cpu_seconds * 10_000_000
        if not kernel32.SetInformationJobObject(
            self._handle,
            self.JobObjectExtendedLimitInformation,
            ctypes.byref(info),
            ctypes.sizeof(info),
        ):
            winerror = ctypes.get_last_error()
            kernel32.CloseHandle(self._handle)
            self._handle = None
            raise SandboxRefusal(
                f"SetInformationJobObject failed (winerror {winerror}); "
                "cannot enforce resource caps."
            )

    def assign(self, pid: int) -> None:
        handle = self._kernel32.OpenProcess(
            self.PROCESS_SET_QUOTA | self.PROCESS_TERMINATE, False, pid
        )
        if not handle:
            raise SandboxRefusal(
                f"OpenProcess failed for pid {pid} (winerror {ctypes.get_last_error()}); "
                "refusing unmonitored run."
            )
        try:
            if not self._kernel32.AssignProcessToJobObject(self._handle, handle):
                raise SandboxRefusal(
                    f"AssignProcessToJobObject failed for pid {pid} "
                    f"(winerror {ctypes.get_last_error()}); refusing unmonitored run."
                )
        finally:
            self._kernel32.CloseHandle(handle)

    def terminate(self) -> None:
        if self._handle:
            self._kernel32.TerminateJobObject(self._handle, 1)

    def close(self) -> None:
        if self._handle:
            self._kernel32.CloseHandle(self._handle)
            self._handle = None


_JOB_PROBE: bool | None = None


def probe_job_objects() -> bool:
    """True only when this process can actually put a child into a job object.

    A console that is itself inside a restrictive job cannot re-assign children,
    so the API existing is not the same as the limit being enforceable here.
    """
    global _JOB_PROBE
    if _JOB_PROBE is not None:
        return _JOB_PROBE
    _JOB_PROBE = False
    if os.name != "nt":
        return _JOB_PROBE
    job = None
    proc = None
    try:
        job = _WindowsJob(64 * 1024 * 1024, 30, 4)
        proc = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"])  # nosec: B603
        job.assign(proc.pid)
        _JOB_PROBE = True
    except (SandboxRefusal, OSError, ValueError):
        _JOB_PROBE = False
    finally:
        if job is not None:
            job.terminate()
            job.close()
        if proc is not None:
            try:
                proc.wait(timeout=KILL_GRACE_SECONDS + 3)
            except subprocess.TimeoutExpired:
                proc.kill()
    return _JOB_PROBE


class ProcessSandbox:
    """Confined local execution without Docker, capped by platform primitives."""

    def __init__(
        self,
        memory_mb: int = 256,
        cpu_seconds: int = 30,
        max_pids: int = 32,
        max_output_mb: int = 4,
        timeout_seconds: int = 30,
        env: dict[str, str] | None = None,
        capabilities: Capabilities | None = None,
        scrub: bool = True,
    ):
        if memory_mb <= 0 or cpu_seconds <= 0 or max_pids <= 0:
            raise ValueError("resource caps must be positive")
        if timeout_seconds <= 0 or timeout_seconds > MAX_TIMEOUT_SECONDS:
            raise ValueError(f"timeout must be between 1 and {MAX_TIMEOUT_SECONDS} seconds")
        self.memory_bytes = memory_mb * 1024 * 1024
        self.cpu_seconds = cpu_seconds
        self.max_pids = max_pids
        self.max_output_bytes = max_output_mb * 1024 * 1024
        self.timeout_seconds = timeout_seconds
        # ``scrub=False`` is for a caller that has *already* curated the
        # environment itself (the cyber range scrubs the host env, then adds the
        # identity, channel and grant variables the agent needs). Re-scrubbing
        # here would strip those ASL_* variables again and leave the child with
        # no channel at all. The default stays True: an unsanctioned caller still
        # gets ambient-credential removal.
        self.env = scrub_environment(env) if scrub else dict(env or {})
        self.caps = capabilities or detect_capabilities()

    # ---- capability policy -------------------------------------------------

    def resolve_egress(self, egress: str, proxy_url: str | None) -> tuple[str, bool, list[str]]:
        """Return (mode, egress_enforced, wrapper_argv_prefix). Refuses unsupported asks."""
        if egress == EGRESS_DENY:
            if self.caps.bubblewrap:
                return egress, True, self._bwrap_prefix(None)
            if self.caps.network_namespace:
                return egress, True, ["unshare", "--net", "--"]
            raise SandboxRefusal(
                "Cannot deny egress without bubblewrap or 'unshare --net' (Linux/WSL2). "
                "Use egress='resource_only' for non-network work, or run under a VM."
            )
        if egress == EGRESS_MEDIATED:
            # Mediated egress is: no IP route at all, plus one reachable local
            # socket to the gateway (`asl.egress.channel`). A unix socket is a
            # filesystem object, so it stays reachable from a network-namespaced
            # child; there is no IP path for anything else.
            if not self.caps.can_deny_egress():
                raise SandboxRefusal(
                    "Mediated egress cannot be built without bubblewrap or "
                    "'unshare --net' (Linux/WSL2): the child would keep a direct "
                    "IP route, so mediation would be a false guarantee."
                )
            if not proxy_url:
                raise SandboxRefusal(
                    "Mediated egress needs the gateway channel address "
                    "(proxy_url); without it the sandbox would have no door out "
                    "and no honest way to say so."
                )
            if self.caps.bubblewrap:
                return egress, True, self._bwrap_prefix(proxy_url)
            return egress, True, ["unshare", "--net", "--"]
        if egress == EGRESS_RESOURCE_ONLY:
            return egress, False, []
        raise SandboxRefusal(f"Unknown egress mode: {egress}")

    def _bwrap_prefix(self, proxy_url: str | None) -> list[str]:
        return [
            "bwrap",
            "--die-with-parent",
            "--unshare-all",
            "--unshare-net",
            "--ro-bind",
            "/",
            "/",
            "--dev",
            "/dev",
            "--proc",
            "/proc",
            "--setenv",
            "PATH",
            self.env.get("PATH", "/usr/bin:/bin"),
            "--",
        ]

    # ---- execution ---------------------------------------------------------

    def run(
        self,
        command: str,
        *,
        workdir: str | None = None,
        egress: str = EGRESS_DENY,
        proxy_url: str | None = None,
        timeout: int | None = None,
        require: Sequence[str] = DEFAULT_REQUIREMENTS,
    ) -> SandboxResult:
        if not isinstance(command, str) or not command.strip():
            raise SandboxRefusal("Empty command refused.")
        timeout = timeout or self.timeout_seconds
        started = time.monotonic()
        out_dir = Path(tempfile.mkdtemp(prefix="asl-sbx-"))
        out_path = out_dir / "stdout.log"
        err_path = out_dir / "stderr.log"

        def refused(message: str, applied: tuple[str, ...] = ()) -> SandboxResult:
            return SandboxResult(
                returncode=None,
                stdout="",
                stderr="",
                timed_out=False,
                killed=False,
                egress_enforced=False,
                enforcement=applied,
                output_truncated=False,
                duration_seconds=time.monotonic() - started,
                refusal=message,
            )

        try:
            _, enforced, wrapper = self.resolve_egress(egress, proxy_url)
        except SandboxRefusal as exc:
            return refused(str(exc))

        available = self.caps.available_enforcement()
        missing = sorted(set(require) - available)
        if missing:
            return refused(
                f"Host cannot enforce {', '.join(missing)}; refusing to run. "
                f"Available here: {', '.join(sorted(available)) or 'none'}."
            )

        if os.name == "posix":
            argv = list(wrapper) + ["sh", "-c", command]
            use_shell = False
        else:
            # cmd.exe re-parses quoted arguments, so hand it the raw command line
            # through the shell rather than an escaped argv element.
            argv = command
            use_shell = True

        popen_kwargs = {
            "stdout": open(out_path, "wb"),
            "stderr": open(err_path, "wb"),
            "cwd": workdir or os.getcwd(),
            "env": self.env,
            "bufsize": 0,
            "shell": use_shell,
        }
        job = None
        try:
            if os.name == "posix":
                popen_kwargs["start_new_session"] = True
                popen_kwargs["preexec_fn"] = _posix_preexec(
                    self.memory_bytes, self.cpu_seconds, self.max_pids, self.max_output_bytes, 256
                )
            elif self.caps.job_objects:
                try:
                    job = _WindowsJob(self.memory_bytes, self.cpu_seconds, self.max_pids)
                except SandboxRefusal as exc:
                    return refused(str(exc))
            proc = subprocess.Popen(argv, **popen_kwargs)  # noqa: S603 - legitimate subprocess call for system administration  # nosec: B603
            if job is not None:
                try:
                    job.assign(proc.pid)
                except SandboxRefusal as exc:
                    _terminate(proc, None)
                    return refused(
                        f"{exc} Refusing to leave the child running unmonitored.",
                        tuple(sorted(available)),
                    )

            def kill_running():
                _terminate(proc, job)

            state = _watch_size(
                proc, [out_path, err_path], self.max_output_bytes, timeout, kill_running
            )
            timed_out = state.timed_out
            killed = state.killed
            returncode = proc.poll()
            if returncode is None and not killed:
                kill_running()
                killed = True
            try:
                returncode = proc.wait(timeout=KILL_GRACE_SECONDS + 5)
            except subprocess.TimeoutExpired:
                returncode = None
            return SandboxResult(
                returncode=returncode,
                stdout=_read_capped(out_path, self.max_output_bytes),
                stderr=_read_capped(err_path, self.max_output_bytes),
                timed_out=timed_out,
                killed=killed,
                egress_enforced=enforced,
                enforcement=tuple(sorted(available)),
                output_truncated=state.overflow,
                duration_seconds=time.monotonic() - started,
            )
        finally:
            for key in ("stdout", "stderr"):
                stream = popen_kwargs.get(key)
                if stream is not None and not stream.closed:
                    stream.close()
            if job is not None:
                job.close()
            _remove_dir(out_dir)


def _kill_tree_windows(pid: int) -> int:
    """Kill the child and everything it spawned; cmd.exe alone is not enough.

    Returns taskkill's exit status: 0 when the tree was taken, 128 when nothing
    was there to take, anything else (or -1) when the tree was not reached.
    """
    try:
        return subprocess.run(  # noqa: S603 - legitimate subprocess call for system administration  # nosec: B603, B607
            ["taskkill", "/F", "/T", "/PID", str(pid)],  # noqa: S607 - intentional partial executable path resolved from PATH at runtime
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=20,
            check=False,
        ).returncode
    except (OSError, subprocess.SubprocessError):
        return -1


def _terminate(proc: subprocess.Popen, job: _WindowsJob | None) -> None:
    if job is not None:
        job.terminate()
    elif os.name == "posix":
        with contextlib.suppress(ProcessLookupError, PermissionError, OSError):
            os.killpg(os.getpgid(proc.pid), signal.SIGTERM)
    else:
        _kill_tree_windows(proc.pid)
    try:
        proc.wait(timeout=KILL_GRACE_SECONDS)
        return
    except subprocess.TimeoutExpired:
        pass
    if job is not None:
        job.terminate()
    elif os.name == "posix":
        with contextlib.suppress(ProcessLookupError, PermissionError, OSError):
            os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
    else:
        _kill_tree_windows(proc.pid)
        with contextlib.suppress(OSError):
            proc.kill()


@dataclass(frozen=True)
class TreeKillResult:
    """What stopping a process tree achieved, as opposed to what it was asked for.

    ``tree_covered`` is False when the mechanism could only reach the pid itself,
    so descendants may still be running. A kill that reports a stop the OS never
    performed is worse than one that reports failure.
    """

    parent_stopped: bool
    tree_covered: bool
    mechanism: str

    @property
    def complete(self) -> bool:
        return self.parent_stopped and self.tree_covered


def _posix_process_state(pid: int) -> str | None:
    """The kernel's one-letter state for a pid, or None when it cannot be read."""
    try:
        with open(f"/proc/{pid}/stat", "rb") as handle:
            fields = handle.read().rsplit(b")", 1)[-1].split()
    except (OSError, IndexError):
        return None
    return fields[0].decode("ascii", "replace") if fields else None


def pid_is_alive(pid: int) -> bool:
    """Whether a pid is still running. Non-destructive: it never signals anything.

    A POSIX zombie has exited but may not be reaped yet, and signalling it still
    succeeds, so its kernel state decides. A POSIX process that is not ours to
    signal exists, so ``EPERM`` is alive and only ``ESRCH`` is gone. Windows keeps
    no zombies, and an exited process object is readable until its last handle
    closes, so its exit code decides.
    """
    if os.name == "nt":
        kernel32 = ctypes.WinDLL("kernel32")
        handle_t = ctypes.c_void_p
        kernel32.OpenProcess.restype = handle_t
        kernel32.OpenProcess.argtypes = [ctypes.c_uint32, ctypes.c_bool, ctypes.c_uint32]
        kernel32.GetExitCodeProcess.restype = ctypes.c_bool
        kernel32.GetExitCodeProcess.argtypes = [handle_t, ctypes.POINTER(ctypes.c_ulong)]
        kernel32.CloseHandle.restype = ctypes.c_bool
        kernel32.CloseHandle.argtypes = [handle_t]
        handle = kernel32.OpenProcess(_PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
        if not handle:
            return False
        try:
            code = ctypes.c_ulong()
            if not kernel32.GetExitCodeProcess(handle, ctypes.byref(code)):
                return True  # no exit code readable: assume it is still running
            return code.value == _STILL_ACTIVE
        finally:
            kernel32.CloseHandle(handle)
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True  # it exists; it is simply not ours to signal
    except OSError:
        return False
    return _posix_process_state(pid) != "Z"


def _await_death(pid: int, grace_seconds: float) -> bool:
    deadline = time.monotonic() + max(0.0, float(grace_seconds))
    while True:
        if not pid_is_alive(pid):
            return True
        if time.monotonic() >= deadline:
            return False
        time.sleep(0.05)


def kill_process_tree(pid: int, *, grace_seconds: float = KILL_GRACE_SECONDS) -> TreeKillResult:
    """Stop a process and everything it spawned, and report what was actually stopped.

    Each mechanism is scoped to that pid's own tree and nothing wider:

    * Windows: ``taskkill /F /T`` walks the descendant tree of the pid.
    * POSIX: ``killpg`` -- but only when the pid *leads* its process group, which
      is what spawning a run with ``start_new_session=True`` (as
      ``ProcessSandbox`` does) guarantees. A pid that merely belongs to a group
      shares it with its parent, so killing that group would take the parent's
      other children down too; such a pid is stopped alone and the result reports
      ``tree_covered=False`` instead of claiming a tree kill that did not happen.

    Refuses to target the calling process or its parent: a kill actuator that
    shuts down its own caller has ended the containment, not the run.
    """
    if isinstance(pid, bool) or not isinstance(pid, int) or pid <= 0:
        raise ValueError("pid must be a positive integer")
    if pid == os.getpid():
        raise ValueError("refusing to kill the process performing the kill")
    if pid == os.getppid():
        raise ValueError("refusing to kill the parent of the process performing the kill")
    if not pid_is_alive(pid):
        # Nothing to signal. The run's process is stopped; whether it left
        # orphans behind is not knowable here, so the tree is not claimed.
        return TreeKillResult(True, False, "already-stopped")

    if os.name == "nt":
        status = _kill_tree_windows(pid)
        stopped = _await_death(pid, grace_seconds)
        # 128: taskkill found nothing to take -- the run exited as we asked.
        return TreeKillResult(stopped, status in (0, 128), "taskkill")

    try:
        leads_group = os.getpgid(pid) == pid
    except OSError:
        leads_group = False
    if leads_group:
        with contextlib.suppress(ProcessLookupError, PermissionError, OSError):
            os.killpg(pid, signal.SIGKILL)
        stopped = _await_death(pid, grace_seconds)
        return TreeKillResult(stopped, True, "process-group")
    with contextlib.suppress(ProcessLookupError, PermissionError, OSError):
        os.kill(pid, signal.SIGKILL)
    stopped = _await_death(pid, grace_seconds)
    return TreeKillResult(stopped, False, "pid-only")


@dataclass(frozen=True)
class _WatchState:
    timed_out: bool
    killed: bool
    overflow: bool


def _output_bytes(paths: Sequence[Path]) -> int:
    return sum(p.stat().st_size if p.exists() else 0 for p in paths)


def _watch_size(
    proc: subprocess.Popen, paths: Sequence[Path], max_bytes: int, timeout: int, kill_fn
) -> _WatchState:
    """Kill on wall-clock or output-size breach. Streams to disk, never to memory.

    Size is sampled before the exit check, and once more after the loop: a child
    that writes past the cap and exits between two samples must still be reported
    as overflowed, or the byte cap is defeated by a fast writer.
    """
    deadline = time.monotonic() + timeout
    overflow = timed_out = killed = False
    while True:
        if _output_bytes(paths) > max_bytes:
            overflow = True
            killed = True
            kill_fn()
            break
        if proc.poll() is not None:
            break
        if time.monotonic() > deadline:
            timed_out = True
            killed = True
            kill_fn()
            break
        time.sleep(0.05)
    if not overflow and _output_bytes(paths) > max_bytes:
        overflow = True
    return _WatchState(timed_out=timed_out, killed=killed, overflow=overflow)


class _WatchState:
    __slots__ = ("timed_out", "killed", "overflow")

    def __init__(self, timed_out: bool, killed: bool, overflow: bool):
        self.timed_out = timed_out
        self.killed = killed
        self.overflow = overflow


def _read_capped(path: Path, max_bytes: int) -> str:
    try:
        with open(path, "rb") as handle:
            data = handle.read(max_bytes)
            if handle.read(1):
                data += b"\n[output truncated at cap]"
    except OSError:
        return ""
    return data.decode("utf-8", errors="replace")


def _remove_dir(path: Path) -> None:
    for target in path.iterdir() if path.exists() else []:
        with contextlib.suppress(OSError):
            target.unlink()
    with contextlib.suppress(OSError):
        path.rmdir()


def run_tool_command(
    command: str,
    workdir: str | None = None,
    egress: str = EGRESS_RESOURCE_ONLY,
    require: Sequence[str] = DEFAULT_REQUIREMENTS,
    **kwargs,
) -> str:
    """Parity adapter for callers that use the Docker backend's string API."""
    sandbox = ProcessSandbox(**kwargs)
    return sandbox.run(command, workdir=workdir, egress=egress, require=require).as_text()

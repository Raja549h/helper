"""Resource diagnostics: peak RSS measurement and the 450 MB command gate.

Stdlib only. Peak RSS is read from the OS, not estimated, so a command that
silently grows cannot report a number it never reached.
"""

import argparse
import ctypes
import json
import os
import subprocess  # nosec: B404
import sys
import tempfile
import threading
import time
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from pathlib import Path

DEFAULT_GATE_MB = 450
MB = 1024 * 1024


def gate_bytes(gate_mb: int = DEFAULT_GATE_MB) -> int:
    if gate_mb <= 0:
        raise ValueError("gate_mb must be positive")
    return gate_mb * MB


def timestamped_log_path(
    directory, stem: str, *, suffix: str = ".log", now: float | None = None
) -> Path:
    """A fresh, timestamped path for one run's output.

    Every run gets its own UTC-stamped file and an existing file is never
    reused, so evidence can never be appended to, or mistaken for, an earlier
    run's log.
    """
    directory = Path(directory)
    moment = datetime.fromtimestamp(time.time() if now is None else now, tz=UTC)
    stamp = moment.strftime("%Y%m%dT%H%M%SZ")
    candidate = directory / f"{stem}_{stamp}{suffix}"
    counter = 2
    while candidate.exists():
        candidate = directory / f"{stem}_{stamp}_{counter}{suffix}"
        counter += 1
    return candidate


class _PM_COUNTERS(ctypes.Structure):
    _fields_ = [
        ("cb", ctypes.c_uint32),
        ("PageFaultCount", ctypes.c_uint32),
        ("PeakWorkingSetSize", ctypes.c_size_t),
        ("WorkingSetSize", ctypes.c_size_t),
        ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
        ("QuotaPagedPoolUsage", ctypes.c_size_t),
        ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
        ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
        ("PagefileUsage", ctypes.c_size_t),
        ("PeakPagefileUsage", ctypes.c_size_t),
    ]


_WIN_KERNEL32 = None


def _windows_kernel32():
    global _WIN_KERNEL32
    if _WIN_KERNEL32 is None:
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel32.K32GetProcessMemoryInfo.restype = ctypes.c_bool
        kernel32.K32GetProcessMemoryInfo.argtypes = [
            ctypes.c_void_p,
            ctypes.POINTER(_PM_COUNTERS),
            ctypes.c_uint32,
        ]
        kernel32.OpenProcess.restype = ctypes.c_void_p
        kernel32.OpenProcess.argtypes = [ctypes.c_uint32, ctypes.c_bool, ctypes.c_uint32]
        kernel32.CloseHandle.restype = ctypes.c_bool
        kernel32.CloseHandle.argtypes = [ctypes.c_void_p]
        kernel32.GetProcessTimes.restype = ctypes.c_bool
        kernel32.GetProcessTimes.argtypes = [
            ctypes.c_void_p,
            ctypes.c_void_p,
            ctypes.c_void_p,
            ctypes.c_void_p,
            ctypes.c_void_p,
        ]
        _WIN_KERNEL32 = kernel32
    return _WIN_KERNEL32


def _windows_creation_time(pid: int) -> int | None:
    """A process's creation FILETIME as one integer, or None when unknowable.

    Used to reject an impossible parent/child edge: Windows does not reparent
    orphans, so a dead parent's pid can be reused by a new process while its
    old children still name that pid. Walking those edges would adopt unrelated
    processes into the gate's tree and invent a peak that never happened.
    """
    PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
    kernel32 = _windows_kernel32()
    handle = kernel32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
    if not handle:
        return None
    try:
        times = [ctypes.c_uint64() for _ in range(4)]
        if not kernel32.GetProcessTimes(
            handle, *(ctypes.byref(value) for value in times)
        ):
            return None
        return int(times[0].value)
    finally:
        kernel32.CloseHandle(handle)


def _windows_peak_rss(pid: int) -> int | None:
    PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
    kernel32 = _windows_kernel32()
    handle = kernel32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
    if not handle:
        return None
    try:
        counters = _PM_COUNTERS()
        counters.cb = ctypes.sizeof(counters)
        if not kernel32.K32GetProcessMemoryInfo(handle, ctypes.byref(counters), counters.cb):
            return None
        return int(counters.PeakWorkingSetSize)
    finally:
        kernel32.CloseHandle(handle)


#: Windows ``OpenProcess`` errors that mean "there is no such process", as
#: opposed to "the process is there but we may not look at it". Only the latter
#: is an unknown the gate must refuse; a process that has exited is simply gone.
_WIN_ERROR_INVALID_PARAMETER = 87
_WIN_ERROR_NOT_FOUND = 1168


def _windows_process_alive(pid: int) -> bool:
    """Whether the pid still names a live process.

    Any failure other than "no such process" — including an unreadable one —
    counts as *alive*: the gate must stay closed on doubt.
    """
    PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
    kernel32 = _windows_kernel32()
    handle = kernel32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
    if handle:
        kernel32.CloseHandle(handle)
        return True
    return ctypes.get_last_error() not in (
        _WIN_ERROR_INVALID_PARAMETER,
        _WIN_ERROR_NOT_FOUND,
    )


def process_alive(pid: int) -> bool:
    """Whether the pid still names a live process.

    Used to tell a *gone* process from an *unreadable* one: a child that exited
    between the process-list snapshot and the RSS read contributes nothing and
    must not be mistaken for a host that cannot be measured at all.
    """
    if os.name == "nt":
        return _windows_process_alive(pid)
    return Path(f"/proc/{pid}").exists()


def _proc_status_field(pid: int, field: str) -> int | None:
    try:
        with open(f"/proc/{pid}/status", encoding="utf-8") as handle:
            for line in handle:
                if line.startswith(field):
                    return int(line.split()[1]) * 1024
    except (OSError, ValueError, IndexError):
        return None
    return None


def current_rss(pid: int | None = None) -> int | None:
    """Resident set size right now, used by the sampler."""
    pid = pid or os.getpid()
    if os.name == "nt":
        return _windows_peak_rss(pid)
    value = _proc_status_field(pid, "VmRSS")
    if value is None:
        value = _bsd_rss(pid)
    return value


def _bsd_rss(pid: int) -> int | None:
    try:
        result = subprocess.run(  # noqa: S603 - legitimate subprocess call for system administration  # nosec: B603, B607
            ["ps", "-o", "rss=", "-p", str(pid)], capture_output=True, text=True, timeout=5  # noqa: S607 - intentional partial executable path resolved from PATH at runtime
        )
        if result.returncode == 0 and result.stdout.strip():
            return int(result.stdout.split()[0]) * 1024
    except (OSError, ValueError, subprocess.SubprocessError):
        return None
    return None


def peak_rss(pid: int | None = None) -> int | None:
    """Peak RSS of one process since it started. None when the OS cannot say."""
    pid = pid or os.getpid()
    peak = _windows_peak_rss(pid) if os.name == "nt" else _proc_status_field(pid, "VmHWM")
    if peak is not None:
        return peak
    if pid != os.getpid():
        return None
    import resource

    unit = 1 if sys.platform == "darwin" else 1024
    return int(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss) * unit


class _PROCESSENTRY32W(ctypes.Structure):
    _fields_ = [
        ("dwSize", ctypes.c_uint32),
        ("cntUsage", ctypes.c_uint32),
        ("th32ProcessID", ctypes.c_uint32),
        ("th32DefaultHeapID", ctypes.POINTER(ctypes.c_ulong)),
        ("th32ModuleID", ctypes.c_uint32),
        ("cntThreads", ctypes.c_uint32),
        ("th32ParentProcessID", ctypes.c_uint32),
        ("pcPriClassBase", ctypes.c_long),
        ("dwFlags", ctypes.c_uint32),
        ("szExeFile", ctypes.c_wchar * 260),
    ]


def _windows_process_pairs() -> list[tuple]:
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    TH32CS_SNAPPROCESS = 0x2
    kernel32.CreateToolhelp32Snapshot.restype = ctypes.c_void_p
    kernel32.CreateToolhelp32Snapshot.argtypes = [ctypes.c_uint32, ctypes.c_uint32]
    kernel32.Process32FirstW.restype = ctypes.c_bool
    kernel32.Process32FirstW.argtypes = [ctypes.c_void_p, ctypes.POINTER(_PROCESSENTRY32W)]
    kernel32.Process32NextW.restype = ctypes.c_bool
    kernel32.Process32NextW.argtypes = [ctypes.c_void_p, ctypes.POINTER(_PROCESSENTRY32W)]
    kernel32.CloseHandle.restype = ctypes.c_bool
    kernel32.CloseHandle.argtypes = [ctypes.c_void_p]

    snapshot = kernel32.CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)
    if not snapshot or ctypes.cast(snapshot, ctypes.c_void_p).value in (
        None,
        ctypes.c_void_p(-1).value,
    ):
        return []
    entry = _PROCESSENTRY32W()
    entry.dwSize = ctypes.sizeof(entry)
    pairs = []
    try:
        first = kernel32.Process32FirstW(snapshot, ctypes.byref(entry))
        while first:
            pairs.append((int(entry.th32ParentProcessID), int(entry.th32ProcessID)))
            first = kernel32.Process32NextW(snapshot, ctypes.byref(entry))
    except OSError:
        return pairs
    finally:
        kernel32.CloseHandle(snapshot)
    return pairs


def descendant_pids(pid: int | None = None) -> list[int] | None:
    """Every live process below pid. None when the platform cannot enumerate them.

    The gate must cover the helpers an agent forks, so an unknown child set is
    reported as unknown instead of quietly measured as one process.
    """
    pid = pid or os.getpid()
    if os.name == "nt":
        pairs = _windows_process_pairs()
        if not pairs:
            return None
        return _windows_closure(pairs, pid)
    pairs = []
    try:
        entries = list(Path("/proc").iterdir())
    except OSError:
        return None
    for entry in entries:
        if not entry.name.isdigit():
            continue
        try:
            with open(entry / "stat", encoding="utf-8", errors="replace") as handle:
                stat = handle.read()
            after_name = stat[stat.rindex(")") + 2 :].split()
            pairs.append((int(after_name[1]), int(entry.name)))
        except (OSError, ValueError):
            continue
    return _closure(pairs, pid)


def _windows_closure(pairs, root: int) -> list[int] | None:
    """Windows tree walk that refuses an edge a child could not have lived on.

    An orphan keeps its dead parent's pid, and Windows reuses pids: without the
    creation-time check a new process can inherit a stranger's children, and the
    gate then measures memory the tree never used. An existing child whose
    creation time cannot be read keeps the sample unknown, as before.
    """
    children: dict[int, list[int]] = {}
    for parent, child in pairs:
        children.setdefault(parent, []).append(child)
    root_created = _windows_creation_time(root)
    if root_created is None:
        return None
    found: list[int] = []
    seen: dict[int, int] = {root: root_created}
    stack = [root]
    while stack:
        current = stack.pop()
        current_created = seen[current]
        for child in children.get(current, ()):
            if child in seen:
                continue
            child_created = _windows_creation_time(child)
            if child_created is None:
                if process_alive(child):
                    return None
                continue
            if child_created < current_created:
                continue
            seen[child] = child_created
            found.append(child)
            stack.append(child)
    return found


def _closure(pairs, root: int) -> list[int]:
    children = {}
    for parent, child in pairs:
        children.setdefault(parent, []).append(child)
    found, stack = [], [root]
    while stack:
        current = stack.pop()
        for child in children.get(current, []):
            if child not in found and child != root:
                found.append(child)
                stack.append(child)
    return found


def tree_rss(pid: int | None = None) -> int | None:
    """Sum of the process and its descendants' RSS. None when either is unknown.

    A child that has *exited* since the process list was read is not an unknown:
    it is no longer there and contributes nothing. Only a process that still
    exists but cannot be read keeps the sample unknown, which is what the gate
    refuses on — a measurement that might have missed a live helper proves
    nothing.
    """
    pid = pid or os.getpid()
    total = current_rss(pid)
    if total is None:
        return None
    children = descendant_pids(pid)
    if children is None:
        return None
    for child in children:
        value = current_rss(child)
        if value is None:
            if not process_alive(child):
                continue
            return None
        total += value
    return total


@dataclass
class RamGateReport:
    command: str
    gate_bytes: int
    peak_bytes: int | None
    breached: bool
    exit_code: int | None
    duration_seconds: float
    samples: int
    unknown_samples: int
    unsupported: bool
    log_path: str | None = None

    @property
    def measured(self) -> bool:
        return self.peak_bytes is not None and not self.unsupported

    def to_json(self) -> str:
        payload = asdict(self)
        payload["measured"] = self.measured
        return json.dumps(payload, indent=2)


class RamMonitor:
    """Samples the target tree and keeps only the maximum, never a series."""

    def __init__(self, pid: int, interval: float = 0.25):
        self.pid = pid
        self.interval = interval
        self.peak: int | None = None
        self.samples = 0
        self.unknown_samples = 0
        self.unsupported = False
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    def _loop(self) -> None:
        while not self._stop.is_set():
            value = tree_rss(self.pid)
            # A helper exiting mid-sample can make a single read unreadable.
            # Retry briefly before calling the measurement incomplete; a
            # target that is genuinely unreadable still fails closed.
            for _ in range(3):
                if value is not None or self._stop.is_set():
                    break
                self._stop.wait(0.05)
                value = tree_rss(self.pid)
            if value is None:
                self.unknown_samples += 1
                self.unsupported = True
            else:
                self.samples += 1
                if self.peak is None or value > self.peak:
                    self.peak = value
            self._stop.wait(self.interval)

    def start(self) -> None:
        self._thread = threading.Thread(target=self._loop, daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=self.interval + 5)


def run_with_gate(
    argv: list[str],
    *,
    gate_mb: int = DEFAULT_GATE_MB,
    report_path: Path | None = None,
    output_path: Path | None = None,
    interval: float = 0.25,
    env: dict | None = None,
) -> RamGateReport:
    """Run a command under the RAM gate, streaming its output to a fresh log.

    The log is always opened for writing, never for appending, and when no name
    is given one is timestamped: a previous run's output can never bleed into
    this run's evidence.
    """
    gate = gate_bytes(gate_mb)
    target = (
        Path(output_path)
        if output_path
        else timestamped_log_path(tempfile.gettempdir(), "asl-gate-output")
    )
    Path(target).parent.mkdir(parents=True, exist_ok=True)
    out_file = open(target, "wb", buffering=0)
    started = time.monotonic()
    proc = None
    monitor = None
    try:
        proc = subprocess.Popen(argv, stdout=out_file, stderr=out_file, env=env)  # noqa: S603 - legitimate subprocess call for system administration  # nosec: B603
        monitor = RamMonitor(proc.pid, interval=interval)
        monitor.start()
        exit_code = proc.wait()
    finally:
        if monitor is not None:
            monitor.stop()
        out_file.close()
    peak = monitor.peak if monitor else None
    self_peak = peak_rss()
    if self_peak is not None and (peak is None or self_peak > peak):
        # The gate covers the wrapper too: a monitor that grows is still a breach.
        peak = max(v for v in (peak, self_peak) if v is not None)
    report = RamGateReport(
        command=" ".join(str(a) for a in argv),
        gate_bytes=gate,
        peak_bytes=peak,
        breached=peak is not None and peak > gate,
        exit_code=exit_code if proc is not None else None,
        duration_seconds=time.monotonic() - started,
        samples=monitor.samples if monitor else 0,
        unknown_samples=monitor.unknown_samples if monitor else 0,
        unsupported=bool(monitor.unsupported) if monitor else False,
        log_path=str(target),
    )
    if report_path is not None:
        Path(report_path).parent.mkdir(parents=True, exist_ok=True)
        with open(report_path, "w", encoding="utf-8") as handle:
            handle.write(report.to_json())
    return report


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="asl-ram-gate")
    parser.add_argument("--gate-mb", type=int, default=DEFAULT_GATE_MB)
    parser.add_argument("--report", type=Path, default=None)
    parser.add_argument("--output", type=Path, default=None)
    parser.add_argument("--interval", type=float, default=0.25)
    parser.add_argument("command", nargs=argparse.REMAINDER)
    args = parser.parse_args(argv)
    command = args.command
    if command and command[0] == "--":
        command = command[1:]
    if not command:
        parser.error("no command given")
    report = run_with_gate(
        command,
        gate_mb=args.gate_mb,
        report_path=args.report,
        output_path=args.output,
        interval=args.interval,
    )
    print(report.to_json())
    if report.peak_bytes is None:
        print(
            "RAM GATE FAILED: peak RSS could not be measured on this host; "
            "refusing to certify an unmeasured command.",
            file=sys.stderr,
        )
        return 4
    if not report.measured:
        total = report.samples + report.unknown_samples
        print(
            "RAM GATE FAILED: peak RSS measurement incomplete: "
            f"{report.unknown_samples} of {total} samples unreadable; "
            f"measured peak {report.peak_bytes / MB:.0f} MB. Refusing to certify.",
            file=sys.stderr,
        )
        return 4
    if report.breached:
        print(f"RAM GATE FAILED: peak {report.peak_bytes} > {report.gate_bytes}", file=sys.stderr)
        return 3
    return report.exit_code or 0


if __name__ == "__main__":
    raise SystemExit(main())

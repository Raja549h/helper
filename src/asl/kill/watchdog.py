"""A standalone watchdog: verifies heartbeats and stops a run that went quiet.

The watchdog is deliberately small and self-contained: it reads fixed-size
heartbeat frames, authenticates them, and triggers the kill actuator when a
frame stops arriving or a frame does not authenticate. It can run as its own
process, on another machine from the one running the agent, because it needs
nothing but the standard library and the heartbeat key.

Run it as::

    python -m asl.kill.watchdog --key-file heartbeat.key --frame-file hb.bin \\
        --timeout 5 --pid 1234

``--pid`` is optional: without it the watchdog writes a kill request file
instead of terminating anything, which is what you want when the actuator is
something other than a local process.
"""

from __future__ import annotations

import argparse
import os
import signal
import sys
import time
from pathlib import Path
from typing import Callable, Optional

from asl.bounded import BoundedCallTimeout, call_with_timeout
from asl.core.heartbeat import (
    HEARTBEAT_FRAME_SIZE,
    HeartbeatError,
    KillActuator,
    check_counter,
    parse_frame,
)

#: The outcomes a single check can have.
OK = "ok"
KILLED_LAPSE = "killed_lapse"
KILLED_BAD_FRAME = "killed_bad_frame"


class FrameSource:
    """Where the watchdog reads frames from."""

    def read(self, timeout: float) -> Optional[bytes]:
        """Return the next frame, or None if none arrived in time."""
        raise NotImplementedError  # pragma: no cover


class FileFrameSource(FrameSource):
    """Reads the latest heartbeat frame from a file.

    The file holds one frame at a time (the newest), written atomically by
    the sink. The source returns a frame only when the file's content has
    *changed* since the last one it returned; an unchanged file means the run
    has stopped proving it is alive, and the read times out — which is the
    lapse the watchdog acts on.
    """

    def __init__(self, path):
        self.path = Path(path)
        self._last: Optional[bytes] = None

    def read(self, timeout: float) -> Optional[bytes]:
        deadline = time.monotonic() + max(0.0, timeout)
        while True:
            frame = self._current_frame()
            if frame is not None and frame != self._last:
                self._last = frame
                return frame
            if time.monotonic() >= deadline:
                return None
            time.sleep(0.01)

    def _current_frame(self) -> Optional[bytes]:
        try:
            size = self.path.stat().st_size
        except OSError:
            return None
        if size < HEARTBEAT_FRAME_SIZE:
            return None
        try:
            with open(self.path, "rb") as handle:
                handle.seek(size - HEARTBEAT_FRAME_SIZE)
                frame = handle.read(HEARTBEAT_FRAME_SIZE)
        except OSError:
            return None
        if len(frame) != HEARTBEAT_FRAME_SIZE:
            return None
        return frame


class SocketFrameSource(FrameSource):
    """Reads frames from a stream socket (a unix socket on POSIX)."""

    def __init__(self, address: str, *, connect_timeout: float = 1.0):
        self.address = address
        self._connect_timeout = connect_timeout
        self._buffer = b""
        self._socket = None

    def _ensure(self):
        if self._socket is not None:
            return self._socket
        import socket as socket_module
        if not hasattr(socket_module, "AF_UNIX"):
            raise OSError("this host has no unix socket support")
        client = socket_module.socket(socket_module.AF_UNIX, socket_module.SOCK_STREAM)
        client.settimeout(self._connect_timeout)
        client.connect(self.address)
        self._socket = client
        return client

    def read(self, timeout: float) -> Optional[bytes]:
        deadline = time.monotonic() + max(0.0, timeout)
        while len(self._buffer) < HEARTBEAT_FRAME_SIZE:
            try:
                client = self._ensure()
                client.settimeout(max(0.05, deadline - time.monotonic()))
                chunk = client.recv(HEARTBEAT_FRAME_SIZE - len(self._buffer))
            except OSError:
                return None
            if not chunk:
                return None
            self._buffer += chunk
            if time.monotonic() >= deadline:
                return None
        frame = self._buffer[:HEARTBEAT_FRAME_SIZE]
        self._buffer = self._buffer[HEARTBEAT_FRAME_SIZE:]
        return frame

    def close(self) -> None:
        if self._socket is not None:
            try:
                self._socket.close()
            except OSError:
                pass
            self._socket = None


class Watchdog:
    """Verifies heartbeats and triggers the actuator when they stop.

    ``source`` supplies raw frames, ``actuator`` stops the run. A frame that
    does not authenticate, a replayed counter and a lapse are all treated the
    same way: the run is stopped. A watchdog that keeps running after it has
    lost track of the run is not a watchdog.
    """

    def __init__(self, key: bytes, actuator: KillActuator, source: FrameSource, *,
                 timeout: float = 5.0, run_id: str = "run",
                 actuator_timeout: float = 2.0,
                 clock: Callable[[], float] = time.monotonic):
        if not isinstance(key, (bytes, bytearray)) or len(key) < 32:
            raise ValueError("heartbeat key must be at least 32 bytes")
        self._key = bytes(key)
        self._actuator = actuator
        self._source = source
        self._timeout = float(timeout)
        self._run_id = run_id
        self._actuator_timeout = float(actuator_timeout)
        self._clock = clock
        self._last_counter: Optional[int] = None
        self._stopped = False
        self._actuator_error: Optional[str] = None

    def last_counter(self) -> Optional[int]:
        return self._last_counter

    def stopped(self) -> bool:
        return self._stopped

    def check_once(self) -> str:
        """Read one frame and decide. Returns the outcome."""
        frame = self._source.read(self._timeout)
        if frame is None:
            return self._stop("heartbeat lapsed: no frame arrived in time")
        try:
            parsed = parse_frame(frame, self._key)
            check_counter(self._last_counter, parsed.counter)
        except HeartbeatError as exc:
            return self._stop(f"bad heartbeat frame: {exc}")
        self._last_counter = parsed.counter
        return OK

    def run(self, *, iterations: Optional[int] = None) -> str:
        """Loop until the watchdog stops the run (or ``iterations`` is used)."""
        count = 0
        while not self._stopped:
            outcome = self.check_once()
            if outcome != OK:
                return outcome
            count += 1
            if iterations is not None and count >= iterations:
                return OK

    def _stop(self, reason: str) -> str:
        self._stopped = True
        try:
            result = call_with_timeout(self._actuator.actuate,
                                      self._actuator_timeout,
                                      self._run_id, reason)
            if result is not True:
                # The actuator must confirm that it stopped the run. A kill
                # that reports success it did not achieve is worse than one
                # that reports failure.
                self._actuator_error = (
                    "actuator did not confirm that the run was stopped")
        except BoundedCallTimeout as exc:
            # The actuator hung. The watchdog has still decided to stop the
            # run, and records that the actuator did not confirm it.
            self._actuator_error = f"actuator timed out: {exc}"
        except Exception as exc:
            self._actuator_error = f"actuator failed: {exc}"
        return KILLED_LAPSE if reason.startswith("heartbeat lapsed") \
            else KILLED_BAD_FRAME

    def actuator_error(self) -> Optional[str]:
        """Why the actuator did not confirm the stop, if it did not."""
        return self._actuator_error


class PidFileActuator(KillActuator):
    """A standalone actuator: terminates a pid, and writes a kill-request file.

    The kill-request file is always written, so an operator (or another
    process) can see that the watchdog fired even when the pid is gone.
    """

    def __init__(self, pid: Optional[int] = None, *,
                 kill_request_path: Optional[str] = None):
        self.pid = pid
        self.kill_request_path = (Path(kill_request_path) if kill_request_path
                                  else None)

    def actuate(self, run_id: str, reason: str) -> bool:
        stopped = False
        if self.kill_request_path is not None:
            try:
                self.kill_request_path.parent.mkdir(parents=True, exist_ok=True)
                self.kill_request_path.write_text(
                    f"{run_id}\t{reason}\n", encoding="utf-8")
                stopped = True
            except OSError:
                pass
        if self.pid:
            try:
                os.kill(self.pid, signal.SIGTERM)
                stopped = True
            except (OSError, ProcessLookupError, AttributeError):
                pass
        return stopped


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--key-file", required=True,
                        help="file holding the heartbeat key (hex)")
    parser.add_argument("--frame-file", default=None,
                        help="file the run appends heartbeat frames to")
    parser.add_argument("--socket", default=None,
                        help="unix socket the run sends heartbeat frames on")
    parser.add_argument("--timeout", type=float, default=5.0,
                        help="seconds without a frame before the run is stopped")
    parser.add_argument("--run-id", default="run")
    parser.add_argument("--pid", type=int, default=None,
                        help="pid to terminate when the heartbeat lapses")
    parser.add_argument("--kill-request", default=None,
                        help="file to write a kill request into")
    parser.add_argument("--once", action="store_true",
                        help="check once and exit")
    args = parser.parse_args(argv)

    try:
        key = bytes.fromhex(Path(args.key_file).read_text(encoding="ascii").strip())
    except (OSError, ValueError) as exc:
        print(f"cannot read the heartbeat key: {exc}", file=sys.stderr)
        return 2

    if args.frame_file:
        source = FileFrameSource(args.frame_file)
    elif args.socket:
        source = SocketFrameSource(args.socket)
    else:
        print("one of --frame-file or --socket is required", file=sys.stderr)
        return 2

    actuator = PidFileActuator(args.pid, kill_request_path=args.kill_request)
    watchdog = Watchdog(key, actuator, source, timeout=args.timeout,
                         run_id=args.run_id)
    try:
        outcome = watchdog.check_once() if args.once else watchdog.run()
    except KeyboardInterrupt:
        return 130
    print(outcome)
    return 0 if outcome == OK else 1


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())

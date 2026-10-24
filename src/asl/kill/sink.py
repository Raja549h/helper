"""Heartbeat sinks: where a run's heartbeat goes.

The software sink writes the *latest* heartbeat frame to a file that the
watchdog reads. The file holds one frame at a time and is replaced
atomically, so the watchdog never sees a half-written frame and the sink
never appends to anything.

A hardware sink (a pin on a microcontroller, a side channel) is an
**interface only** and is **UNTESTED**: there is no hardware here.
"""

from __future__ import annotations

import contextlib
import os
import tempfile
import threading
import time
from pathlib import Path

from asl.core.heartbeat import HeartbeatSink, build_frame


class FileHeartbeatSink(HeartbeatSink):
    """Writes the latest heartbeat frame to a file the watchdog reads.

    The file holds exactly one frame: the newest. Each write goes to a
    temporary file that is then moved into place, so a reader sees either the
    old frame or the new one and never a partial write. Nothing is ever
    appended, and the file is a per-run liveness signal rather than an
    evidence artifact (evidence is the core's tamper-evident AuditChain).
    """

    def __init__(self, path, key: bytes, *, counter_start: int = 0):
        self.path = Path(path)
        self._key = bytes(key)
        self._counter = int(counter_start)
        self._lock = threading.Lock()
        self._closed = False

    def counter(self) -> int:
        return self._counter

    def emit(self, counter: int) -> bytes:
        """Write one frame and return it."""
        if self._closed:
            raise RuntimeError("the sink is closed")
        frame = build_frame(counter, self._key)
        with self._lock:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            handle = tempfile.NamedTemporaryFile(
                dir=str(self.path.parent), prefix=".hb-", suffix=".tmp", delete=False
            )
            try:
                with handle:
                    handle.write(frame)
                    handle.flush()
                    os.fsync(handle.fileno())
                os.replace(handle.name, self.path)
            except BaseException:
                with contextlib.suppress(OSError):
                    os.unlink(handle.name)
                raise
            self._counter = counter
        return frame

    def emit_next(self) -> bytes:
        """Emit the next counter value."""
        with self._lock:
            counter = self._counter + 1
        return self.emit(counter)

    def close(self) -> None:
        self._closed = True


class HardwareHeartbeatSinkSimulator(HeartbeatSink):
    """A test double simulating a hardware heartbeat sink.

    This simulator mimics a hardware pin or side-channel heartbeat output:
    - It tracks all emitted frames
    - It can be configured to succeed, fail, or hang
    - It records all emissions for verification
    - Used in tests to verify hardware integration without real hardware
    """

    def __init__(
        self,
        key: bytes,
        *,
        should_succeed: bool = True,
        should_hang: bool = False,
        hang_duration: float = 10.0,
        clock=time.time,
    ):
        if not isinstance(key, (bytes, bytearray)) or len(key) < 32:
            raise ValueError("heartbeat key must be at least 32 bytes")
        self._key = bytes(key)
        self._should_succeed = should_succeed
        self._should_hang = should_hang
        self._hang_duration = hang_duration
        self._clock = clock
        self._counter = 0
        self._lock = threading.Lock()
        self._emissions: list[dict] = []

    def emit(self, counter: int) -> bytes:
        """Simulate writing a frame to a hardware pin/channel."""
        frame = build_frame(counter, self._key)

        emission = {
            "counter": counter,
            "frame_hex": frame.hex(),
            "at": float(self._clock()),
            "simulated": True,
        }

        if self._should_hang:
            time.sleep(self._hang_duration)
            emission["hung"] = True
            self._emissions.append(emission)
            raise TimeoutError("Hardware sink simulation timed out")

        if self._should_succeed:
            emission["emitted"] = True
            emission["errors"] = []
            self._emissions.append(emission)
            return frame
        else:
            emission["emitted"] = False
            emission["errors"] = ["Simulated hardware failure"]
            self._emissions.append(emission)
            raise RuntimeError("Simulated hardware sink failure")

    def emissions(self) -> tuple:
        """Every emission this sink performed, in order."""
        return tuple(self._emissions)

    def configure(self, *, should_succeed: bool | None = None, should_hang: bool | None = None) -> None:
        """Update the simulator's behavior for the next emission."""
        if should_succeed is not None:
            self._should_succeed = should_succeed
        if should_hang is not None:
            self._should_hang = should_hang

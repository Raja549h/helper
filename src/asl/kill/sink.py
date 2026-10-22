"""Heartbeat sinks: where a run's heartbeat goes.

The software sink writes the *latest* heartbeat frame to a file that the
watchdog reads. The file holds one frame at a time and is replaced
atomically, so the watchdog never sees a half-written frame and the sink
never appends to anything.

A hardware sink (a pin on a microcontroller, a side channel) is an
**interface only** and is **UNTESTED**: there is no hardware here.
"""

from __future__ import annotations

import os
import tempfile
import threading
from pathlib import Path
from typing import Optional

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
                dir=str(self.path.parent), prefix=".hb-", suffix=".tmp",
                delete=False)
            try:
                with handle:
                    handle.write(frame)
                    handle.flush()
                    os.fsync(handle.fileno())
                os.replace(handle.name, self.path)
            except BaseException:
                try:
                    os.unlink(handle.name)
                except OSError:
                    pass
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

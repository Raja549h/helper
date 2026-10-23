"""The heartbeat frame: a fixed-size binary frame a run emits to prove it lives.

The frame is deliberately tiny and fixed, so it can be produced by a
microcontroller as easily as by Python:

===========  =====  ====================================================
offset       size   meaning
===========  =====  ====================================================
0            2      magic ``HB``
2            1      format version (1)
3            1      flags (reserved, must be 0)
4            8      counter, big-endian unsigned 64-bit
12           32     HMAC-SHA256 over bytes 0..11
===========  =====  ====================================================

Total: **44 bytes**, always. A frame of any other length is refused.

The counter must strictly increase: a repeated counter is a replay, and a
decreasing one is a rollback. Both are refused, so a watchdog can trust that
"a newer frame arrived" means "the run is still alive".

The interfaces (:class:`HeartbeatSink`, :class:`KillActuator`) live here so
that the shape of the seam is in the trusted core, while the implementations
(which do I/O) live outside it.

Standard library only; part of the trusted core.
"""

from __future__ import annotations

import hashlib
import hmac
import struct
from abc import ABC, abstractmethod
from dataclasses import dataclass

#: The frame's magic bytes.
HEARTBEAT_MAGIC = b"HB"

#: The frame format version.
HEARTBEAT_VERSION = 1

#: The reserved flags byte.
HEARTBEAT_FLAGS = 0

#: The fixed frame size in bytes.
HEARTBEAT_FRAME_SIZE = 44

#: The size of the header that the MAC covers.
_HEARTBEAT_HEADER_SIZE = 12

#: The largest counter value (64-bit unsigned).
MAX_COUNTER = (1 << 64) - 1


class HeartbeatError(Exception):
    """A heartbeat frame is malformed, replayed, or not authentic."""


@dataclass(frozen=True)
class HeartbeatFrame:
    """A parsed heartbeat frame."""

    counter: int
    version: int = HEARTBEAT_VERSION
    flags: int = HEARTBEAT_FLAGS

    @property
    def sequence(self) -> int:
        return self.counter


def build_frame(counter: int, key: bytes) -> bytes:
    """Build a heartbeat frame for ``counter`` under ``key``."""
    if not isinstance(counter, int) or isinstance(counter, bool):
        raise HeartbeatError("counter must be an integer")
    if counter < 0 or counter > MAX_COUNTER:
        raise HeartbeatError("counter is out of range")
    if not isinstance(key, (bytes, bytearray)) or len(key) < 32:
        raise HeartbeatError("heartbeat key must be at least 32 bytes")
    header = HEARTBEAT_MAGIC + struct.pack("!BBQ", HEARTBEAT_VERSION, HEARTBEAT_FLAGS, counter)
    mac = hmac.new(bytes(key), header, hashlib.sha256).digest()
    frame = header + mac
    if len(frame) != HEARTBEAT_FRAME_SIZE:  # pragma: no cover - internal consistency
        raise HeartbeatError("heartbeat frame has wrong size")
    return frame


def parse_frame(frame: bytes, key: bytes) -> HeartbeatFrame:
    """Parse and authenticate a heartbeat frame. Raises on any doubt."""
    if not isinstance(frame, (bytes, bytearray)):
        raise HeartbeatError("frame must be bytes")
    if len(frame) != HEARTBEAT_FRAME_SIZE:
        raise HeartbeatError(f"frame must be exactly {HEARTBEAT_FRAME_SIZE} bytes")
    if not isinstance(key, (bytes, bytearray)) or len(key) < 32:
        raise HeartbeatError("heartbeat key must be at least 32 bytes")
    raw = bytes(frame)
    if raw[:2] != HEARTBEAT_MAGIC:
        raise HeartbeatError("bad magic")
    version, flags, counter = struct.unpack("!BBQ", raw[2:_HEARTBEAT_HEADER_SIZE])
    if version != HEARTBEAT_VERSION:
        raise HeartbeatError(f"unsupported heartbeat version {version}")
    if flags != HEARTBEAT_FLAGS:
        raise HeartbeatError("reserved flags must be zero")
    expected = hmac.new(bytes(key), raw[:_HEARTBEAT_HEADER_SIZE], hashlib.sha256).digest()
    if not hmac.compare_digest(expected, raw[_HEARTBEAT_HEADER_SIZE:]):
        raise HeartbeatError("heartbeat frame does not authenticate")
    return HeartbeatFrame(counter=counter, version=version, flags=flags)


def check_counter(last: int | None, new: int) -> None:
    """Refuse a replayed or rolled-back counter."""
    if last is None:
        return
    if new <= last:
        raise HeartbeatError(f"heartbeat counter did not advance ({new} <= {last})")


class HeartbeatSink(ABC):
    """Where a run's heartbeat goes.

    Implementations deliver a frame somewhere the watchdog can see it. The
    watchdog must be able to read the frames without trusting the run.
    """

    @abstractmethod
    def emit(self, counter: int) -> bytes:
        """Emit one heartbeat for ``counter`` and return the frame."""

    def close(self) -> None:  # pragma: no cover - optional
        """Release any resources. Called by the owner.

        Optional: a sink with nothing to release does not override this.
        """
        return None


class KillActuator(ABC):
    """How a run is actually stopped.

    The software implementation terminates the run's process and halts the
    kill state. A hardware adapter would cut power to a device instead; that
    adapter is an **interface only** and is **UNTESTED** (there is no hardware
    here to test it against).
    """

    @abstractmethod
    def actuate(self, run_id: str, reason: str) -> bool:
        """Stop the run. True when the run was actually stopped."""

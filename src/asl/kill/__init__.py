"""Kill seams: the actuator that stops a run, and the watchdog that triggers it.

``actuator``  the software implementation of the kill actuator, and the process
              handle that stops a run's whole tree rather than one pid
``sink``      where a run's heartbeat goes
``watchdog``  a standalone process that verifies heartbeats and stops a run
              whose heartbeat stopped
"""

from asl.kill.actuator import (
    HardwareKillActuatorSimulator,
    SoftwareKillActuator,
    TreeAwareProcess,
    TreeKillError,
)
from asl.kill.sink import FileHeartbeatSink, HardwareHeartbeatSinkSimulator
from asl.kill.watchdog import (
    KILLED_BAD_FRAME,
    KILLED_LAPSE,
    OK,
    FileFrameSource,
    FrameSource,
    PidFileActuator,
    SocketFrameSource,
    Watchdog,
)

__all__ = [
    "SoftwareKillActuator",
    "TreeAwareProcess",
    "TreeKillError",
    "HardwareKillActuatorSimulator",
    "FileHeartbeatSink",
    "HardwareHeartbeatSinkSimulator",
    "Watchdog",
    "FileFrameSource",
    "SocketFrameSource",
    "FrameSource",
    "PidFileActuator",
    "OK",
    "KILLED_LAPSE",
    "KILLED_BAD_FRAME",
]

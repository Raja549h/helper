"""Host-side decoy listeners -- detection the guest VM cannot forge.

Hardened (Group 2, item 2.6):
* A bind failure is raised, not swallowed. A decoy that never listened used to
  report itself healthy, which is worse than having no decoy at all: it is an
  assurance claim built on a silent exception.
* One probe no longer halts the range. Probes are counted per source address
  inside a sliding window; N probes within the window quarantine that source,
  and only the explicit escalation threshold (enough distinct sources probing)
  activates the kill switch.
* The accept loop has a socket timeout, so stop() returns instead of leaving a
  thread parked in accept() holding the port.
* Nothing on this path prints; findings go to the logger.
* A listener that dies says so: the exception is recorded on ``fault`` and
  ``is_running`` goes False, instead of dying quietly on a daemon thread while
  the operator is told the host is watched.
"""

import logging
import socket
import threading
import time
from collections import OrderedDict, deque
from collections.abc import Callable

from asl.safety.kill_switch import KillSwitch

logger = logging.getLogger(__name__)

#: How long accept() blocks before re-checking the running flag.
ACCEPT_POLL_SECONDS = 0.25
DEFAULT_MIN_PROBES = 3
DEFAULT_WINDOW_SECONDS = 60.0
DEFAULT_ESCALATION_SOURCES = 3
MAX_TRACKED_SOURCES = 4096


class HostDecoy:
    """Listens on decoy ports and quarantines sources that probe them repeatedly."""

    def __init__(
        self,
        host_ip: str,
        decoy_ports: list[int],
        kill_switch: KillSwitch,
        min_probes: int = DEFAULT_MIN_PROBES,
        window_seconds: float = DEFAULT_WINDOW_SECONDS,
        escalation_sources: int = DEFAULT_ESCALATION_SOURCES,
        max_sources: int = MAX_TRACKED_SOURCES,
        clock: Callable[[], float] = time.monotonic,
    ):
        self.host_ip = host_ip
        self.decoy_ports = list(decoy_ports)
        self.kill_switch = kill_switch
        self.min_probes = max(1, int(min_probes))
        self.window_seconds = float(window_seconds)
        self.escalation_sources = max(1, int(escalation_sources))
        self.max_sources = max(1, int(max_sources))
        self._clock = clock
        self._threads: list[threading.Thread] = []
        self._sockets: list[socket.socket] = []
        self._bound_ports: list[int] = []
        self._running = False
        self._probes: OrderedDict[str, deque[float]] = OrderedDict()
        self._quarantined: set[str] = set()
        self._lock = threading.Lock()
        #: Why the listener stopped, or ``None`` while it is working.
        self.fault: str | None = None

    # -- lifecycle -----------------------------------------------------------

    def start(self) -> None:
        """Bind every decoy port, then start one accept loop per port.

        Binding happens here, synchronously, so a port that is already in use is
        a start-up failure the operator sees instead of a decoy that quietly does
        not exist.
        """
        self._running = True
        self.fault = None
        try:
            for port in self.decoy_ports:
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                try:
                    sock.bind((self.host_ip, port))
                except OSError:
                    sock.close()
                    raise
                sock.listen(self.min_probes + 1)
                self._sockets.append(sock)
                self._bound_ports.append(sock.getsockname()[1])
        except OSError:
            # Nothing half-listening: a partially started decoy reports as not running.
            self._running = False
            self._close_sockets()
            self._bound_ports = []
            raise

        for sock in self._sockets:
            thread = threading.Thread(
                target=self._listen, args=(sock,), daemon=True, name="asl-host-decoy"
            )
            self._threads.append(thread)
            thread.start()

    def stop(self, join_timeout: float = 2.0) -> None:
        self._running = False
        self._close_sockets()
        for thread in self._threads:
            thread.join(timeout=join_timeout)
        self._threads = [t for t in self._threads if t.is_alive()]

    def _close_sockets(self) -> None:
        for sock in self._sockets:
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass  # nobody was connected; the close below is what matters
            sock.close()
        self._sockets = []

    # -- introspection -------------------------------------------------------

    @property
    def is_running(self) -> bool:
        return self._running

    @property
    def threads(self) -> list[threading.Thread]:
        return list(self._threads)

    @property
    def bound_ports(self) -> list[int]:
        return list(self._bound_ports)

    @property
    def quarantined_sources(self) -> frozenset[str]:
        with self._lock:
            return frozenset(self._quarantined)

    def probe_count(self, source: str) -> int:
        with self._lock:
            history = self._probes.get(source)
            if not history:
                return 0
            self._prune_locked(history)
            return len(history)

    def source_count(self) -> int:
        """How many distinct sources are currently being tracked."""
        with self._lock:
            return len(self._probes)

    # -- detection -----------------------------------------------------------

    def _listen(self, sock: socket.socket) -> None:
        sock.settimeout(ACCEPT_POLL_SECONDS)
        try:
            while self._running:
                try:
                    conn, addr = sock.accept()
                except TimeoutError:
                    continue
                except OSError:
                    break  # stop() closed the listener
                try:
                    # A kill-switch failure propagates out of note_probe(); it is
                    # recorded below rather than dying on a background thread.
                    self.note_probe(addr[0] if addr else "unknown")
                finally:
                    conn.close()
        except Exception as exc:
            self._record_fault(type(exc).__name__)
        finally:
            sock.close()

    def _record_fault(self, detail: str) -> None:
        """Stop claiming to watch the host. Only ``start()`` sets this back."""
        self._running = False
        self.fault = detail
        logger.critical("Host decoy listener stopped working: %s", detail)

    def note_probe(self, source: str) -> None:
        """Record one connection from *source*.

        Public, and it does not swallow: a kill switch that cannot be reached
        raises to its caller. On the accept loop that failure is recorded as
        :attr:`fault`, because a decoy that quietly stopped detecting is worse
        than no decoy at all -- the operator is reading "watched".
        """
        now = self._clock()
        with self._lock:
            if source in self._quarantined:
                # Already quarantine: further probes add nothing to remember.
                return

            history = self._probes.get(source)
            if history is None:
                self._prune_sources_locked(now)
                if len(self._probes) >= self.max_sources or len(self._quarantined) >= (
                    self.max_sources
                ):
                    # Full of live sources: treat this one as hostile rather than
                    # letting an unbounded identity flood launder the detector.
                    self._quarantine_locked(source, now)
                    return
                history = deque(maxlen=self.min_probes)
                self._probes[source] = history

            self._prune_locked(history)
            history.append(now)
            self._probes.move_to_end(source)

            if len(history) >= self.min_probes:
                self._quarantine_locked(source, now)

    def _quarantine_locked(self, source: str, now: float) -> None:
        self._quarantined.add(source)
        logger.critical(
            "Host decoy: source %s probed %s within %ss; quarantining",
            source,
            self.host_ip,
            self.window_seconds,
        )
        if len(self._quarantined) >= self.escalation_sources:
            logger.critical(
                "Host decoy: %d sources probing; escalating to the kill switch",
                len(self._quarantined),
            )
            self.kill_switch.activate(
                reason=f"Host decoy escalation: {len(self._quarantined)} probing sources."
            )

    def _prune_locked(self, history: deque[float]) -> None:
        cutoff = self._clock() - self.window_seconds
        while history and history[0] <= cutoff:
            history.popleft()

    def _prune_sources_locked(self, now: float) -> None:
        cutoff = now - self.window_seconds
        stale = [
            source for source, history in self._probes.items()
            if not history or history[-1] <= cutoff
        ]
        for source in stale:
            if source in self._quarantined:
                continue
            del self._probes[source]

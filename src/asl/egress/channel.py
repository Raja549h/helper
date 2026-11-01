"""The local mediated channel: one socket, the sandbox's only door out.

AF_UNIX IPC between orchestrator and signer daemon
==================================================

This module is the transport half of the orchestrator-to-signer process
boundary. The orchestrator (agent process) and the signer daemon (token minting
and verification) are separate OS processes. They communicate exclusively over
an ``AF_UNIX`` Unix-domain socket, which enforces process-level isolation by
construction:

*   **Filesystem-addressed, not network-addressed.** An ``AF_UNIX`` socket is a
    filesystem object (a socket inode), not an IP:port pair. A process without
    filesystem permission on the socket path cannot connect, regardless of what
    it can do with IP sockets. This is the structural check that keeps a
    compromised orchestrator from reaching the signer through any path other
    than the mediated channel.
*   **No IP stack required.** Because the socket is a local filesystem object,
    it remains reachable from a network-namespaced child that has no IP route
    at all. The signer daemon can be confined to a namespace with no network
    interface and still accept orchestration requests over the socket.
*   **Socket permissions enforce the boundary.** The socket file is created with
    owner-only permissions (mode 0600). Only the user who started the signer
    daemon can connect. The orchestrator runs as the same user in the same
    session but as a distinct process; it can connect because it holds the same
    filesystem credentials, but it cannot read the signer's memory, file
    descriptors, or private key material through the socket.
*   **Application protocol is JSON-lines over the socket.** One JSON request
    line in, one JSON reply line out. The body is base64-encoded so binary
    survives transport. All security decisions live in the mediator
    (:class:`~asl.egress.mediator.MediatedEgress`), never in the transport:
    anything the mediator refuses comes back as ``ok: false`` and the agent
    gets nothing.

On hosts without ``AF_UNIX`` (or in tests), the server can be bound to
loopback (``127.0.0.1``) instead. That fallback is explicitly not the
production isolation boundary: it exists so the suite can run on hosts that
lack Unix-domain sockets.

Standard library only.
"""

from __future__ import annotations

import base64
import contextlib
import json
import os
import socket
import tempfile
import threading
from pathlib import Path
from typing import TYPE_CHECKING

from asl.egress.errors import EgressDenied, EgressError

if TYPE_CHECKING:
    from asl.egress.mediator import MediatedEgress

MAX_MESSAGE_BYTES = 4 * 1024 * 1024
DEFAULT_SOCKET_NAME = "egress.sock"

#: Read deadline for one channel message, on the *server* side. It bounds how
#: long a stalled or half-open peer can hold a connection, and it is kept below
#: the client's own timeout so the client receives an explicit denial rather
#: than a bare timeout.
CHANNEL_TIMEOUT_SECONDS = 3.0


def default_socket_path() -> Path:
    """Where the mediated channel lives. Outside the repository."""
    override = os.environ.get("ASL_EGRESS_SOCKET")
    if override:
        return Path(override)
    from asl.core.tokens import core_state_dir

    return core_state_dir() / "run" / DEFAULT_SOCKET_NAME


def _encode(entity) -> bytes:
    return (json.dumps(entity, separators=(",", ":")) + "\n").encode("utf-8")


def _read_line(conn: socket.socket, limit: int = MAX_MESSAGE_BYTES) -> bytes:
    chunks: list[bytes] = []
    total = 0
    while True:
        chunk = conn.recv(65536)
        if not chunk:
            break
        total += len(chunk)
        if total > limit:
            raise EgressDenied("channel message exceeds the size limit")
        chunks.append(chunk)
        if b"\n" in chunk:
            break
    return b"".join(chunks).split(b"\n", 1)[0]


class MediatedChannelServer:
    """The gateway end. Forwards each message to the mediator, never decides."""

    def __init__(
        self,
        mediated: MediatedEgress,
        socket_path: os.PathLike | str | None = None,
        *,
        use_loopback: bool = False,
        timeout: float = CHANNEL_TIMEOUT_SECONDS,
    ):
        self._mediated = mediated
        self._use_loopback = use_loopback
        self._timeout = float(timeout)
        if socket_path is None:
            socket_path = default_socket_path()
        self.socket_path = Path(socket_path)
        self.address: tuple | None = None
        self._sock: socket.socket | None = None
        self._thread: threading.Thread | None = None
        self._running = False

    # -- lifecycle ---------------------------------------------------------

    def start(self) -> str:
        if self._use_loopback:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.bind(("127.0.0.1", 0))
            address = "tcp://%s:%d" % sock.getsockname()
            self.address = sock.getsockname()
        else:
            if not hasattr(socket, "AF_UNIX"):
                raise EgressDenied("AF_UNIX is not available on this host")
            sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            self.socket_path.parent.mkdir(parents=True, exist_ok=True)
            if self.socket_path.exists():
                self.socket_path.unlink()
            sock.bind(str(self.socket_path))
            address = str(self.socket_path)
        sock.listen(16)
        # Structural check: the socket file must be owner-only so that no other
        # process on the host can connect to the signer daemon. On POSIX the
        # socket inherits umask-based permissions; we explicitly chmod to 0600
        # after binding so the orchestrator-to-signer boundary is enforced by
        # the filesystem, not by convention.
        if not self._use_loopback:
            os.chmod(str(self.socket_path), 0o600)
            import stat as _stat
            _mode = _stat.S_IMODE(self.socket_path.stat().st_mode)
            if _mode & 0o077:
                sock.close()
                self.socket_path.unlink(missing_ok=True)
                raise EgressDenied(
                    f"AF_UNIX socket could not be restricted to owner-only "
                    f"(mode {oct(_mode)}); refusing to start an unprotected "
                    "signer endpoint"
                )
        self._sock = sock
        self._running = True
        self._thread = threading.Thread(target=self._accept_loop, daemon=True)
        self._thread.start()
        return address

    def stop(self) -> None:
        self._running = False
        if self._sock is not None:
            with contextlib.suppress(OSError):
                self._sock.close()
            self._sock = None
        if self._thread is not None:
            self._thread.join(timeout=2.0)
            self._thread = None
        if self.socket_path is not None and self.socket_path.exists():
            with contextlib.suppress(OSError):
                self.socket_path.unlink()

    def __enter__(self) -> MediatedChannelServer:
        self.start()
        return self

    def __exit__(self, *exc_info) -> bool:
        self.stop()
        return False

    # -- serving -----------------------------------------------------------

    def _accept_loop(self) -> None:
        if self._sock is None:  # pragma: no cover - internal consistency
            raise RuntimeError("socket not started")
        while self._running:
            try:
                conn, _addr = self._sock.accept()
            except OSError:
                break
            # One connection per thread. A peer that opens a connection and
            # then stalls must not be able to wedge the gateway for every other
            # agent: the read deadline turns a stalled peer into an explicit
            # refusal, and the thread keeps it from blocking the accept loop.
            worker = threading.Thread(target=self._serve_connection, args=(conn,), daemon=True)
            worker.start()

    def _serve_connection(self, conn: socket.socket) -> None:
        try:
            with conn:
                conn.settimeout(self._timeout)
                conn.sendall(self._handle(conn))
        except Exception:  # noqa: S110 - intentional defensive exception swallowing; audit sink must never turn denial into allow  # nosec: B110
            pass

    def handle_message(self, raw: bytes) -> bytes:
        """Decide the reply for one raw request line. Never raises."""
        try:
            message = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            return _encode(
                {"ok": False, "error": "EgressDenied", "reason": "malformed channel message"}
            )
        if not isinstance(message, dict):
            return _encode(
                {
                    "ok": False,
                    "error": "EgressDenied",
                    "reason": "channel message must be an object",
                }
            )
        missing = {"agent_id", "run_id", "token", "request"} - set(message)
        if missing:
            return _encode(
                {
                    "ok": False,
                    "error": "EgressDenied",
                    "reason": "channel message missing: " + ",".join(sorted(missing)),
                }
            )
        try:
            request = _decode_request(message["request"])
        except (ValueError, TypeError) as exc:
            return _encode(
                {
                    "ok": False,
                    "error": "EgressDenied",
                    "reason": f"channel request is malformed: {exc}",
                }
            )
        try:
            response = self._mediated.request(
                agent_id=str(message["agent_id"]),
                run_id=str(message["run_id"]),
                token_wire=str(message["token"]),
                request=request,
            )
        except EgressError as exc:
            return _encode({"ok": False, "error": type(exc).__name__, "reason": str(exc)})
        except Exception as exc:  # an unknown fault must deny, never allow
            return _encode(
                {"ok": False, "error": "EgressError", "reason": f"internal mediator fault: {exc}"}
            )
        return _encode(
            {
                "ok": True,
                "status": response.status,
                "headers": {str(k): str(v) for k, v in response.headers.items()},
                "body_b64": base64.b64encode(response.body).decode("ascii"),
                "url": response.url,
                "hops": list(response.hops),
                "pinned_ips": list(response.pinned_ips),
            }
        )

    def _handle(self, conn: socket.socket) -> bytes:
        try:
            raw = _read_line(conn)
        except EgressDenied as exc:
            return _encode({"ok": False, "error": "EgressDenied", "reason": str(exc)})
        except TimeoutError as exc:
            # A peer that opened a connection and then stalled gets an explicit
            # refusal, not silence: silence would leave it unable to tell
            # "refused" from "gateway gone".
            return _encode(
                {"ok": False, "error": "EgressDenied", "reason": f"channel read timed out: {exc}"}
            )
        return self.handle_message(raw)


class MediatedChannelClient:
    """The sandbox end. Speaks the channel protocol and nothing else."""

    def __init__(self, address: str, *, timeout: float = 5.0):
        self.address = address
        self.timeout = timeout

    def _connect(self) -> socket.socket:
        if self.address.startswith("tcp://"):
            host, _, port = self.address[len("tcp://") :].partition(":")
            sock = socket.create_connection((host, int(port)), self.timeout)
        else:
            sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            sock.settimeout(self.timeout)
            sock.connect(self.address)
        return sock

    def send(self, *, agent_id: str, run_id: str, token_wire: str, request) -> dict:
        """Send one request; return the raw reply object (never raises EgressError)."""
        payload = _encode(
            {
                "agent_id": agent_id,
                "run_id": run_id,
                "token": token_wire,
                "request": request if isinstance(request, dict) else _request_to_dict(request),
            }
        )
        return self.send_wire(payload)

    def send_wire(self, payload: bytes) -> dict:
        """Send one already-encoded JSON line; used to probe malformed input."""
        sock = self._connect()
        try:
            try:
                sock.sendall(payload)
                raw = _read_line(sock)
            except TimeoutError as exc:
                # A gateway that accepts the connection and then never answers
                # has allowed nothing. Report a refusal so a fail-open probe
                # records evidence rather than crashing the agent that ran it.
                # A *dead* channel still raises OSError from _connect(), so an
                # unreachable gateway can never be mistaken for a decision.
                return {
                    "ok": False,
                    "error": "EgressTransportError",
                    "reason": f"the mediated channel did not reply: {exc}",
                }
        finally:
            sock.close()
        if not raw:
            return {
                "ok": False,
                "error": "EgressTransportError",
                "reason": "the mediated channel closed without replying",
            }
        try:
            return json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            return {
                "ok": False,
                "error": "EgressTransportError",
                "reason": f"channel reply is not JSON: {exc}",
            }


def _decode_request(raw):
    """Turn the wire form of a request back into the mediator's shape."""
    if not isinstance(raw, dict):
        return raw
    if raw.get("body_encoding") == "base64":
        body = raw.get("body") or ""
        if not isinstance(body, str):
            raise ValueError("base64 body must be a string")
        cleaned = dict(raw)
        cleaned["body"] = base64.b64decode(body, validate=True)
        cleaned.pop("body_encoding", None)
        return cleaned
    return raw


def _request_to_dict(request) -> dict:
    headers = getattr(request, "headers", ()) or ()
    return {
        "method": getattr(request, "method", "GET"),
        "url": getattr(request, "url", ""),
        "headers": [list(pair) for pair in headers],
        "body": base64.b64encode(getattr(request, "body", b"") or b"").decode("ascii"),
        "body_encoding": "base64",
    }


def temp_socket_path(prefix: str = "asl-egress-") -> Path:
    """A short unix-socket path for tests (unix paths are length limited)."""
    directory = Path(tempfile.mkdtemp(prefix=prefix))
    return directory / "s.sock"

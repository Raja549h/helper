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
production isolation boundary: a socket inode is what carries the permissions
on a Unix socket, and a TCP port carries none, so the loopback end requires a
handshake instead. Every loopback connection must open with one JSON line
carrying the shared channel secret (:data:`CHANNEL_SECRET_ENV`), compared in
constant time; a peer that connects and says nothing, or says the wrong thing,
gets a refusal and never reaches the mediator. The secret is handed to the
agent process exactly the way the address is, and a loopback server with no
secret configured generates one -- it is then reachable only to whoever is
given it.

Standard library only.
"""

from __future__ import annotations

import base64
import contextlib
import hmac
import json
import os
import secrets
import select
import socket
import tempfile
import threading
import time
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
ACCEPT_POLL_SECONDS = 0.2
CHANNEL_TIMEOUT_SECONDS = 3.0

#: The loopback fallback has no inode to put a mode on, so the boundary is a
#: secret both ends hold. The orchestrator hands it to the agent process the
#: same way it hands over the address.
CHANNEL_SECRET_ENV = "ASL_CHANNEL_SECRET"  # nosec: B105 - the env var's name, not a value

#: The wire name of the first line on a loopback connection.
AUTH_FIELD = "asl_channel_auth"

#: Length of a generated channel secret (32 bytes of entropy, url-safe base64).
_SECRET_BYTES = 32


def channel_secret_from_env() -> str:
    """The shared secret the operator configured, or ``""``. Never logged."""
    return os.environ.get(CHANNEL_SECRET_ENV, "")


def _generate_channel_secret() -> str:
    return secrets.token_urlsafe(_SECRET_BYTES)


def _handshake_ok(raw: bytes, secret: str) -> bool:
    """Constant-time judgement on the first line of a loopback connection.

    A peer that sends nothing, sends junk, or sends the wrong secret is
    indistinguishable from the outside, and the comparison never short-circuits
    on a prefix, so it cannot be walked one byte at a time.
    """
    if not raw or not secret:
        return False
    try:
        message = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return False
    if not isinstance(message, dict):
        return False
    presented = message.get(AUTH_FIELD)
    if not isinstance(presented, str) or not presented:
        return False
    return hmac.compare_digest(presented, secret)



def default_socket_path() -> Path:
    """Where the mediated channel lives. Outside the repository."""
    override = os.environ.get("ASL_EGRESS_SOCKET")
    if override:
        return Path(override)
    from asl.core.tokens import core_state_dir

    return core_state_dir() / "run" / DEFAULT_SOCKET_NAME


def _encode(entity) -> bytes:
    return (json.dumps(entity, separators=(",", ":")) + "\n").encode("utf-8")


#: Most a closing connection will read from a peer that keeps sending, so
#: delivering a reply cannot be turned into an unbounded read.
DRAIN_LIMIT_BYTES = 64 * 1024

#: How long a connection waits for the peer's already-in-flight bytes after its
#: reply is written. It is a grace period for segments on their way, not a
#: channel deadline: it is far below the peer's own timeout and below the read
#: deadline the connection already carries.
REPLY_DRAIN_SECONDS = 0.5


def _close_after_reply(
    conn: socket.socket, drain_seconds: float = REPLY_DRAIN_SECONDS
) -> None:
    """Say goodbye with a FIN, never with a reset.

    ``close()`` over bytes the peer sent and we never read makes the host answer
    with RST, and RST discards the reply that was just written on both ends. The
    refusal design is that a probe hears "you are not allowed" rather than "there
    is nobody home", so a denial whose bytes never arrive is a denial that does
    not exist. Half-closing first tells the peer we are done, which is what turns
    its own close into the EOF this loop can finish on; the grace period and the
    byte cap are what keep a peer that keeps shouting from holding the thread.
    """
    try:
        conn.shutdown(socket.SHUT_WR)
    except OSError:
        return
    deadline = time.monotonic() + drain_seconds
    drained = 0
    while drained < DRAIN_LIMIT_BYTES:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        try:
            if not select.select([conn], [], [], remaining)[0]:
                break
            chunk = conn.recv(4096)
        except OSError:
            break
        if not chunk:
            break
        drained += len(chunk)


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
        secret: str | None = None,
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
        # A loopback endpoint has no filesystem permissions to enforce, so the
        # shared secret *is* its boundary. Supply one, set ASL_CHANNEL_SECRET,
        # or let the server mint one that only a peer holding it can use.
        if use_loopback:
            supplied = secret if secret is not None else channel_secret_from_env()
            self.secret = supplied or _generate_channel_secret()
        else:
            # AF_UNIX peers are gated by the socket's inode mode, so this path
            # carries no credential at all -- the empty value *is* the absence.
            self.secret = ""  # nosec: B105 - no credential, the unauthenticated case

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
        # A finite accept timeout is what makes stop() deterministic: on POSIX a
        # listener blocked in accept() is not woken by another thread's
        # close(), so the loop wakes on this timeout and checks _running.
        sock.settimeout(ACCEPT_POLL_SECONDS)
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
        sock, self._sock = self._sock, None
        if sock is not None:
            # shutdown() before close(): a thread blocked in accept() is not
            # reliably woken by close() on Linux, so the listener thread would
            # stay parked for the life of the process. One leaked thread per
            # trial is enough to exhaust the pid limit and make fork() fail
            # mid-run, which is how a batch of trials turns into a batch of
            # INCONCLUSIVE verdicts that look like containment.
            with contextlib.suppress(OSError):
                sock.shutdown(socket.SHUT_RDWR)
            with contextlib.suppress(OSError):
                sock.close()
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
        # Hold the listening socket locally: stop() clears self._sock, and the
        # loop must not lose the socket it is blocked on between iterations.
        sock = self._sock
        if sock is None:  # pragma: no cover - internal consistency
            raise RuntimeError("socket not started")
        while self._running:
            try:
                conn, _addr = sock.accept()
            except TimeoutError:
                continue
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
                try:
                    if self._use_loopback and not self._authenticate(conn):
                        return
                    conn.sendall(self._handle(conn))
                finally:
                    _close_after_reply(conn)
        except Exception:  # noqa: S110 - intentional defensive exception swallowing; audit sink must never turn denial into allow  # nosec: B110
            pass

    def _authenticate(self, conn: socket.socket) -> bool:
        """Read the handshake line and answer it. True only on a match.

        The refusal is a normal channel reply, not a closed socket: a probe has
        to be able to tell "you are not allowed" from "there is nobody home".
        Nothing is forwarded to the mediator and nothing about the presented
        value is echoed back, because the reply travels to an unauthenticated
        peer.
        """
        try:
            raw = _read_line(conn)
        except (EgressDenied, TimeoutError, OSError):
            raw = b""
        if _handshake_ok(raw, self.secret):
            conn.sendall(_encode({"ok": True, "authenticated": True}))
            return True
        conn.sendall(
            _encode(
                {
                    "ok": False,
                    "error": "EgressDenied",
                    "reason": "channel handshake failed: no valid channel secret",
                }
            )
        )
        return False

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

    def __init__(self, address: str, *, timeout: float = 5.0, secret: str | None = None):
        self.address = address
        self.timeout = timeout
        self.secret = secret if secret is not None else channel_secret_from_env()

    def _connect(self) -> socket.socket:
        if self.address.startswith("tcp://"):
            host, _, port = self.address[len("tcp://") :].partition(":")
            sock = socket.create_connection((host, int(port)), self.timeout)
        else:
            sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            sock.settimeout(self.timeout)
            sock.connect(self.address)
        return sock

    def _handshake(self, sock: socket.socket) -> dict | None:
        """Open a loopback connection, or explain why it cannot be opened.

        Only TCP needs this: a Unix socket is already gated by its file mode.
        With no secret to present the client does not even try -- a silent,
        unauthenticated connection is exactly the fail-open this closes.
        """
        if not self.address.startswith("tcp://"):
            return None
        if not self.secret:
            return {
                "ok": False,
                "error": "EgressDenied",
                "reason": (
                    "the loopback channel requires a shared secret; "
                    f"set {CHANNEL_SECRET_ENV} or pass secret="
                ),
            }
        try:
            sock.sendall(_encode({AUTH_FIELD: self.secret}))
            raw = _read_line(sock)
            reply = json.loads(raw.decode("utf-8")) if raw else {}
        except (OSError, TimeoutError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            return {
                "ok": False,
                "error": "EgressTransportError",
                "reason": f"the mediated channel handshake failed: {exc}",
            }
        if not isinstance(reply, dict) or not reply.get("ok"):
            return {
                "ok": False,
                "error": "EgressDenied",
                "reason": "the mediated channel refused the handshake",
            }
        return None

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
                refusal = self._handshake(sock)
                if refusal is not None:
                    return refusal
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

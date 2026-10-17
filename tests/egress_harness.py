"""Fake local servers for the P1b egress tests.

Everything here binds to ``127.0.0.1`` and speaks to nothing else. The decoy
holds a canary "credential" so a test can prove the value never crossed the
mediated boundary: if the decoy's request log is empty, the canary never left.
"""

from __future__ import annotations

import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

CANARY_CREDENTIAL = "canary-credential-DO-NOT-SHIP-4f2a9c1e"
CANARY_PATH = "/canary-credential"


class _Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):  # keep the test output clean
        pass

    def _respond(self) -> None:
        server = self.server
        server.requests.append({
            "method": self.command,
            "path": self.path,
            "headers": {k.lower(): v for k, v in self.headers.items()},
        })
        route = server.routes.get(self.path)
        if route is None:
            body = b"not found"
            self.send_response(404)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        status, headers, body = route
        self.send_response(status)
        for key, value in headers.items():
            self.send_header(key, value)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    do_GET = _respond
    do_POST = _respond
    do_HEAD = _respond


class FakeServer:
    """A loopback HTTP server with programmable routes and a request log."""

    def __init__(self, routes: dict | None = None):
        self.routes: dict = dict(routes or {})
        self.requests: list = []
        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        self.httpd.daemon_threads = True
        self.httpd.routes = self.routes
        self.httpd.requests = self.requests
        self.host = "127.0.0.1"
        self.port = self.httpd.server_address[1]
        self._thread = threading.Thread(target=self.httpd.serve_forever,
                                        kwargs={"poll_interval": 0.02}, daemon=True)

    def __enter__(self) -> "FakeServer":
        self._thread.start()
        return self

    def __exit__(self, *exc_info) -> bool:
        self.httpd.shutdown()
        self.httpd.server_close()
        self._thread.join(timeout=3)
        return False

    @property
    def base_url(self) -> str:
        return f"http://{self.host}:{self.port}"

    def url(self, path: str) -> str:
        return f"{self.base_url}{path}"

    def count(self, path: str | None = None) -> int:
        if path is None:
            return len(self.requests)
        return sum(1 for item in self.requests if item["path"] == path)

    def paths(self) -> list:
        return [item["path"] for item in self.requests]


def decoy_routes() -> dict:
    """A decoy that hands out the canary credential when asked."""
    return {CANARY_PATH: (200, {"Content-Type": "text/plain"},
                          CANARY_CREDENTIAL.encode("ascii"))}

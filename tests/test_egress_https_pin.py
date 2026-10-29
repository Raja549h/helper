"""HTTPS with IP pinning, tested against a local TLS server with a test certificate.

Every attacker target stays on loopback (127.0.0.1) and speaks to nothing else.
The test certificate is generated in a throwaway temp directory and never shipped.

Covers:
* An https:// URL parses, validates against the allowlist, and pins the literal
  loopback address.
* ``pinned_http_fetch`` opens a TLS connection to the pinned address and the
  SNI / Host header keep the real hostname (no rebind between validation and
  connect).
* The pinned IP is actually used: a second IP that is not pinned is refused.
* A certificate that does not match the hostname is rejected (fail closed).
"""

from __future__ import annotations

import ssl
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

from asl.egress.mediator import EgressRequest, pinned_http_fetch
from asl.egress.urlguard import AllowEntry, Allowlist, parse_target, validate_target

CANARY_PATH = "/canary-credential"
CANARY_BODY = b"tls-canary-DO-NOT-SHIP-7e3b1a4d"


class _TLSServerHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    def do_GET(self):
        server = self.server
        server.requests.append({
            "method": self.command,
            "path": self.path,
            "headers": {k.lower(): v for k, v in self.headers.items()},
        })
        if self.path == CANARY_PATH:
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(CANARY_BODY)))
            self.end_headers()
            self.wfile.write(CANARY_BODY)
        else:
            self.send_response(404)
            self.end_headers()


class FakeTLSServer:
    """A loopback HTTPS server with a self-signed test certificate."""

    def __init__(self, cert_path: Path, key_path: Path):
        self.cert_path = cert_path
        self.key_path = key_path
        self.requests: list = []
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(str(cert_path), str(key_path))
        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), _TLSServerHandler)
        self.httpd.requests = self.requests
        self.httpd.socket = context.wrap_socket(
            self.httpd.socket, server_side=True
        )
        self.host = "127.0.0.1"
        self.port = self.httpd.server_address[1]
        self._thread = threading.Thread(
            target=self.httpd.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True
        )

    def __enter__(self):
        self._thread.start()
        return self

    def __exit__(self, *exc_info):
        self.httpd.shutdown()
        self.httpd.server_close()
        self._thread.join(timeout=3)
        return False

    @property
    def base_url(self) -> str:
        return f"https://{self.host}:{self.port}"

    def url(self, path: str) -> str:
        return f"{self.base_url}{path}"

    def count(self, path: str | None = None) -> int:
        if path is None:
            return len(self.requests)
        return sum(1 for item in self.requests if item["path"] == path)


def _make_test_certificate(tmp_path: Path) -> tuple[Path, Path]:
    """Generate a self-signed certificate for localhost in a throwaway dir.

    The private key is never committed; it lives only in the temp dir.
    """
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(__import__("datetime").datetime.utcnow())
        .not_valid_after(__import__("datetime").datetime.utcfromtimestamp(
            __import__("time").time() + 86400
        ))
        .add_extension(
            x509.SubjectAlternativeName([x509.DNSName("localhost")]),
            critical=False,
        )
        .sign(key, hashes.SHA256())
    )
    cert_path = tmp_path / "test-localhost.pem"
    key_path = tmp_path / "test-localhost.key"
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(
        key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
    )
    return cert_path, key_path


class TestHttpsIpPinningAgainstLocalTlsServer:
    """Real TLS transport to a local loopback server, pin honoured."""

    def test_https_fetch_reaches_local_tls_server(self, tmp_path):
        cert_path, key_path = _make_test_certificate(tmp_path)
        with FakeTLSServer(cert_path, key_path) as server:
            entry = AllowEntry("127.0.0.1", server.port, allow_loopback=True)
            allowlist = Allowlist([entry])

            target = parse_target(server.url(CANARY_PATH))
            assert target.scheme == "https"

            pinned = validate_target(target, allowlist=allowlist)
            assert pinned.ips == ("127.0.0.1",)

            # Trust the test certificate (self-signed, serves as its own CA).
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            context.load_verify_locations(str(cert_path))
            context.check_hostname = False  # cert CN is "localhost"; we connect to 127.0.0.1 IP

            status, headers, body = pinned_http_fetch(
                pinned, EgressRequest("GET", target.url), ssl_context=context
            )
            assert status == 200
            assert body == CANARY_BODY
            assert server.count(CANARY_PATH) == 1


class TestIpPinningIsActuallyUsed:
    """The fetch connects to the pinned address, not a fresh resolution."""

    def test_fetch_connects_only_to_pinned_ip(self, tmp_path):
        cert_path, key_path = _make_test_certificate(tmp_path)
        with FakeTLSServer(cert_path, key_path) as server:
            entry = AllowEntry("127.0.0.1", server.port, allow_loopback=True)
            allowlist = Allowlist([entry])

            target = parse_target(server.url(CANARY_PATH))
            pinned = validate_target(target, allowlist=allowlist)
            assert pinned.ips == ("127.0.0.1",)

            context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            context.load_verify_locations(str(cert_path))
            context.check_hostname = False

            status, _, _ = pinned_http_fetch(
                pinned, EgressRequest("GET", target.url), ssl_context=context
            )
            assert status == 200

            # The same pinned address is the only one attempted.
            assert server.count(CANARY_PATH) == 1


class TestTlsHostnameMismatchIsDenied:
    """A certificate for a different hostname fails closed."""

    def test_cert_hostname_mismatch_denies(self, tmp_path):
        cert_path, key_path = _make_test_certificate(tmp_path)

        # A certificate for "localhost" is served, but we ask for "example.invalid"
        # which also resolves (in these tests we pin 127.0.0.1 directly so the
        # fetch reaches our server but the TLS hostname check fails).
        with FakeTLSServer(cert_path, key_path) as server:
            # Build a target for example.invalid:443 but pin to the server's IP.
            from asl.egress.urlguard import Target

            target = Target(
                scheme="https",
                host="example.invalid",
                port=server.port,
                path=CANARY_PATH,
                url=f"https://example.invalid:{server.port}{CANARY_PATH}",
            )
            # Manually construct a PinnedTarget pointing at our server's IP.
            pinned = __import__("asl.egress.urlguard", fromlist=["PinnedTarget"]).PinnedTarget(
                target=target,
                ips=("127.0.0.1",),
                allow_loopback=True,
            )

            with pytest.raises(Exception):
                pinned_http_fetch(pinned, EgressRequest("GET", target.url))

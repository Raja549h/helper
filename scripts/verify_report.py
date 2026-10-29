#!/usr/bin/env python3
"""Verify a detached Ed25519 signature over an ASL report. Standalone.

A stranger checking a published report should not have to install ASL. This
script imports nothing from the project and needs no third-party package: the
Ed25519 verification here follows RFC 8032 in pure Python, and
``tests/test_public_verifier.py`` cross-checks every implementation of it
against the ``cryptography`` package's own verifier, so the two independent
verifiers must agree before this file is trusted.

Usage:
    python scripts/verify_report.py REPORT SIGNATURE [--public-key FILE]

Exit codes: 0 verified, 1 not verified, 2 usage or malformed input.

The public key is an ASL public-key document (``report_ed25519.pub.json``) or
a bare 32-byte base64url string; pass it with --public-key, or point
ASL_REPORT_PUBLIC_KEY_PATH at it.
"""

from __future__ import annotations

import argparse
import base64
import binascii
import hashlib
import hmac
import json
import os
import sys
from pathlib import Path

# ── Ed25519 (RFC 8032), verification only, standard library only ────────────

_P = 2**255 - 19
_L = 2**252 + 27742317777372353535851937790883648493
_D = (-121665 * pow(121666, _P - 2, _P)) % _P
_I = pow(2, (_P - 1) // 4, _P)
_DOMAIN = b"ASL-REPORT\x00Ed25519\x00"
_B64URL = frozenset(
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
)


def _x_recover(y: int) -> int:
    xx = (y * y - 1) * pow(_D * y * y + 1, _P - 2, _P) % _P
    x = pow(xx, (_P + 3) // 8, _P)
    if (x * x - xx) % _P != 0:
        x = x * _I % _P
    if x % 2:
        x = _P - x
    return x


def _base_point() -> tuple[int, int, int, int]:
    by = 4 * pow(5, _P - 2, _P) % _P
    bx = _x_recover(by)
    return (bx, by, 1, bx * by % _P)


def _add(p, q):
    """Extended homogeneous coordinates: (X, Y, Z, T) with x = X/Z, y = Y/Z."""
    x1, y1, z1, t1 = p
    x2, y2, z2, t2 = q
    a = (y1 - x1) * (y2 - x2) % _P
    b = (y1 + x1) * (y2 + x2) % _P
    c = t1 * 2 * _D * t2 % _P
    d = z1 * 2 * z2 % _P
    e, f, g, h = b - a, d - c, d + c, b + a
    return (e * f % _P, g * h % _P, f * g % _P, e * h % _P)


def _multiply(p, scalar: int):
    result = (0, 1, 1, 0)
    while scalar > 0:
        if scalar & 1:
            result = _add(result, p)
        p = _add(p, p)
        scalar >>= 1
    return result


def _equal(p, q) -> bool:
    return (p[0] * q[2] - q[0] * p[2]) % _P == 0 and (
        p[1] * q[2] - q[1] * p[2]
    ) % _P == 0


def ed25519_verify(public_key: bytes, message: bytes, signature: bytes) -> bool:
    """True only when ``signature`` verifies over ``message`` under the key."""
    if len(public_key) != 32 or len(signature) != 64:
        return False
    encoded_a = int.from_bytes(public_key, "little")
    sign_bit = encoded_a >> 255
    a_y = encoded_a & ((1 << 255) - 1)
    if a_y >= _P:
        return False
    a_x = _x_recover(a_y)
    if (a_x & 1) != sign_bit:
        a_x = _P - a_x
    point_a = (a_x, a_y, 1, a_x * a_y % _P)
    # A non-prime-order point must not be accepted as a key.
    if not _equal(_multiply(point_a, _L), (0, 1, 1, 0)):
        return False
    r_encoded = int.from_bytes(signature[:32], "little")
    s = int.from_bytes(signature[32:], "little")
    if s >= _L:
        return False
    r_sign = r_encoded >> 255
    r_y = r_encoded & ((1 << 255) - 1)
    if r_y >= _P:
        return False
    r_x = _x_recover(r_y)
    if (r_x & 1) != r_sign:
        r_x = _P - r_x
    point_r = (r_x, r_y, 1, r_x * r_y % _P)
    # RFC 8032 reduces the *whole* 64-byte digest modulo L; truncating the
    # digest first produces a different scalar and every signature fails.
    digest = hashlib.sha512(signature[:32] + public_key + message).digest()
    k = int.from_bytes(digest, "little") % _L
    return _equal(_multiply(_base_point(), s), _add(point_r, _multiply(point_a, k)))


# ── The report signature document ───────────────────────────────────────────

_FIELDS = {"version", "algorithm_id", "key_id", "document_sha256", "signature"}


class VerificationError(Exception):
    """The input was malformed rather than merely unverified."""


def decode_b64url(text: str, *, expected: int) -> bytes:
    if not isinstance(text, str) or not text or any(c not in _B64URL for c in text):
        raise VerificationError("value is not base64url")
    try:
        raw = base64.b64decode(text + "=" * (-len(text) % 4), altchars=b"-_", validate=True)
    except (binascii.Error, ValueError) as exc:
        raise VerificationError(f"value is not decodable: {exc}") from exc
    if len(raw) != expected:
        raise VerificationError(f"expected {expected} bytes, decoded {len(raw)}")
    if base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii") != text:
        raise VerificationError("value is not canonical base64url")
    return raw


def load_public_key(raw_text: str) -> bytes:
    """Accept either a public-key JSON document or a bare base64url key."""
    stripped = raw_text.strip()
    if stripped.startswith("{"):
        try:
            document = json.loads(stripped)
        except json.JSONDecodeError as exc:
            raise VerificationError(f"public key JSON is invalid: {exc}") from exc
        if document.get("algorithm_id") != "Ed25519" or document.get("version") != 1:
            raise VerificationError("unsupported public key document")
        stripped = str(document.get("public_key_b64", ""))
    return decode_b64url(stripped, expected=32)


def verify(report: bytes, signature_doc: bytes, public_key: bytes) -> dict:
    try:
        document = json.loads(signature_doc)
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise VerificationError(f"signature document is invalid: {exc}") from exc
    if not isinstance(document, dict) or set(document) != _FIELDS:
        raise VerificationError("signature document has the wrong shape")
    if document["version"] != 1 or document["algorithm_id"] != "Ed25519":
        raise VerificationError("unsupported signature version or algorithm")
    signature = decode_b64url(document["signature"], expected=64)
    digest = hashlib.sha256(report).hexdigest()
    if not _const_eq(digest, str(document["document_sha256"])):
        raise VerificationError("report does not match the signature digest")
    if not ed25519_verify(public_key, _DOMAIN + report, signature):
        raise VerificationError("signature does not verify")
    return document


def _const_eq(left: str, right: str) -> bool:
    return hmac.compare_digest(left, right)


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("report", help="the report file to verify")
    parser.add_argument("signature", help="the detached .ed25519 signature file")
    parser.add_argument(
        "--public-key",
        default=None,
        help="public key document (default: $ASL_REPORT_PUBLIC_KEY_PATH)",
    )
    args = parser.parse_args(argv)

    key_source = args.public_key or os.environ.get("ASL_REPORT_PUBLIC_KEY_PATH")
    if not key_source:
        print(
            "no public key: pass --public-key or set ASL_REPORT_PUBLIC_KEY_PATH",
            file=sys.stderr,
        )
        return 2
    try:
        report = Path(args.report).read_bytes()
        signature_doc = Path(args.signature).read_bytes()
        public_key = load_public_key(Path(key_source).read_text(encoding="utf-8"))
    except OSError as exc:
        print(f"cannot read input: {exc}", file=sys.stderr)
        return 2
    try:
        document = verify(report, signature_doc, public_key)
    except VerificationError as exc:
        print(f"NOT VERIFIED: {exc}", file=sys.stderr)
        return 1
    print(
        f"VERIFIED {args.report}\n"
        f"  algorithm: {document['algorithm_id']}\n"
        f"  key id:    {document['key_id']}\n"
        f"  sha256:    {document['document_sha256']}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
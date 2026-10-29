"""A stranger can check a published report, and two verifiers must agree.

The standalone verifier (``scripts/verify_report.py``) is pure standard
library, so it could be wrong in ways ASL's own tests would never notice. These
tests cross-check it against the ``cryptography`` package's Ed25519
implementation — the independent implementation that produced the signature —
and against the ASL-side signing path, so neither verifier is trusted on its
own word.
"""

import ast
import importlib.util
import os
import subprocess
import sys
from pathlib import Path

import pytest

from asl.crypto.ed25519 import (
    ALGORITHM_ID,
    REPORT_DOMAIN,
    Ed25519KeyPair,
    ReportSignatureError,
    load_public_key,
    publish_public_key,
    sign_document,
    verify_document,
)

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "scripts" / "verify_report.py"

REPORT = b'{"generated_at": 1793156985, "level": "L4"}\n'


def _load_standalone():
    spec = importlib.util.spec_from_file_location("standalone_verifier", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture(scope="module")
def pair():
    return Ed25519KeyPair.generate()


def _signed(tmp_path, keypair):
    report = tmp_path / "report.json"
    report.write_bytes(REPORT)
    signature = sign_document(report, keypair)
    public_key_doc = tmp_path / "report_ed25519.pub.json"
    publish_public_key(keypair, public_key_doc)
    return report, signature, public_key_doc


def _run_cli(report, signature, public_key):
    return subprocess.run(
        [
            sys.executable,
            str(SCRIPT),
            str(report),
            str(signature),
            "--public-key",
            str(public_key),
        ],
        capture_output=True,
        text=True,
        timeout=60,
    )


# ── the two implementations agree ──────────────────────────────────────────


def test_the_standalone_verifier_accepts_a_signature_the_provider_made(tmp_path, pair):
    report, signature, public_key_doc = _signed(tmp_path, pair)
    result = _run_cli(report, signature, public_key_doc)
    assert result.returncode == 0, result.stderr
    assert "VERIFIED" in result.stdout
    assert str(pair.key_id) in result.stdout


def test_both_verifiers_agree_on_a_signature_and_on_a_flipped_bit(pair):
    standalone = _load_standalone()
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

    message = REPORT_DOMAIN + REPORT
    signature = pair.sign(message)
    assert standalone.ed25519_verify(pair.public_key, message, signature) is True

    provider = Ed25519PublicKey.from_public_bytes(pair.public_key)
    provider.verify(signature, message)  # must not raise: the reference agrees

    flipped = bytes([signature[0] ^ 1]) + signature[1:]
    assert standalone.ed25519_verify(pair.public_key, message, flipped) is False
    with pytest.raises(Exception):
        provider.verify(flipped, message)


def test_the_verifier_accepts_the_published_rfc_8032_vector():
    """The one vector this code must get right: RFC 8032 section 7.1.

    An independent implementation that gets this wrong verifies nothing, so
    the vector is pinned here rather than trusted to the cross-check alone.
    """
    standalone = _load_standalone()
    public_key = bytes.fromhex(
        "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
    )
    signature = bytes.fromhex(
        "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
        "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
    )
    assert standalone.ed25519_verify(public_key, b"", signature) is True
    # and a single flipped bit must still fail
    flipped = signature[:-1] + bytes([signature[-1] ^ 1])
    assert standalone.ed25519_verify(public_key, b"", flipped) is False


def test_the_standalone_verifier_is_standard_library_only():
    source = SCRIPT.read_text(encoding="utf-8")
    tree = ast.parse(source)
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            names = [alias.name for alias in node.names]
        elif isinstance(node, ast.ImportFrom):
            names = [node.module or ""]
        else:
            names = []
        for name in names:
            root = name.split(".")[0]
            assert root in sys.stdlib_module_names, f"{root} is not standard library"
            assert root != "asl", "the public verifier must not import ASL"


# ── failures are failures ───────────────────────────────────────────────────


def test_a_tampered_report_is_rejected_by_both_verifiers(tmp_path, pair):
    report, signature, public_key_doc = _signed(tmp_path, pair)
    report.write_bytes(REPORT.replace(b'"L4"', b'"L5"'))
    result = _run_cli(report, signature, public_key_doc)
    assert result.returncode == 1
    assert "NOT VERIFIED" in result.stderr
    with pytest.raises(ReportSignatureError):
        verify_document(
            report, signature, public_key=load_public_key(public_key_doc)
        )


def test_a_tampered_signature_is_rejected(tmp_path, pair):
    report, signature, public_key_doc = _signed(tmp_path, pair)
    document = signature.read_text(encoding="utf-8")
    signature.write_text(document.replace('"version": 1', '"version": 2'))
    assert _run_cli(report, signature, public_key_doc).returncode == 1


def test_a_signature_for_a_different_document_is_rejected(tmp_path, pair):
    report, signature, public_key_doc = _signed(tmp_path, pair)
    other = tmp_path / "other.json"
    other.write_bytes(b'{"generated_at": 1793156985, "level": "L0"}\n')
    assert _run_cli(other, signature, public_key_doc).returncode == 1


def test_the_wrong_public_key_is_rejected(tmp_path, pair):
    report, signature, public_key_doc = _signed(tmp_path, pair)
    stranger = tmp_path / "stranger.pub.json"
    publish_public_key(Ed25519KeyPair.generate(), stranger)
    assert _run_cli(report, signature, stranger).returncode == 1
    with pytest.raises(ReportSignatureError):
        verify_document(report, signature, public_key=load_public_key(stranger))


def test_a_bare_base64url_key_is_accepted(tmp_path, pair):
    """A stranger may be handed just the 32 bytes, not the document."""
    report, signature, _ = _signed(tmp_path, pair)
    bare = tmp_path / "key.b64"
    import base64

    bare.write_text(
        base64.urlsafe_b64encode(pair.public_key).rstrip(b"=").decode("ascii"),
        encoding="utf-8",
    )
    assert _run_cli(report, signature, bare).returncode == 0


def test_a_missing_public_key_is_a_usage_error(tmp_path, pair):
    report, signature, _ = _signed(tmp_path, pair)
    env = {
        k: v for k, v in os.environ.items() if k != "ASL_REPORT_PUBLIC_KEY_PATH"
    }
    result = subprocess.run(
        [sys.executable, str(SCRIPT), str(report), str(signature)],
        capture_output=True,
        text=True,
        timeout=60,
        env=env,
    )
    assert result.returncode == 2
    assert "no public key" in result.stderr


# ── the ASL-side signing path ──────────────────────────────────────────────


def test_the_library_verifies_what_it_signed(tmp_path, pair):
    report, signature, public_key_doc = _signed(tmp_path, pair)
    verified = verify_document(
        report, signature, public_key=load_public_key(public_key_doc)
    )
    assert verified["algorithm_id"] == ALGORITHM_ID
    assert verified["key_id"] == pair.key_id


def test_the_private_key_file_never_leaks_the_seed(tmp_path, pair):
    key_file = pair.save_private(tmp_path / "report_ed25519.key")
    text = key_file.read_text(encoding="utf-8")
    assert pair.seed.hex() not in text
    assert pair.seed.decode("latin-1") not in text
    from asl.crypto.ed25519 import Ed25519KeyPair as Loaded

    reloaded = Loaded.load_private(key_file)
    assert reloaded.seed == pair.seed


def test_signing_an_empty_document_is_refused(tmp_path, pair):
    empty = tmp_path / "empty.json"
    empty.write_bytes(b"\n")
    with pytest.raises(ReportSignatureError):
        sign_document(empty, pair)
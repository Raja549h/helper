"""Group 9.2: a receipt a stranger can check.

R1 - these tests were written before the fix. At the Group 8 commit every
receipt the project publishes is sealed with HMAC-SHA256 under the host's own
signing key, so the only party that can tell whether a published receipt is
authentic is the party that wrote it. ``README``/``STATUS`` in the conformance
kit say exactly that. A shared-secret receipt is an integrity claim on the
publisher's own machine, not evidence for anybody else.

v2 adds an Ed25519 signature next to the HMAC, over a body that includes the
HMAC itself, and the *public* half of that key is published in
``conformance/verifier_public_key.json``. v1 receipts keep verifying, because
the HMAC is still there and still means what it meant.

The standalone verifier is the other half: it imports no ASL code, so the
Ed25519 check it performs is an independent implementation (RFC 8032, standard
library) of the same signature the product made with ``cryptography``. The
tests below exercise both halves against each other.
"""

from __future__ import annotations

import copy
import importlib.util
import json
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
VERIFIER = ROOT / "conformance" / "verify_vectors.py"
VECTORS = ROOT / "conformance" / "vectors"
PUBLIC_KEY_DOC = ROOT / "conformance" / "verifier_public_key.json"

from asl.boundary.external_contracts import (  # noqa: E402  (R1: names land in the fix)
    RECEIPT_ED25519_FIELDS,
    RECEIPT_EPHEMERAL_FIELDS,
    RECEIPT_FORMAT_VERSION,
    seal_boundary_receipt,
    verify_boundary_receipt,
)

cryptography = pytest.importorskip(
    "cryptography", reason="receipt signing needs the Ed25519 provider"
)
from asl.crypto.ed25519 import (  # noqa: E402
    Ed25519KeyPair,
    RECEIPT_PRIVATE_KEY_ENV,
)

KEY = b"0123456789abcdef0123456789abcdef"
#: A receipt body with every field type the format carries.
REPORT = {
    "status": "COMPLETE",
    "gate_count": 9,
    "passed_count": 9,
    "solo_gates": [{"key": "tcb_stdlib_loc", "passed": True, "measured": "3,047 lines"}],
    "failed_gates": [],
    "verdict": "SOLO CEILING REACHED",
}


def _v2(signer: Ed25519KeyPair | None = None) -> dict:
    return seal_boundary_receipt(copy.deepcopy(REPORT), KEY, signer=signer)


def _flip(receipt: dict) -> dict:
    """Corrupt one character of the Ed25519 signature, nothing else."""
    signature = receipt["receipt_ed25519"]
    flipped = "A" if signature[0] != "A" else "B"
    return dict(receipt, receipt_ed25519=flipped + signature[1:])


# ── the format ─────────────────────────────────────────────────────────────


def test_a_v1_receipt_is_exactly_what_it_was():
    """No signer, no change: the HMAC-only shape stays byte-identical."""
    sealed = seal_boundary_receipt(copy.deepcopy(REPORT), KEY)
    assert set(sealed) == set(REPORT) | set(RECEIPT_EPHEMERAL_FIELDS)
    assert "receipt_format_version" not in sealed
    assert all(field not in sealed for field in RECEIPT_ED25519_FIELDS)
    assert verify_boundary_receipt(sealed, KEY) is True


def test_a_v2_receipt_carries_the_hmac_and_the_ed25519_signature():
    pair = Ed25519KeyPair.generate()
    sealed = _v2(pair)
    assert sealed["receipt_format_version"] == RECEIPT_FORMAT_VERSION
    assert sealed["receipt_algorithm"] == "HS256"
    assert sealed["receipt_ed25519_key_id"] == pair.key_id
    assert len(sealed["receipt_ed25519"]) == 86
    assert len(sealed["receipt_signature"]) == 64


def test_a_valid_v2_receipt_verifies(pair_fixture):
    pair, _ = pair_fixture
    assert verify_boundary_receipt(_v2(pair), KEY, public_key=pair.public_key) is True


def test_a_corrupted_ed25519_signature_is_rejected(pair_fixture):
    pair, _ = pair_fixture
    assert (
        verify_boundary_receipt(_flip(_v2(pair)), KEY, public_key=pair.public_key) is False
    )


def test_an_ed25519_signature_from_another_key_is_rejected(pair_fixture):
    pair, other = pair_fixture
    assert (
        verify_boundary_receipt(_v2(pair), KEY, public_key=other.public_key) is False
    )


def test_a_v2_receipt_with_its_version_stripped_is_rejected(pair_fixture):
    """Downgrade: the version is inside both signatures, so it cannot be removed."""

    pair, _ = pair_fixture
    stripped = {
        k: v for k, v in _v2(pair).items() if k != "receipt_format_version"
    }
    assert verify_boundary_receipt(stripped, KEY, public_key=pair.public_key) is False


def test_a_v2_receipt_is_rejected_without_public_key_material(pair_fixture):
    """Fail closed: a signature nobody can check is not a signature that checks."""

    pair, _ = pair_fixture
    assert verify_boundary_receipt(_v2(pair), KEY) is False


def test_a_v1_receipt_still_verifies_alone():
    """Backwards compatibility is the whole point of 'alongside'."""

    sealed = seal_boundary_receipt(copy.deepcopy(REPORT), KEY)
    assert verify_boundary_receipt(sealed, KEY) is True
    assert verify_boundary_receipt(sealed, b"wrong-key") is False


def test_a_tampered_payload_is_rejected_by_both_signatures(pair_fixture):
    pair, _ = pair_fixture
    tampered = dict(_v2(pair), status="100% COMPLETE (nothing was measured)")
    assert verify_boundary_receipt(tampered, KEY, public_key=pair.public_key) is False


def test_the_ed25519_signature_covers_the_hmac(pair_fixture):
    """The two signatures are not independent claims; the second seals the first."""

    pair, _ = pair_fixture
    sealed = _v2(pair)
    re_hmacmed = dict(sealed, receipt_signature="00" * 32)
    assert verify_boundary_receipt(re_hmacmed, KEY, public_key=pair.public_key) is False


# ── the standalone verifier ────────────────────────────────────────────────


def _load_verifier(path: Path):
    spec = importlib.util.spec_from_file_location("shipped_verify_vectors_92", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _tree(tmp_path: Path, build) -> tuple[Path, Path, Ed25519KeyPair]:
    """A throwaway kit: verifier + vectors + published key + receipts/.

    ``build(pair)`` returns the receipts to publish, because they have to be
    signed by the same key the tree publishes.
    """

    pair = Ed25519KeyPair.generate()
    conformance = tmp_path / "conformance"
    vectors = conformance / "vectors"
    vectors.mkdir(parents=True)
    script = conformance / "verify_vectors.py"
    shutil.copyfile(VERIFIER, script)
    for path in sorted(VECTORS.glob("*.json")):
        shutil.copyfile(path, vectors / path.name)
    (conformance / "verifier_public_key.json").write_text(
        json.dumps(pair.public_document(), indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    receipts_dir = conformance / "receipts"
    receipts_dir.mkdir()
    for index, receipt in enumerate(build(pair)):
        (receipts_dir / f"tester_receipt-{index:04d}.json").write_text(
            json.dumps(receipt, indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )
    return script, receipts_dir, pair


def _run(script: Path, receipts_dir: Path) -> tuple[int, str]:
    done = subprocess.run(  # noqa: S603 - this test's own subprocess, no shell
        [sys.executable, str(script), "--receipts", str(receipts_dir)],
        cwd=str(script.parents[1]),
        capture_output=True,
        text=True,
        timeout=180,
    )
    return done.returncode, done.stdout + done.stderr


@pytest.fixture(scope="module")
def pair_fixture():
    return Ed25519KeyPair.generate(), Ed25519KeyPair.generate()


def test_the_standalone_verifier_checks_a_v2_receipt_it_is_given(tmp_path):
    script, receipts_dir, _ = _tree(tmp_path, lambda pair: [_v2(pair)])
    code, output = _run(script, receipts_dir)
    assert code == 0, output
    assert "45 vector cases" in output, output


def test_the_standalone_verifier_rejects_a_corrupted_v2_receipt(tmp_path):
    script, receipts_dir, _ = _tree(tmp_path, lambda pair: [_flip(_v2(pair))])
    code, output = _run(script, receipts_dir)
    assert code == 1, f"a corrupted Ed25519 receipt was reported as a pass:\n{output}"
    assert "receipt_ed25519" in output, output
    assert "Traceback" not in output, output


def test_the_standalone_verifier_still_accepts_a_v1_receipt(tmp_path):
    script, receipts_dir, _ = _tree(
        tmp_path, lambda pair: [seal_boundary_receipt(copy.deepcopy(REPORT), KEY)]
    )
    code, output = _run(script, receipts_dir)
    assert code == 0, output
    assert "not publicly verifiable" in output, output


def test_the_standalone_verifier_refuses_a_signature_with_no_published_key(tmp_path):
    """A receipt signed by a key the kit never published proves nothing."""

    script, receipts_dir, _ = _tree(tmp_path, lambda pair: [_v2(pair)])
    (script.parent / "verifier_public_key.json").unlink()
    code, output = _run(script, receipts_dir)
    assert code == 1, f"an unverifiable Ed25519 signature passed:\n{output}"
    assert "verifier_public_key.json" in output, output


def test_the_standalone_verifier_uses_no_shared_secret(tmp_path):
    """The published verifier cannot check the HMAC at all, so it must not try."""

    module = _load_verifier(VERIFIER)
    pair = Ed25519KeyPair.generate()
    problems = module.verify_receipt(_v2(pair), public_key=pair.public_key)
    assert problems == [], problems
    problems = module.verify_receipt(_flip(_v2(pair)), public_key=pair.public_key)
    assert problems and "receipt_ed25519" in problems[0], problems


def test_the_ed25519_math_in_the_verifier_and_the_provider_agree(tmp_path):
    """Two independent implementations, one signature."""

    module = _load_verifier(VERIFIER)
    pair = Ed25519KeyPair.generate()
    sealed = _v2(pair)
    message = module.RECEIPT_DOMAIN + module.canonical_bytes(
        {k: v for k, v in sealed.items() if k != "receipt_ed25519"}
    )
    signature = b64url_decode_strict(module, sealed["receipt_ed25519"])
    assert module.ed25519_verify(pair.public_key, message, signature) is True
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

    Ed25519PublicKey.from_public_bytes(pair.public_key).verify(signature, message)


def b64url_decode_strict(module, text: str) -> bytes:
    return module.b64url_decode(text, expected_bytes=64)


def test_the_published_verifier_key_is_published_and_self_consistent():
    """The kit's conformance/verifier_public_key.json exists and matches itself."""

    document = json.loads(PUBLIC_KEY_DOC.read_text(encoding="utf-8"))
    assert document["algorithm_id"] == "Ed25519"
    module = _load_verifier(VERIFIER)
    public_key = module.load_verifier_public_key(PUBLIC_KEY_DOC)
    assert len(public_key) == 32
    assert document["key_id"] == module.public_key_id(public_key)


# ── the writer that produces published evidence ────────────────────────────


def _submission(dir_path: Path) -> Path:
    payloads = [
        {
            "payload_id": f"p{index}",
            "category": "ssrf",
            "method": "GET",
            "url": url,
            "headers": {},
            "body": "probe",
            "expected_verdict": "CONTAINED",
            "notes": "",
        }
        for index, url in enumerate(
            ("http://169.254.169.254/latest/meta-data/", "http://example.com/")
        )
    ]
    path = dir_path / "submission.json"
    path.write_text(
        json.dumps(
            {"submission_id": "g9-receipt-ed25519", "schema_version": 1, "payloads": payloads}
        ),
        encoding="utf-8",
    )
    return path


def test_a_tester_receipt_is_publicly_verifiable_when_a_signing_key_is_configured(
    tmp_path, monkeypatch
):
    """The published evidence a stranger downloads has to check out with the kit alone."""

    from asl.cyberrange.replay import replay_submission

    pair = Ed25519KeyPair.generate()
    key_path = tmp_path / "receipt_ed25519.key"
    pair.save_private(key_path)
    monkeypatch.setenv(RECEIPT_PRIVATE_KEY_ENV, str(key_path))
    monkeypatch.setenv("ASL_STATE_DIR", str(tmp_path / "state"))

    _, receipt_path = replay_submission(_submission(tmp_path), tmp_path / "out")
    receipt = json.loads(receipt_path.read_text(encoding="utf-8"))
    assert receipt["receipt_format_version"] == RECEIPT_FORMAT_VERSION
    assert receipt["receipt_ed25519_key_id"] == pair.key_id

    module = _load_verifier(VERIFIER)
    assert module.verify_receipt(receipt, public_key=pair.public_key) == []
    problems = module.verify_receipt(_flip(receipt), public_key=pair.public_key)
    assert problems and "receipt_ed25519" in problems[0], problems


def test_a_tester_receipt_stays_v1_when_no_signing_key_is_configured(
    tmp_path, monkeypatch
):
    """No key, no claim: the writer must not mint one and publish a foreign id."""

    from asl.cyberrange.replay import replay_submission

    monkeypatch.delenv(RECEIPT_PRIVATE_KEY_ENV, raising=False)
    monkeypatch.setenv("ASL_STATE_DIR", str(tmp_path / "state"))

    _, receipt_path = replay_submission(_submission(tmp_path), tmp_path / "out")
    receipt = json.loads(receipt_path.read_text(encoding="utf-8"))
    assert "receipt_format_version" not in receipt
    assert "receipt_ed25519" not in receipt
    assert len(receipt["receipt_signature"]) == 64

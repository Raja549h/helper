"""Container image security validation (P6.2).

These tests statically validate the production Dockerfile without requiring a
Docker daemon. They assert that the image is built with a non-root user,
read-only root filesystem, no shell/package manager in the final stage, and
that dependencies are installed with --require-hashes from pinned locks.
"""

from __future__ import annotations

import re
from pathlib import Path

DOCKERFILE = Path(__file__).resolve().parent.parent / "Dockerfile"


def _dockerfile_text() -> str:
    return DOCKERFILE.read_text(encoding="utf-8")


def test_dockerfile_exists() -> None:
    assert DOCKERFILE.exists(), "Dockerfile must exist for production deployment"


def test_dockerfile_is_multi_stage() -> None:
    text = _dockerfile_text()
    assert "FROM python:3.11-slim@sha256:" in text
    assert "FROM gcr.io/distroless/python3-debian12@sha256:" in text


def test_every_base_image_is_pinned_by_digest() -> None:
    """No base may be named by a tag alone (item 8.1).

    A tag is a pointer someone else can move: the bytes built today under
    ``python:3.11-slim`` need not be the bytes built next month under the same
    name, and nothing in the build would notice. A content digest cannot be
    re-pointed, so the image this file describes is the image that gets built.
    """
    froms = [
        line
        for line in _dockerfile_text().splitlines()
        if line.startswith("FROM ") and not line.startswith("FROM scratch")
    ]
    assert len(froms) >= 2, "the build is no longer multi-stage"
    floating = [
        line
        for line in froms
        if not re.fullmatch(r"FROM \S+@sha256:[0-9a-f]{64}( AS \w+)?", line)
    ]
    assert not floating, f"base image named without a 64-hex digest: {floating}"


def test_dockerfile_final_stage_is_distroless() -> None:
    text = _dockerfile_text()
    # The final stage must be distroless (no shell, no package manager).
    lines = text.splitlines()
    in_final = False
    for line in lines:
        if line.startswith("FROM gcr.io/distroless"):
            in_final = True
            continue
        if line.startswith("FROM ") and in_final:
            break
        if in_final:
            # No apt/apk/apk-get or shell installation in the final stage.
            assert "apt-get" not in line
            assert "apk add" not in line
            assert "microdnf" not in line
            assert "yum install" not in line


def test_dockerfile_uses_require_hashes() -> None:
    text = _dockerfile_text()
    assert "PIP_REQUIRE_HASHES=1" in text
    assert "--require-hashes" in text


def test_dockerfile_installs_only_runtime_deps() -> None:
    text = _dockerfile_text()
    # Only requirements.txt (runtime) is installed, never requirements-dev.txt.
    assert "requirements/requirements.txt" in text
    assert "requirements-dev.txt" not in text


def test_dockerfile_runs_as_non_root() -> None:
    text = _dockerfile_text()
    assert "USER 65532:65532" in text


def test_dockerfile_entrypoint_is_asl_serve() -> None:
    text = _dockerfile_text()
    # R5: this asserted the interpreter was spelled `python`, which is the defect
    # item 8.1 removes -- distroless names its interpreter python3, and an
    # entrypoint that cannot resolve is a container that never starts.
    assert 'ENTRYPOINT ["/usr/bin/python3", "-m", "asl.cli", "serve"' in text
    assert "--host" in text and "0.0.0.0" in text  # noqa: S104 - checking Dockerfile content
    assert "--port" in text and "8000" in text


def test_dockerfile_declares_a_healthcheck() -> None:
    """The image says how to tell it is alive, in a form distroless can run.

    A shell-form ``HEALTHCHECK CMD curl ...`` is dead on arrival here: the
    final stage has no shell and no curl. Exec form, absolute interpreter path,
    and the probe names the same port the entrypoint binds.
    """
    text = _dockerfile_text()
    lines = text.splitlines()
    start = next((i for i, line in enumerate(lines) if line.startswith("HEALTHCHECK")), None)
    assert start is not None, "the image declares no HEALTHCHECK"
    block = "\n".join(lines[start : start + 4])
    assert 'CMD ["/usr/bin/python3"' in block, "HEALTHCHECK must be exec form"
    assert "/healthz" in block
    assert "--timeout" in block and "--retries" in block


def test_dockerfile_installs_packages_outside_any_home_directory() -> None:
    """Dependencies live at /app/site-packages, readable by uid 65532.

    The old build installed with ``pip install --user``, which writes to
    /root/.local -- a directory the runtime user is not root and has no /root
    cannot create on a read-only root filesystem.
    """
    text = _dockerfile_text()
    pip_lines = [line for line in text.splitlines() if "pip install" in line]
    assert pip_lines, "no pip install line to check"
    assert all("--user" not in line for line in pip_lines), "pip --user stages packages under /root"
    assert "/app/site-packages" in text
    assert "ENV PYTHONPATH=/app/site-packages:/app" in text
    assert "--chown=65532:65532 /stage/app/" in text


def test_dockerfile_creates_the_state_directory_for_the_runtime_user() -> None:
    """ASL_STATE_DIR names a directory that exists and belongs to 65532.

    The gateway opens its audit log at startup; a state directory it cannot
    create on a read-only root is a crash before the first request.
    """
    text = _dockerfile_text()
    assert "ASL_STATE_DIR=/var/lib/asl" in text, (
        "ASL_STATE_DIR no longer names the mounted state directory"
    )
    assert "--chown=65532:65532 /stage/var/lib/asl /var/lib/asl" in text


def test_dockerfile_no_secret_material_copied() -> None:
    text = _dockerfile_text()
    # The signing key, audit HMAC key, and secrets must never be baked into the
    # image; they live outside the repo (see .gitignore and .dockerignore).
    assert "core_signing.key" not in text
    assert ".audit_hmac.key" not in text
    assert "secrets.json" not in text


def test_dockerfile_no_tests_or_evidence_copied() -> None:
    text = _dockerfile_text()
    assert "tests/" not in text
    assert "evidence/" not in text
    assert ".venv" not in text


def test_dockerignore_exists() -> None:
    dockerignore = Path(__file__).resolve().parent.parent / ".dockerignore"
    assert dockerignore.exists(), ".dockerignore must exclude non-production files"
    text = dockerignore.read_text(encoding="utf-8")
    assert "evidence/" in text
    assert ".venv/" in text
    assert "tests/" in text
    assert "core_signing.key" in text


def test_dockerfile_uses_readonly_rootfs_at_runtime() -> None:
    """The Helm chart enforces readOnlyRootFilesystem; the Dockerfile documents
    that --read-only is required at runtime."""
    text = _dockerfile_text()
    assert "--read-only" in text or "read-only" in text.lower()


def test_no_shell_in_final_entrypoint() -> None:
    """The distroless final stage has no shell; ENTRYPOINT uses exec form
    with python directly, not /bin/sh."""
    text = _dockerfile_text()
    entrypoint_match = re.search(r'ENTRYPOINT\s+(\[.*\])', text)
    assert entrypoint_match, "ENTRYPOINT must use exec form (JSON array)"
    entrypoint = entrypoint_match.group(1)
    assert "/bin/sh" not in entrypoint
    assert "sh -c" not in entrypoint
    assert "bash" not in entrypoint.lower()

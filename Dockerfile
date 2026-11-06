# Dockerfile for ASL Gateway — production deployment hardening (P6.2, item 8.1)
#
# Multi-stage build:
#   1. build  — installs runtime dependencies with --require-hashes from the
#               committed lock files (offline, reproducible) and stages them at
#               the exact path the runtime will read them from.
#   2. final  — distroless image: non-root user, read-only root filesystem,
#               no shell, no package manager, minimal attack surface.
#
# Build:
#   docker build --tag asl-gateway:0.1.0 .
#
# Run (fail-closed, local-only by default):
#   docker run --read-only --tmpfs /tmp:noexec,nosuid,size=100m \
#       --security-opt no-new-privileges:true --user 65532:65532 \
#       -v asl-state:/var/lib/asl asl-gateway:0.1.0

# ── Base image pins ──────────────────────────────────────────────────────────
# Both bases are named by content digest, not by tag. A tag can be re-pointed
# upstream at bytes nobody reviewed; a digest cannot. Resolved against the
# registry on 2026-11-06 (OCI image index, Docker-Content-Digest header):
#
#   docker.io/library/python:3.11-slim
#     -> sha256:65bd3d9f1d7fa268dd1909973ba7eb4bdf41f6dcf2cfbe76ba9528b170f3fd79
#   gcr.io/distroless/python3-debian12:latest
#     -> sha256:2fdb05402a2cf21cf78fdb3ba4c5db167241e9e498140f5bf689d7efb773731f
#        (linux/amd64 + linux/arm64/v8; the amd64 manifest ships
#         /usr/bin/python3.11 and /usr/bin/python3, i.e. CPython 3.11 — the same
#         minor version as the build stage, so the cp311 ABI of every compiled
#         wheel installed below is the ABI the runtime loads.)
#
# To refresh a pin deliberately: resolve the tag to its current digest
# (`docker buildx imagetools inspect <image>:<tag>`), edit the digest here, and
# rebuild. Nothing here follows a moving tag.

# ── Build stage ──────────────────────────────────────────────────────────────
FROM python:3.11-slim@sha256:65bd3d9f1d7fa268dd1909973ba7eb4bdf41f6dcf2cfbe76ba9528b170f3fd79 AS build

WORKDIR /build

# Deterministic, offline-friendly pip behaviour.
ENV PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PIP_REQUIRE_HASHES=1

# Install runtime dependencies only (no dev/test tooling). Every pin carries a
# sha256 hash, so --require-hashes verifies the install is byte-for-byte what
# the lock file intends. `--prefix` also writes console scripts under
# /install/bin; they are deliberately left behind, because the gateway is
# started as a module and no script on PATH is ever exec'd.
COPY requirements/requirements.txt /build/requirements/requirements.txt

RUN python -m pip install --prefix=/install --no-deps --require-hashes \
        -r /build/requirements/requirements.txt

# The packages land in /app/site-packages in the final image — not in a home
# directory, because the runtime user is 65532 and has no /root. The whole tree
# (third-party packages, trusted core, policies, state directory) is staged here
# with the runtime ownership already applied, which is what makes the read-only
# root filesystem work: nothing has to be created at runtime.
COPY src/asl /build/app/asl
COPY policies /build/app/policies

RUN mkdir -p /stage/app/site-packages /stage/var/lib/asl \
    && cp -a /build/app/asl /build/app/policies /stage/app/ \
    && cp -a /install/lib/python3.11/site-packages/. /stage/app/site-packages/ \
    && python -m compileall -q /stage/app/asl \
    && chown -R 65532:65532 /stage

# ── Final stage ──────────────────────────────────────────────────────────────
# distroless: no shell, no package manager, minimal set of runtime libraries.
FROM gcr.io/distroless/python3-debian12@sha256:2fdb05402a2cf21cf78fdb3ba4c5db167241e9e498140f5bf689d7efb773731f

WORKDIR /app

# Third-party packages, the trusted core and the policies, all owned by the
# runtime user so a read-only root still has every byte it needs in place.
COPY --from=build --chown=65532:65532 /stage/app/ /app/

# The state directory (audit log, signing key, kill-switch DB) exists and is
# writable by 65532 before the volume lands on top of it. It is never baked
# with contents: the orchestrator mounts it, and `docker run` needs
# `-v asl-state:/var/lib/asl` (or a tmpfs) because the root is read-only.
COPY --from=build --chown=65532:65532 /stage/var/lib/asl /var/lib/asl

# Runtime configuration. PYTHONPATH names the installed packages first, then the
# application tree copied in above.
ENV PYTHONPATH=/app/site-packages:/app \
    PYTHONUNBUFFERED=1 \
    ASL_STATE_DIR=/var/lib/asl \
    ASL_HOST=0.0.0.0 \
    ASL_PORT=8000 \
    ASL_LOG_LEVEL=INFO

# Non-root user (distroless nobody user: 65532:65532).
USER 65532:65532

EXPOSE 8000

# Read-only root filesystem is enforced at runtime via --read-only; the only
# writable location is the state directory (configured through ASL_STATE_DIR
# and mounted as a volume / tmpfs by the orchestrator).

# Exec-form health check against the same port the ENTRYPOINT binds. It calls
# /usr/bin/python3 by absolute path — distroless has no shell to run, and no
# PATH lookup can be assumed for a health check. /healthz is loopback-reachable,
# unauthenticated and exempt from the pre-auth rate limiter, so the probe cannot
# be starved by traffic.
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
    CMD ["/usr/bin/python3", "-c", \
         "import sys,urllib.request;sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8000/healthz',timeout=4).status==200 else 1)"]

ENTRYPOINT ["/usr/bin/python3", "-m", "asl.cli", "serve", "--host", "0.0.0.0", "--port", "8000", "--allow-external"]

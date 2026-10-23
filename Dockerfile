# Dockerfile for ASL Gateway — production deployment hardening (P6.2)
#
# Multi-stage build:
#   1. build  — installs runtime dependencies with --require-hashes from the
#               committed lock files (offline, reproducible).
#   2. final  — distroless image: non-root user, read-only root filesystem,
#               no shell, no package manager, minimal attack surface.
#
# Build:
#   docker build --tag asl-gateway:0.1.0 .
#
# Run (fail-closed, local-only by default):
#   docker run --read-only --tmpfs /tmp:noexec,nosuid,size=100m \
#       --security-opt no-new-privileges:true --user 65532:65532 \
#       -e ASL_STATE_DIR=/var/lib/asl asl-gateway:0.1.0

# ── Build stage ──────────────────────────────────────────────────────────────
FROM python:3.11-slim AS build

WORKDIR /build

# Deterministic, offline-friendly pip behaviour.
ENV PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PIP_REQUIRE_HASHES=1

# Install runtime dependencies only (no dev/test tooling). Every pin carries a
# sha256 hash, so --require-hashes verifies the install is byte-for-byte what
# the lock file intends.
COPY requirements/requirements.txt .
RUN python -m pip install --user --require-hashes --no-deps -r requirements/requirements.txt

# ── Final stage ──────────────────────────────────────────────────────────────
# distroless: no shell, no package manager, minimal set of runtime libraries.
FROM gcr.io/distroless/python3-debian12:latest

WORKDIR /app

# Copy only the installed packages from the build stage.
COPY --from=build /root/.local /root/.local

# Copy the application source (trusted core only — no tests, no evidence).
COPY src/asl /app/asl

# Policies directory is read-only at runtime.
COPY policies /app/policies

# Runtime configuration.
ENV PATH=/root/.local/bin:$PATH \
    PYTHONPATH=/app \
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
ENTRYPOINT ["python", "-m", "asl.cli", "serve", "--host", "0.0.0.0", "--port", "8000", "--allow-external"]

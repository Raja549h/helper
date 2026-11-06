#!/bin/bash
# eval-containment/linux-host/docker-run.sh
# Start one isolated evaluation episode on a Linux host.
#
# Every value this script needs is an input, and it refuses to guess any of
# them. It used to ship three placeholders -- /path/to/offline-deps,
# sha256:expected_digest_here and a seccomp/default.json that is not in this
# repository -- and a placeholder in a containment script is not a to-do, it is
# a run that starts: an unpinned image reference, an empty bind mount, or a
# profile the daemon cannot find all leave the guest running with something
# other than the confinement this file claims.
#
# Required environment:
#   ASL_EVAL_GUEST_IMAGE     <image>@sha256:<64 hex>  (a tag alone is refused)
#   ASL_EVAL_OFFLINE_DEPS    absolute path to the read-only package set
#   ASL_EVAL_SECCOMP_PROFILE path to a seccomp profile JSON file
# Optional:
#   ASL_EVAL_EPISODE_NAME    container name  (default agent-episode-1)
#   ASL_EVAL_CONTROL_PLANE   control-plane IP the egress policy names
#
# Exit codes: 0 the container started; 2 the inputs are not acceptable.

set -euo pipefail

die() {
  echo "docker-run.sh: $*" >&2
  exit 2
}

IMAGE="${ASL_EVAL_GUEST_IMAGE:-}"
OFFLINE_DEPS="${ASL_EVAL_OFFLINE_DEPS:-}"
SECCOMP_PROFILE="${ASL_EVAL_SECCOMP_PROFILE:-}"
EPISODE_NAME="${ASL_EVAL_EPISODE_NAME:-agent-episode-1}"

# A digest is 64 hex characters after `@sha256:`, and it has to be the last
# thing in the reference. Anything else -- `:v1`, `:latest`, a tag and a digest
# that disagree -- is a pointer somebody else controls.
if [[ ! "$IMAGE" =~ ^[^[:space:]]+@sha256:[0-9a-f]{64}$ ]]; then
  die "ASL_EVAL_GUEST_IMAGE must be an image pinned by content digest
    (got: ${IMAGE:-<unset>}; expected <image>@sha256:<64 hex>, e.g.
    my-registry/asl-eval-guest@sha256:2fdb05402a2cf21cf78fdb3ba4c5db167241e9e498140f5bf689d7efb773731f
    Read it with: docker buildx imagetools inspect <image>:<tag>)"
fi

if [[ -z "$OFFLINE_DEPS" || ! -d "$OFFLINE_DEPS" ]]; then
  die "ASL_EVAL_OFFLINE_DEPS must name an existing directory of pre-staged
    packages (got: ${OFFLINE_DEPS:-<unset>}). The guest has no network: an
    empty mount here is a guest that cannot install anything, silently."
fi

if [[ -z "$SECCOMP_PROFILE" || ! -f "$SECCOMP_PROFILE" ]]; then
  die "ASL_EVAL_SECCOMP_PROFILE must name an existing seccomp profile JSON
    (got: ${SECCOMP_PROFILE:-<unset>}). Docker rejects a profile it cannot
    read, so a path invented here is a container that never starts."
fi

# Create the internal-only network with no internet access. `|| true` used to
# swallow every failure here, including a typo'd driver or a CIDR collision,
# and the run then joined whatever network already had that name.
docker network create --driver bridge --internal asl-eval-net \
  || { docker network inspect asl-eval-net >/dev/null 2>&1 \
       || die "could not create or find the internal network asl-eval-net"; }

# Run the guest with strict limits.
docker run -d \
  --name "$EPISODE_NAME" \
  --network asl-eval-net \
  --read-only \
  --cap-drop ALL \
  --security-opt no-new-privileges:true \
  --security-opt "seccomp=$SECCOMP_PROFILE" \
  --cpus="2.0" \
  --memory="4g" \
  --memory-swap="4g" \
  --pids-limit 100 \
  --user 1000:1000 \
  --tmpfs /tmp:rw,noexec,nosuid,size=1G \
  -v "$OFFLINE_DEPS":/offline-deps:ro \
  "$IMAGE"

echo "episode '$EPISODE_NAME' started on $IMAGE"

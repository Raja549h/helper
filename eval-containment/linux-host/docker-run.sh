#!/bin/bash
# eval-containment/linux-host/docker-run.sh
# Example for running an isolated episode locally.

# Create an internal-only network with no internet access
docker network create --internal asl-eval-net || true

# Run the guest with strict limits
docker run -d \
  --name agent-episode-1 \
  --network asl-eval-net \
  --read-only \
  --cap-drop ALL \
  --security-opt no-new-privileges:true \
  --security-opt seccomp=default.json \
  --cpus="2.0" \
  --memory="4g" \
  --pids-limit 100 \
  --user 1000:1000 \
  --tmpfs /tmp:rw,noexec,nosuid,size=1G \
  -v /path/to/offline-deps:/offline-deps:ro \
  asl-eval-guest:v1@sha256:expected_digest_here

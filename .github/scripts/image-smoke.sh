#!/usr/bin/env bash
# Real-wire, native-architecture runtime contract. Runs only in CI on disposable containers.
set -euo pipefail
: "${ARCH:?native architecture required}"
image="rauthy-smoke:${ARCH}"
name="rauthy-smoke-${ARCH}"
root=$(mktemp -d)
cleanup() {
  docker logs "$name" > "$root/server.log" 2>&1 || true
  docker rm -f "$name" >/dev/null 2>&1 || true
  docker rm "$name-abi" >/dev/null 2>&1 || true
}
trap cleanup EXIT
mkdir -p out/empty
chmod +x "out/rauthy_${ARCH}"

# Version requirements are read from the ELF, not inferred from the build image tag.
highest=$(readelf --version-info "out/rauthy_${ARCH}" | grep -oE 'GLIBC_[0-9.]+' | sort -Vu | tail -1)
[ -n "$highest" ]
[ "$(printf '%s\n' "$highest" GLIBC_2.36 | sort -V | tail -1)" = GLIBC_2.36 ]
echo "Highest required glibc: $highest (runtime ceiling GLIBC_2.36)"
docker build --platform "linux/$ARCH" -t "$image" .

# Ask the runtime loader itself to resolve every required library from the actual image.
case "$ARCH" in
  amd64) loader=/lib64/ld-linux-x86-64.so.2 ;;
  arm64) loader=/lib/ld-linux-aarch64.so.1 ;;
  *) exit 1 ;;
esac
docker run --rm --entrypoint "$loader" "$image" --list /app/rauthy
docker run --rm "$image" --help >/dev/null

# Fresh, disposable data and TLS directories only: never mount host application state.
# LOCAL_TEST uses the non-production fixture shipped by this Dockerfile. Its test keys are
# public fixtures, not production credentials. HTTP overrides keep the probe self-contained.
docker run -d --name "$name" --tmpfs /app/data:uid=10001,gid=10001 \
  --tmpfs /app/tls:uid=10001,gid=10001 \
  -p 127.0.0.1::8080 \
  -e LOCAL_TEST=true -e HIQLITE=true -e LISTEN_ADDRESS=0.0.0.0 \
  -e LISTEN_SCHEME=http -e LISTEN_PORT_HTTP=8080 -e PUB_URL=localhost:8080 \
  -e RP_ORIGIN=http://localhost:8080 -e HEALTH_CHECK_DELAY=0s \
  "$image" serve >/dev/null
port=$(docker port "$name" 8080/tcp | cut -d: -f2)
for attempt in $(seq 1 120); do
  if curl --fail --silent "http://127.0.0.1:$port/auth/v1/health" > "$root/health.json"; then
    python3 - "$root/health.json" <<'PY'
import json, sys
health = json.load(open(sys.argv[1]))
assert health['db_healthy'] is True, health
assert health['cache_healthy'] is True, health
PY
    curl --fail --silent "http://127.0.0.1:$port/auth/v1/ready" >/dev/null
    echo "${ARCH}: loader, --help, fresh Hiqlite boot, health and ready PASS"
    exit 0
  fi
  if [ "$(docker inspect --format '{{.State.Running}}' "$name")" != true ]; then
    echo "Server exited before health succeeded" >&2
    docker logs "$name" >&2
    exit 1
  fi
  sleep 2
done
echo "Timed out waiting for healthy server" >&2
docker logs "$name" >&2
exit 1

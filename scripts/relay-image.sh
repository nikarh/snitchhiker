#!/usr/bin/env bash
# The relay's container image, from static (musl) snitchhiker-relay binaries:
#
#   scripts/relay-image.sh <static relay binary> <image tag> [CA bundle]
#     builds it for this machine's architecture, then checks it runs as the docs say to run it (read-only, every
#     capability dropped, no new privileges) and reports healthy;
#   scripts/relay-image.sh context <dir> <amd64 binary> <arm64 binary> [CA bundle]
#     lays out the build context of both platforms in <dir> (its Containerfile picks the binary by TARGETARCH), which
#     Publish builds with BuildKit into one image of both.
#
# The image is FROM scratch: the binary, a CA bundle (the push gateway calls FCM over HTTPS), the packaged
# relay.toml (plain HTTP on port 80, every other key at its default: mount your own over it), and the certificate
# directory, writable by any user (a fresh named volume mounted there inherits that). It runs as nobody.
set -euo pipefail
cd "$(dirname "$0")/.."

# The files of one platform, as rootfs-<amd64|arm64>/ in the context.
layout() {
  local context=$1 platform=$2 binary=$3 ca=$4 rootfs
  if ! grep -q "statically linked\|static-pie linked" < <(file "${binary}"); then
    echo "${binary} isn't statically linked: build it for the musl target" >&2
    exit 1
  fi
  rootfs="${context}/rootfs-${platform}"
  install -D -m 755 "${binary}" "${rootfs}/usr/bin/snitchhiker-relay"
  install -D -m 644 "${ca}" "${rootfs}/etc/ssl/certs/ca-certificates.crt"
  install -D -m 644 dist/relay/relay.toml "${rootfs}/etc/snitchhiker/relay.toml"
  install -d -m 1777 "${rootfs}/var/lib/snitchhiker-relay/certs"
}

containerfile() {
  cat > "$1/Containerfile" <<'IMAGE'
FROM scratch
ARG TARGETARCH
COPY rootfs-${TARGETARCH}/ /
USER 65534:65534
EXPOSE 80/tcp 443/tcp 7842/udp
VOLUME /var/lib/snitchhiker-relay
HEALTHCHECK --interval=30s --timeout=5s CMD ["/usr/bin/snitchhiker-relay", "healthcheck"]
ENTRYPOINT ["/usr/bin/snitchhiker-relay"]
IMAGE
}

if [[ ${1:-} == context ]]; then
  context=${2:?usage: scripts/relay-image.sh context <dir> <amd64 binary> <arm64 binary> [CA bundle]}
  ca=${5:-/etc/ssl/certs/ca-certificates.crt}
  mkdir -p "${context}"
  layout "${context}" amd64 "${3:?the amd64 binary}" "${ca}"
  layout "${context}" arm64 "${4:?the arm64 binary}" "${ca}"
  containerfile "${context}"
  exit 0
fi

binary=${1:?usage: scripts/relay-image.sh <static relay binary> <image tag> [CA bundle]}
tag=${2:?the image tag}
ca=${3:-/etc/ssl/certs/ca-certificates.crt}
case "$(uname -m)" in
  x86_64) platform=amd64 ;;
  aarch64) platform=arm64 ;;
  *) echo "no image for $(uname -m)" >&2 && exit 1 ;;
esac
context=$(mktemp -d)
trap 'rm -rf "${context}"' EXIT
layout "${context}" "${platform}" "${binary}" "${ca}"
containerfile "${context}"
docker build --quiet --file "${context}/Containerfile" --tag "${tag}" "${context}" > /dev/null

# As the docs run it: it must start, and its healthcheck pass, with nothing more.
name=snitchhiker-relay-check-$$
docker run --detach --name "${name}" --read-only --cap-drop=ALL --security-opt no-new-privileges "${tag}" > /dev/null
trap 'docker rm --force "${name}" > /dev/null 2>&1 || true; rm -rf "${context}"' EXIT
for _ in $(seq 30); do
  if docker exec "${name}" /usr/bin/snitchhiker-relay healthcheck > /dev/null 2>&1; then
    docker run --rm "${tag}" --version
    echo "${tag}: built and healthy"
    exit 0
  fi
  sleep 1
done
echo "${tag}: the relay didn't become healthy" >&2
docker logs "${name}" >&2
exit 1

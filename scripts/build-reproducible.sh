#!/usr/bin/env bash
# Builds the Linux binaries of the checked-out commit, in the pinned image of build/Dockerfile.
#
#   scripts/build-reproducible.sh [--verify] [<output dir>]
#
# Writes snitchhikerd, snitchhiker-remote, snitchhiker-relay and snitchhiker-ui, with their SHA256SUMS, to the output
# directory (out/reproducible by default). With --verify, builds them a second time in the same image, from a clean copy
# at another path and with no crate cached, and fails if a byte differs. The second build is then left in differs/, in
# the output directory.
#
# SNITCHHIKER_BINS lists the binaries to build, separated by spaces (all four by default). SNITCHHIKER_VERSION_SUFFIX is
# added to the version of snitchhikerd and snitchhiker-remote, as in every build.
#
# Builds in a microVM with vk (https://github.com/virtkit-dev/virtkit) if vk is installed, and otherwise in a container
# with Docker, which needs BuildKit. SNITCHHIKER_BUILDER=docker forces Docker. Use Docker only in CI or in a VM of e2e/,
# not on a development machine: vk needs no privileges there, only access to /dev/kvm.
set -euo pipefail

verify=
if [[ ${1:-} == --verify ]]; then
  verify=1
  shift
fi
if [[ $# -gt 1 || ${1:-} == -* ]]; then
  sed -n '4s/^# *//p' "$0" >&2
  exit 2
fi
out=$(realpath -m "${1:-$(dirname "$0")/../out/reproducible}")
cd "$(dirname "$0")/.."

read -r -d "" -a bins <<<"${SNITCHHIKER_BINS:-snitchhikerd snitchhiker-remote snitchhiker-relay snitchhiker-ui}" || true
packages=()
for bin in "${bins[@]}"; do
  case "${bin}" in
    snitchhikerd) packages+=(snitchhiker-daemon) ;;
    snitchhiker-remote) packages+=(snitchhiker-bridge) ;;
    snitchhiker-relay | snitchhiker-ui) packages+=("${bin}") ;;
    *) echo "unknown binary in SNITCHHIKER_BINS: ${bin}" >&2 && exit 2 ;;
  esac
done
[[ ${#bins[@]} -gt 0 ]] || { echo "no binary to build: SNITCHHIKER_BINS is blank" >&2 && exit 2; }

commit=$(git rev-parse HEAD)
[[ -z $(git status --porcelain) ]] || echo "note: changes that aren't committed are not built" >&2
builder=${SNITCHHIKER_BUILDER:-$(command -v vk >/dev/null && echo vk || echo docker)}
[[ ${builder} == vk || ${builder} == docker ]] || { echo "unknown builder ${builder}: use vk or docker" >&2 && exit 2; }
if [[ ${builder} == docker ]]; then
  image=$(git archive "${commit}" build/Dockerfile rust-toolchain.toml | docker build -q -f build/Dockerfile -)
fi

# Runs in the image, in the sources: builds each of the packages given.
# shellcheck disable=SC2016
inside='
set -euo pipefail
target=$(uname -m)-unknown-linux-gnu
export CARGO_HOME=$PWD/target/cargo-home
export RUSTFLAGS="--remap-path-prefix=$PWD=/src --remap-path-prefix=$CARGO_HOME=/cargo"
export CFLAGS="-ffile-prefix-map=$PWD=/src -ffile-prefix-map=$CARGO_HOME=/cargo"
export CXXFLAGS=$CFLAGS
# ahash, which the desktop app uses for X11 input methods, gets its keys from const-random, which draws them at random
# during the build. This seed makes the keys the same in every build.
export CONST_RANDOM_SEED=snitchhiker
for package; do
  # Build the packages one at a time. Together, the features that one package enables would apply to the others too, and
  # a binary would depend on which others are built with it.
  cargo build --locked --profile dist --target "$target" -p "$package"
done
mv "target/$target/dist" target/built
'

# build <dir> <path>: extracts the commit into <dir> and builds it in the image, where <dir> is mounted at <path>. The
# binaries end up in <dir>/target/built.
build() {
  local sources=$1 path=$2
  mkdir -p "${sources}"
  git archive "${commit}" | tar -x -C "${sources}"
  if [[ ${builder} == vk ]]; then
    vk run -q --file "${sources}/build/Dockerfile" --context "${sources}" --net \
      --cpus "${SNITCHHIKER_BUILD_CPUS:-host}" --mem "${SNITCHHIKER_BUILD_MEMORY:-8G}" \
      --env HOME=/tmp --env SOURCE_DATE_EPOCH=0 \
      --env SNITCHHIKER_VERSION_SUFFIX="${SNITCHHIKER_VERSION_SUFFIX:-}" \
      -v "${sources}:${path}" -- bash -c "cd ${path} || exit"$'\n'"${inside}" build "${packages[@]}"
    return
  fi
  docker run --rm --user "$(id -u):$(id -g)" -e HOME=/tmp -e SOURCE_DATE_EPOCH=0 \
    -e SNITCHHIKER_VERSION_SUFFIX="${SNITCHHIKER_VERSION_SUFFIX:-}" \
    -v "${sources}:${path}" -w "${path}" "${image}" bash -c "${inside}" build "${packages[@]}"
}

mkdir -p target
work=$(mktemp -d "${PWD}/target/reproducible.XXXXXX")
trap 'rm -rf "${work}"' EXIT
build "${work}/1" /work
(cd "${work}/1/target/built" && sha256sum "${bins[@]}") >"${work}/SHA256SUMS"
mkdir -p "${out}"
# Only one build at a time may write to an output directory. SHA256SUMS is removed before the binaries are replaced and
# written after them, so it is only there when all the binaries it lists are.
exec {lock}<"${out}"
flock -n "${lock}" || { echo "another build is writing to ${out}" >&2 && exit 1; }
rm -rf "${out}/SHA256SUMS" "${out}/differs"
for bin in "${bins[@]}"; do
  install -T -m 755 "${work}/1/target/built/${bin}" "${out}/${bin}"
done
install -T -m 644 "${work}/SHA256SUMS" "${out}/SHA256SUMS"
cat "${work}/SHA256SUMS"
[[ -n ${verify} ]] || exit 0

rm -rf "${work}/1"
# The second build runs with the lock closed: a process that the build leaves running would otherwise keep holding it.
(exec {lock}<&- && build "${work}/2" /somewhere/else)
if ! (cd "${work}/2/target/built" && sha256sum -c "${work}/SHA256SUMS"); then
  mkdir -p "${out}/differs"
  for bin in "${bins[@]}"; do
    install -T -m 755 "${work}/2/target/built/${bin}" "${out}/differs/${bin}"
  done
  echo "not reproducible: the second build is in ${out}/differs" >&2
  exit 1
fi
echo "reproducible: both builds are the same"

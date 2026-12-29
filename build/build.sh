#!/usr/bin/env bash
# Builds the released Linux binaries of this tree, for the architecture it runs on:
#
#   build/build.sh <output dir>
#
# Runs inside the image of build/Dockerfile, however that is started (scripts/build-reproducible.sh does it with a
# container runtime), as the image has the pinned compilers. The same tree gives the same bytes wherever it is.
#
# Writes snitchhikerd, snitchhiker-ui, snitchhiker-remote and snitchhiker-relay under the names of the release files
# (<binary>-<arch>-linux-gnu), and the static relay of the container image (snitchhiker-relay-<arch>-linux-musl).
# SNITCHHIKER_VERSION_SUFFIX is added to the version, as in every build.
set -euo pipefail

out=$(realpath -m "${1:?usage: build/build.sh <output dir>}")
cd "$(dirname "$0")/.."
root=$PWD
arch=$(uname -m)
gnu=${arch}-unknown-linux-gnu
musl=${arch}-unknown-linux-musl

# From nothing: what an earlier build left could end up in this one.
export CARGO_TARGET_DIR=${root}/target/reproducible
rm -rf "${CARGO_TARGET_DIR}"
export CARGO_HOME=${CARGO_TARGET_DIR}/cargo-home
export CARGO_INCREMENTAL=0
# Neither where the sources are nor when they are built is in the binaries.
export RUSTFLAGS="--remap-path-prefix=${root}=/src --remap-path-prefix=${CARGO_HOME}=/cargo"
export CFLAGS="-ffile-prefix-map=${root}=/src -ffile-prefix-map=${CARGO_HOME}=/cargo"
export CXXFLAGS=${CFLAGS}
export SOURCE_DATE_EPOCH=0
# ahash, which the desktop app uses for X11 input methods, gets its keys from const-random, which draws them at random
# during the build. This seed makes the keys the same in every build.
export CONST_RANDOM_SEED=snitchhiker
export "CC_${musl//-/_}=musl-gcc"

build() {
  cargo auditable build --locked --profile dist "$@"
}
build --target "${gnu}" -p snitchhiker-daemon -p snitchhiker-ui -p snitchhiker-bridge
# The relay on its own: iroh's relay server turns on ring features, which would reach the others in one build.
build --target "${gnu}" -p snitchhiker-relay
build --target "${musl}" -p snitchhiker-relay

mkdir -p "${out}"
# take <target> <binary>: checks that it has the list of its crates, and puts it with the others.
take() {
  local built=${CARGO_TARGET_DIR}/$1/dist/$2
  grep -q ' \.dep-v0 ' < <(readelf -SW "${built}") || { echo "$2 has no list of crates" >&2 && exit 1; }
  install -m 755 "${built}" "${out}/$2-${arch}-linux-${1##*-}"
}
for bin in snitchhikerd snitchhiker-ui snitchhiker-remote snitchhiker-relay; do
  take "${gnu}" "${bin}"
done
take "${musl}" snitchhiker-relay
rm -rf "${CARGO_TARGET_DIR}"

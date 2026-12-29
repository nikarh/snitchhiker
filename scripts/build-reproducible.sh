#!/usr/bin/env bash
# Builds the Linux binaries of the checked-out commit as they are released: with build/build.sh, in the pinned image of
# build/Dockerfile.
#
#   scripts/build-reproducible.sh [--verify] [<output dir>]
#
# Writes the binaries, under the names of the release files, to the output directory (out/reproducible by default).
# With --verify, builds them a second time at another path, and fails if a byte differs; the second build is then left
# in <output dir>.differs.
#
# CONTAINER_RUNTIME: docker (the default), podman, or another with the same command line. The sources go in and the
# binaries come out through pipes, so nothing of this machine is mounted.
#
# SNITCHHIKER_VERSION_SUFFIX is added to the version (builds of main have one), and SNITCHHIKER_BUILD_PATH is where the
# sources are in the container: it makes no difference to the binaries, which is what it is for.
set -euo pipefail

verify=
if [[ ${1:-} == --verify ]]; then
  verify=1
  shift
fi
if [[ $# -gt 1 || ${1:-} == -* ]]; then
  sed -n '5s/^# *//p' "$0" >&2
  exit 2
fi
out=$(realpath -m "${1:-$(dirname "$0")/../out/reproducible}")
cd "$(dirname "$0")/.."

runtime=${CONTAINER_RUNTIME:-docker}
commit=$(git rev-parse HEAD)
[[ -z $(git status --porcelain --untracked-files=no) ]] || echo "note: changes that aren't committed are not built" >&2

work=$(mktemp -d)
trap 'rm -rf "${work}"' EXIT
mkdir "${work}/context"
git archive "${commit}" build/Dockerfile rust-toolchain.toml | tar -x -C "${work}/context"
"${runtime}" build --iidfile "${work}/image" -f "${work}/context/build/Dockerfile" "${work}/context" >&2

# build <path> <dir>: builds the commit at <path> in the image, and puts the binaries in <dir>.
build() {
  mkdir -p "$2"
  # shellcheck disable=SC2016
  git archive "${commit}" | "${runtime}" run --rm -i -e SNITCHHIKER_VERSION_SUFFIX="${SNITCHHIKER_VERSION_SUFFIX:-}" \
    "$(<"${work}/image")" bash -euc '
      mkdir -p "$1" && tar -x -C "$1"
      "$1/build/build.sh" /tmp/out >&2 </dev/null
      tar -c -C /tmp/out .' build "$1" | tar -x --no-same-owner -C "$2"
}

build "${SNITCHHIKER_BUILD_PATH:-/src}" "${work}/first"
mkdir -p "${out}"
install -m 755 "${work}/first/"* "${out}/"
(cd "${work}/first" && sha256sum -- *) | tee "${work}/SHA256SUMS"
[[ -n ${verify} ]] || exit 0

build /somewhere/else "${work}/second"
if ! (cd "${work}/second" && sha256sum -c "${work}/SHA256SUMS"); then
  rm -rf "${out}.differs"
  cp -r "${work}/second" "${out}.differs"
  echo "not reproducible: the second build is in ${out}.differs" >&2
  exit 1
fi
echo "reproducible: both builds are the same"

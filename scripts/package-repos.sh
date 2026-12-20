#!/usr/bin/env bash
# Builds a package repository of one format from the packages scripts/package.sh made, with that format's own tools
# (run where they are: an Arch, Debian or Fedora system or container):
#
#   scripts/package-repos.sh arch <packages dir> <repository dir>    repo-add (pacman)
#   scripts/package-repos.sh apt  <packages dir> <repository dir>    apt-ftparchive (apt-utils)
#   scripts/package-repos.sh rpm  <packages dir> <repository dir>    createrepo_c, rpmsign (rpm-sign)
#
# With SNITCHHIKER_REPO_KEY, the GnuPG key it names signs the repository here (the e2e suite, with a throwaway key);
# its secret part must be usable without a prompt (gpg-agent with the passphrase preset). Without it (Publish, which
# keeps the release key away from these tools), nothing is signed: <repository dir>/sign lists what to sign, for
# scripts/sign-release.sh (`detach <file>` for <file>.sig, `clearsign <dir>/Release` for <dir>/InRelease, `armor
# <file>` for <file>.gpg, `asc <file>` for <file>.asc), and the rpms must be signed already (rpmsign). The layout,
# under the repository dir:
#
#   arch/<x86_64|aarch64>/snitchhiker.db (+ .sig), snitchhiker.files (+ .sig), the packages and their .sig
#   apt/dists/stable/{Release,Release.gpg,InRelease,main/binary-<amd64|arm64>/Packages(.gz)}, apt/pool/main/*.deb
#   rpm/<x86_64|aarch64>/*.rpm (signed), repodata/ with repomd.xml.asc
#
# The repository holds the packages given (a release's): it is made anew each time.
set -euo pipefail

format=${1:?usage: $0 <arch|apt|rpm> <packages dir> <repository dir>}
packages=$(realpath "${2:?}")
repo=${3:?}
key=${SNITCHHIKER_REPO_KEY:-}
mkdir -p "${repo}"
repo=$(realpath "${repo}")
[[ -n "${key}" ]] || : > "${repo}/sign"

# Signs <file> (<mode> as in sign-release.sh) with the key, or adds it to the list of what to sign.
sign() {
  local mode=$1 file=$2
  if [[ -z "${key}" ]]; then
    echo "${mode} ${file#"${repo}"/}" >> "${repo}/sign"
    return
  fi
  local gpg=(gpg --batch --yes --local-user "${key}")
  case "${mode}" in
    detach) "${gpg[@]}" --detach-sign --output "${file}.sig" "${file}" ;;
    clearsign) "${gpg[@]}" --clearsign --output "$(dirname "${file}")/InRelease" "${file}" ;;
    armor) "${gpg[@]}" --armor --detach-sign --output "${file}.gpg" "${file}" ;;
    asc) "${gpg[@]}" --armor --detach-sign --output "${file}.asc" "${file}" ;;
  esac
}

case "${format}" in
  arch)
    for package in "${packages}"/*.pkg.tar.zst; do
      arch=$(basename "${package}" .pkg.tar.zst | sed -E 's/.*-(x86_64|aarch64)$/\1/')
      dir="${repo}/arch/${arch}"
      mkdir -p "${dir}"
      cp "${package}" "${dir}/"
      sign detach "${dir}/$(basename "${package}")"
    done
    for dir in "${repo}"/arch/*/; do
      dir=${dir%/}
      if [[ -n "${key}" ]]; then
        (cd "${dir}" && repo-add --quiet --sign --key "${key}" snitchhiker.db.tar.gz ./*.pkg.tar.zst)
        continue
      fi
      (cd "${dir}" && repo-add --quiet snitchhiker.db.tar.gz ./*.pkg.tar.zst)
      # Files rather than repo-add's links, each signed, as repo-add --sign leaves them (pacman reads
      # snitchhiker.db and its .sig).
      for name in snitchhiker.db snitchhiker.files; do
        rm "${dir}/${name}"
        cp "${dir}/${name}.tar.gz" "${dir}/${name}"
        sign detach "${dir}/${name}"
        sign detach "${dir}/${name}.tar.gz"
      done
    done
    ;;
  apt)
    pool="${repo}/apt/pool/main"
    mkdir -p "${pool}"
    cp "${packages}"/*.deb "${pool}/"
    cd "${repo}/apt"
    for arch in amd64 arm64; do
      dir="dists/stable/main/binary-${arch}"
      mkdir -p "${dir}"
      apt-ftparchive --arch "${arch}" packages pool > "${dir}/Packages"
      gzip -9 --keep --force "${dir}/Packages"
    done
    apt-ftparchive \
      -o APT::FTPArchive::Release::Origin=Snitchhiker \
      -o APT::FTPArchive::Release::Label=Snitchhiker \
      -o APT::FTPArchive::Release::Suite=stable \
      -o APT::FTPArchive::Release::Codename=stable \
      -o "APT::FTPArchive::Release::Architectures=amd64 arm64" \
      -o APT::FTPArchive::Release::Components=main \
      release dists/stable > dists/stable/Release
    sign clearsign "${repo}/apt/dists/stable/Release"
    sign armor "${repo}/apt/dists/stable/Release"
    ;;
  rpm)
    for package in "${packages}"/*.rpm; do
      arch=$(basename "${package}" .rpm | sed -E 's/.*-(x86_64|aarch64)$/\1/')
      mkdir -p "${repo}/rpm/${arch}"
      cp "${package}" "${repo}/rpm/${arch}/"
    done
    for dir in "${repo}"/rpm/*/; do
      [[ -z "${key}" ]] || rpmsign --define "_gpg_name ${key}" --addsign "${dir}"*.rpm > /dev/null
      createrepo_c --quiet "${dir}"
      sign asc "${dir}repodata/repomd.xml"
    done
    ;;
  *)
    echo "unknown format ${format} (arch, apt or rpm)" >&2
    exit 2
    ;;
esac

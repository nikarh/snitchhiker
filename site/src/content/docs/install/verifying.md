---
title: Verifying downloads
description: Checking release files against their signed checksums, and what each release file is.
sidebar:
  order: 2
---

Every release (and the `latest` pre-release built from `main`) has `SHA256SUMS`, the checksums of all its files, and `SHA256SUMS.asc`, their detached GPG signature. The signing key is "snitchhiker releases", fingerprint `6CFD4BB8304387DB6245A35F87F91E1FCC9299C5` (ed25519, valid until 2029-11-14), published in the repository as [`docs/signing-key.asc`](https://github.com/nikarh/snitchhiker/blob/main/docs/signing-key.asc).

```bash
curl -fsSLO https://github.com/nikarh/snitchhiker/releases/latest/download/SHA256SUMS
curl -fsSLO https://github.com/nikarh/snitchhiker/releases/latest/download/SHA256SUMS.asc
curl -fsSL https://raw.githubusercontent.com/nikarh/snitchhiker/main/docs/signing-key.asc | gpg --import
gpg --verify SHA256SUMS.asc SHA256SUMS
sha256sum --check --ignore-missing SHA256SUMS
```

`gpg --verify` must report a good signature by the key with the fingerprint above; `sha256sum` then checks the files you downloaded into the same directory.

Each file also has a signed attestation of where it was built (GitHub's Sigstore identity of the Publish workflow of this repository), and each binary one of its SBOM, the crates it is built from. With the [GitHub CLI](https://cli.github.com/):

```bash
gh attestation verify snitchhikerd-x86_64-linux-gnu -R nikarh/snitchhiker
gh attestation verify snitchhikerd-x86_64-linux-gnu -R nikarh/snitchhiker --predicate-type https://spdx.dev/Document/v2.3
gh attestation verify oci://ghcr.io/nikarh/snitchhiker-relay:latest -R nikarh/snitchhiker
```

The binaries carry the list of their crates too ([cargo-auditable](https://github.com/rust-secure-code/cargo-auditable)), so `cargo audit bin` and other scanners read it from the binary itself.

## Building the same binaries

The Linux binaries are reproducible: `scripts/build-reproducible.sh` builds those of the commit you check out, in a pinned image with Docker or Podman, and gives the same bytes as the release files. [How to do it](https://github.com/nikarh/snitchhiker/blob/main/docs/releasing.md#reproducing-a-build) is in the repository. Every release is checked that way, on a second machine.

## Release files

Asset names never change, so `https://github.com/nikarh/snitchhiker/releases/latest/download/<name>` always points at the newest file:

| Asset | Contents |
| --- | --- |
| `snitchhiker_{amd64,arm64}.deb` | The Debian and Ubuntu package |
| `snitchhiker-{x86_64,aarch64}.pkg.tar.zst` | The Arch Linux package |
| `snitchhiker-{x86_64,aarch64}.rpm` | The Fedora package |
| `snitchhiker-ui_{amd64,arm64}.deb`, `snitchhiker-ui-{x86_64,aarch64}.pkg.tar.zst`, `snitchhiker-ui-{x86_64,aarch64}.rpm` | The desktop app's packages |
| `snitchhikerd-{x86_64,aarch64}-linux-gnu` | The daemon alone (also the command line, when run as `snitchhiker`) |
| `snitchhiker-ui-{x86_64,aarch64}-linux-gnu` | The desktop app alone: it has to be installed setgid and registered, as its package does |
| `snitchhiker-remote_{amd64,arm64}.deb`, `snitchhiker-remote-{x86_64,aarch64}.pkg.tar.zst`, `snitchhiker-remote-{x86_64,aarch64}.rpm`, `snitchhiker-remote-{x86_64,aarch64}-linux-gnu` | [Remote access](/guides/remote/#turning-it-on): for nodes that devices reach, and beside the desktop app to reach other nodes |
| `snitchhiker-relay_{amd64,arm64}.deb`, `snitchhiker-relay-{x86_64,aarch64}.pkg.tar.zst`, `snitchhiker-relay-{x86_64,aarch64}.rpm`, `snitchhiker-relay-{x86_64,aarch64}-linux-gnu` | [The relay](/install/relay/) |
| `snitchhiker-android-foss.apk`, `snitchhiker-android-play.apk` | [The Android app](/install/android/) |
| `<binary>.spdx.json` | The SBOM (SPDX) of each of the binaries above: the crates it is built from |
| `SHA256SUMS`, `SHA256SUMS.asc` | Checksums of all of the above and their detached GPG signature |

Builds of `main` are published as the `latest` pre-release, with the same files. Their version ends in `-dev.<number of commits>+<commit>`, so a later build has a higher number.

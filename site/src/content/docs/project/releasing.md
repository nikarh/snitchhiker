---
title: Releasing
description: How a release is made, what Publish builds, the rolling latest pre-release, and the signing key.
sidebar:
  order: 3
---

1. Run the **Create a release PR** workflow (Actions → Create a release PR → patch, minor or major). It bumps the workspace version in `Cargo.toml` (every crate inherits it), regenerates `CHANGELOG.md` with git-cliff from the conventional commits, and opens a pull request titled `Release vX.Y.Z` with the release notes as its body, whose checks it starts itself.
2. Review and merge it. The **Release** workflow tags the merge commit, creates the GitHub release with the notes, and starts Publish and Docs.
3. The **Publish** workflow publishes only a tag whose commit is on `main`. It builds the binaries for x86_64 and aarch64, [reproducibly](/install/verifying/#building-the-same-binaries), on the oldest supported Ubuntu (so they run with glibc 2.35 or newer), with the list of their crates embedded ([cargo-auditable](https://github.com/rust-secure-code/cargo-auditable)) and an SBOM next to each, packages them, builds and signs the Android app, writes `SHA256SUMS` and its GPG signature, and uploads everything to the release ([Release files](/install/verifying/#release-files)). It pushes the relay's image, built with BuildKit's SBOM and provenance, attests the provenance of every file and the image and the SBOMs of the binaries and the image, and publishes the signed apt, pacman and dnf repositories ([Linux packages](/install/linux/)).
4. The **Docs** workflow publishes that version's documentation.

Every push to `main` also updates the `latest` pre-release: the tag moves to the new commit, the notes list the unreleased changes, and Publish uploads the same files, signed the same way, with the version marked as a build of main (`0.1.1-dev.205+abc1234`: the number of commits on `main`, then the commit). The pre-release is never marked as GitHub's latest release, so `releases/latest` keeps pointing at the newest `vX.Y.Z`.

Each job of Publish holds one credential at most: the builds (cargo, Gradle, nfpm, syft, the distributions' tools) run with a read-only token and no secrets; the attestations, the image push, the app's signature, the GPG signatures and the uploads each run in a job of their own, with only the runner's tools, on the files the builds hand over.

Only feat, fix, perf and docs commits reach the changelog.

## Signing

Releases are signed with "snitchhiker releases", fingerprint `6CFD4BB8304387DB6245A35F87F91E1FCC9299C5` (ed25519, valid until 2029-11-14). The public key is [`docs/signing-key.asc`](https://github.com/nikarh/snitchhiker/blob/main/docs/signing-key.asc); [Verifying downloads](/install/verifying/) shows how to check a release with it.

The workflows use their own `GITHUB_TOKEN`. The signing keys (GPG and the Android app's) are secrets of the `release` environment, which only `main` and `v*` tags can use. [`docs/releasing.md`](https://github.com/nikarh/snitchhiker/blob/main/docs/releasing.md) in the repository has the maintainer's setup.

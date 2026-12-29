When adding dependencies to the project don't edit files - use package managers to always get the latest version.
Commit your changes. Use conventional commits. Split logical changes to individual commits.
Before committing run fmt, clippy and tests (`mise run ci`).

Commit messages, pull requests, code, tests and docs describe bugs and their fixes, in general terms: what goes
wrong, under which conditions, and what changed. Never frame them around a particular deployment, server, run or
data set ("on my server", "from these logs"), and don't carry over its details: its names of hosts, containers and
networks, addresses, domains, or what runs where.

The design, the milestones and their tasks are in `docs/plan.md`. Check off tasks there as they land.

## Nothing privileged on the host

Never run anything that needs privileges or changes the system on the machine you work on, and never in containers
on it: no `sudo`, `nft`, `bpftool`, `ip netns`, `docker`/`podman`, no `snitchhikerd` run, no package or setgid
install. All of that happens only in the disposable QEMU/KVM VMs of `e2e/` (`mise run vm:*`, `mise run e2e`), which
reach the host only through user-mode networking. Host-side tests (`cargo test`) are pure computation and run as an
unprivileged user.

## Licensing

Everything is `MIT OR Apache-2.0`; the eBPF programs in `crates/ebpf/` are `GPL-2.0-only OR MIT`. Therefore:

- Never copy or translate OpenSnitch code (GPL-3.0). Its documented behaviour and file formats may be used.
- Never link a GPL library into a shipped binary (libnftables is GPL-2.0-only: nf_tables is managed through our own
  netlink code). `deny.toml` allows permissive licenses only; don't widen it to a copyleft license.

## Performance rules

See "Performance and data efficiency" in `docs/plan.md`. In short: no heap allocation on the packet path after
warm-up; every SQL statement goes through the statement registry and must be an index seek (the query-plan test
enforces it); never read nftables objects that aren't ours; no polling loops. The one exception to "no sorting" is
grouping what an index range of rollups yields (statements named `explore.*`, listed in `GROUPS_IN_RANGE`): its
cost is the variety of the traffic in that range, not the size of the history. `mise run perf` checks the Explorer
over a million events.

## Unsafe code

`unsafe_code` is denied workspace-wide. Where it is unavoidable, allow it on the smallest item with
`#[expect(unsafe_code, reason = "...")]` and a `// SAFETY:` comment, and list the place here:

- `crates/ui/src/activation.rs`, `submit`: a window is raised with an activation token from outside the app over GPUI's
  own Wayland connection, as GPUI has no call that takes one. Temporary: see "Dependencies".

## Dependencies

- `site/package.json` `overrides` force fixed versions of vulnerable transitive dependencies whose dependents
  haven't caught up yet (css-select and css-what under svgo). Drop an override once the dependent requires a fixed
  version itself.
- `crates/ui`'s `wayland-client`, `wayland-protocols` and `raw-window-handle` are only there for `submit` in
  `crates/ui/src/activation.rs`, and in the major versions GPUI uses. Drop them, and the unsafe code there, once GPUI has a
  release with `Window::activate_window_with_token` (https://github.com/zed-industries/gpui/pull/899).
- The tools of the release build are pinned by hand in `build/Dockerfile`, not in `mise.toml`: neither mise nor Dependabot
  updates them. These change together:
  - `CARGO_AUDITABLE_VERSION` or `RUSTUP_VERSION`, and the tool's two `sha256` (x86_64 and aarch64). Take them from the
    digests of cargo-auditable's GitHub release, and from `rustup-init.sha256` beside each `rustup-init`.
  - The date in the CA bundle's URL, and its checksum.
  - `SNAPSHOT` (the date of the Ubuntu packages), and the digest of the base image.
  - The system libraries a crate needs to build: in `build/Dockerfile`, and in the `apt-get install` lists of
    `.github/workflows/ci.yml`.

  The version of Rust is only in `rust-toolchain.toml`; the image reads it from there. Afterwards the **Reproducible
  build** workflow has to pass (it runs on pull requests that touch these files).

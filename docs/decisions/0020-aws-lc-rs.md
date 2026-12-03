# 0020. Cryptography through aws-lc-rs, for post-quantum key exchange

Status: accepted (replaces the plan's choice of `ring`, §8.1)

## Context

The plan chose `ring` as rustls's crypto provider, for iroh's TLS and the HTTPS of the daemon and the relay, and for
the primitives used directly (the webhook's HMAC, pairing codes' ChaCha20-Poly1305, Web Push encryption, the FCM
token's RS256): `aws-lc-rs` builds AWS-LC, a C library, which made builds slower.

`ring` has no post-quantum key exchange, and rustls deprecated its `ring` provider for it. The `aws-lc-rs` provider
prefers X25519MLKEM768, a hybrid of X25519 and ML-KEM: a connection recorded today can't be read later with a quantum
computer. AWS-LC builds with the C compiler alone (no cmake, no bindgen) on the targets we build for, Android's
included.

## Decision

- rustls, iroh and noq use the `aws-lc-rs` provider; the daemon and the relay install it as the process's default.
- The primitives used directly come from `aws-lc-rs` too, which keeps `ring`'s API.

## Consequences

- iroh's QUIC (nodes, devices, the push gateway), the relay's HTTPS and the daemon's alert webhook negotiate
  X25519MLKEM768 with peers that offer it, and X25519 with those that don't.
- Builds compile AWS-LC's C sources, which makes a clean build slower. The static (musl) relay's build passes the
  kernel's headers to `musl-gcc`, which searches musl's alone.
- `ring` is still built into the relay: iroh's relay server (the `server` feature of `iroh-relay`) and its ACME client
  (`tokio-rustls-acme`, `rcgen`) turn on their `ring` features. The relay's HTTPS, its ACME client's connections
  included, is given the `aws-lc-rs` provider; what ACME signs (the account's requests, the challenge certificates)
  is left to `ring`. The desktop app's toolkit depends on it too, for an HTTP client it uses only on the web. The
  daemon, `snitchhiker-remote` and the Android core don't depend on it.

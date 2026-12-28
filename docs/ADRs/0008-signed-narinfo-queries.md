# ADR 0008 — Signed binary cache queries

## Context

A substitution planner needs to discover references before it can download
a closure. One slow path should not delay unrelated answers. A network error
must also remain distinguishable from a cache miss.

## Decision

Reuse one `NarInfoClient` on a Tokio runtime. Hyper pools connections and
negotiates HTTP/2 over TLS, with HTTP/1.1 support for other caches. Rustls
uses WebPKI roots and the same ring backend as Ed25519 verification to avoid
building two crypto libraries.

`lookup_many` and `lookup_closure` return streams in completion order. They
bound active futures and deduplicate full store paths. The latter follows
only verified references, including cycles. A shared semaphore bounds network
requests across streams. Each path tries substituters in configured order
with a TCP connect timeout and a deadline covering the whole request.

The client-local LRU keys entries by substituter and full path. Verified
records and HTTP 404/410 responses have independent TTLs. Other failures
allow fallback and remain retryable. If no cache returns a verified record,
a failure at any cache makes the result an error.

## Trust boundary

The [Nix fingerprint](https://github.com/NixOS/nix/blob/master/src/libstore/path-info.cc)
authenticates the store path, NAR hash, NAR size and sorted reference set.
Require a trusted Ed25519 signature even for content-addressed paths.
The default key comes from the [Nix configuration manual](https://nix.dev/manual/nix/stable/command-ref/conf-file.html#conf-trusted-public-keys).
Limit responses to 1 MiB and 64 signatures. A future downloader must validate
the unsigned URL, then check the uncompressed NAR against its signed hash
and size before import.

## Verification

The normal suite uses a signed cache.nixos.org record and local HTTP servers.
Run `forge test -p nix-rs-store live_nixos_http2 -- --ignored` with network
access to check ALPN and traverse the signed Bash closure on the public cache.

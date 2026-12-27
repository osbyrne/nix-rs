# ADR 0001: Strangler Fig Migration & Bit-for-Bit `.drv` Equivalence

- **Status:** Accepted
- **Date:** 2026-12-27

## Context

Rewriting Nix from scratch in one shot takes years before the replacement becomes usable. At the same time, Nix's performance depends critically on binary cache hits from `cache.nixos.org`, which keys every store path by a cryptographic hash of its derivation (`.drv`) inputs.

## Decision

1. **Strangler Fig Architecture:** `nix-rs` starts as a Day-1 usable wrapper around a pinned bootstrap `nix` binary. Each subsystem (`hash`, `nar`, `fetcher`, `store`, `eval`, `build`) transitions independently through `Passthrough -> ShadowVerify -> Native`.
2. **Hard Invariant:** Every native subsystem that computes store paths, NAR hashes, or `.drv` files must match upstream Nix byte-for-byte.
3. **Pragmatic Compatibility:** We will not chase 100% legacy Nix 1.x CLI or obscure edge-case compatibility at the cost of core performance; any intentional divergence is explicitly documented in `docs/BREAKING_CHANGES.md`.

## Consequences

- `nix-rs` is usable immediately and every PR can be verified differentially against upstream Nix.
- Benchmarks compare every version cleanly against the exact same pinned bootstrap Nix on `air`.

# Changelog

All notable changes to `nix-rs` are documented in this file.
Breaking API or CLI changes are also tracked in [docs/BREAKING_CHANGES.md](docs/BREAKING_CHANGES.md).

## [Unreleased]

### Added
- Version 7 flake lock validation, resolved input graphs and duplicate nixpkgs hints in `nix-rs-fetcher`.
- Opt-in native and shadow verification modes for `flake metadata --json` on locked local path and Git flakes. See the [compatibility matrix](docs/COMPAT_MATRIX.md).
- `LazyTree` in `nix-rs-fetcher` tracks evaluation requests and streams selected files or subtrees into a local Nix binary cache on demand.
- Parallel source discovery and streaming SHA-256 NAR hashing in `nix-rs-fetcher` for literal paths, Git working trees and directories with nested `.gitignore` rules.
- Byte-preserving derivation ATerm parsing and canonical serialization, including dynamic inputs, plus recursive modulo hashing in `nix-rs-core`.
- Native `derivation show` with Nix 2.35 version 4 JSON, recursive traversal, stdin and pretty printing.
- Native Nix32 encoding and decoding, SHA-256 and SHA-512 digests with SRI, Nix32 and hex formatting, and validated text and fixed-output store paths in `nix-rs-core`.
- Streaming NAR encoder and validating event decoder, streaming SHA-2 sinks, and byte-for-byte shadow verification with CPU and peak RSS telemetry.

### Changed
- `derivation show` now reads local `.drv` files by default. See the [migration notes](docs/BREAKING_CHANGES.md) for flake, expression and store-backed workflows.
- The `hash` and `nar` subsystems now default to Native for `hash file`, `hash path`, `nar pack` and its `dump-path` alias. Native hashing supports SHA-256 and SHA-512. See the [migration notes](docs/BREAKING_CHANGES.md) for other algorithms and options.

## [0.0.1] - 2026-12-27
### Added
- Initial Rust Cargo workspace (`nix-rs-core`, `nix-rs-fetcher`, `nix-rs-store`, `nix-rs-eval`, `nix-rs-build`, `nix-rs-cli`).
- Day-1 drop-in Nix CLI wrapper with bootstrap `nix` discovery, `internal status` introspection, telemetry logging (`NIX_RS_TELEMETRY=1`), and Strangler Fig routing (`Passthrough`, `ShadowVerify`, `Native`).
- Immutable differential oracle (`oracle/differential.py`) and reproducible benchmark harness (`bench/run_bench.py`).
- Nix flake with `github:0xtlt/forge` integration and phased AI roadmap (`PLAN.md`, `tasks/roadmap.json`).

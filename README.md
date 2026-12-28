# nix-rs

A high-performance, mostly drop-in Rust rewrite of Nix, built incrementally via the **Strangler Fig** pattern and compiled with [Forge](https://github.com/0xtlt/forge) (zero LLVM).

## Goals

- **Usable from Day 1:** Starts as a thin CLI wrapper around a pinned bootstrap `nix`, with built-in telemetry and a `ShadowVerify` differential mode that validates each newly rewritten native subsystem against upstream Nix before cutover.
- **Bit-for-bit `.drv` compatibility:** Supported packages must produce identical derivation hashes and store paths so `cache.nixos.org` hits remain 100% intact.
- **Massive gains in speed, RAM, disk, and CPU:** Eliminates the single-threaded AST interpreter, Boehm conservative GC, whole-tree flake copying, SQLite lock contention, and coarse-grained NAR bottlenecks.
- **Reproducible benchmarks across versions:** Every release records wall time, CPU time, peak RSS, and disk metrics in `bench/HISTORY.md` and `bench/results/`.
- **Documented API evolution:** Breaking CLI or internal API changes are allowed across versions, provided they are recorded in [docs/BREAKING_CHANGES.md](docs/BREAKING_CHANGES.md) and [CHANGELOG.md](CHANGELOG.md).

## Quick Start

```bash
# Build with Forge (preferred; falls back to cargo if forge is not installed)
forge build --release
# Or: cargo build --release

# Inspect subsystem status
./target/release/nix-rs internal status

# Use as a drop-in Nix wrapper
./target/release/nix-rs eval --expr '1 + 2'

# Hash files and pack archives locally
./target/release/nix-rs hash file --type sha512 ./Cargo.toml
./target/release/nix-rs hash path ./crates
./target/release/nix-rs nar pack ./crates > crates.nar

# Compare the native byte stream and exit code with upstream Nix
NIX_RS_SHADOW=hash,nar ./target/release/nix-rs hash path ./crates

# Inspect a local derivation and its inputs
drv=$(nix-instantiate crates/nix-rs-core/tests/drvs/graph.nix)
./target/release/nix-rs derivation show --recursive --pretty "$drv"
```

See the [CLI compatibility matrix](docs/COMPAT_MATRIX.md) for supported hash formats and dispatch modes.

## Architecture

| Crate | Responsibility | Target Phase |
| --- | --- | --- |
| `nix-rs-cli` | CLI router, bootstrap passthrough, shadow verifier, telemetry | Phase 0 |
| `nix-rs-core` | Store paths, nixbase32, SHA-256/512/BLAKE3, NAR codec, `.drv` ATerm | Phase 0 / 1 |
| `nix-rs-fetcher` | Git/path source ingestion, Lazy Trees (on-demand file hashing) | Phase 1 |
| `nix-rs-store` | Pipelined `.narinfo` substituter, parallel NAR unpack, lock-free/WAL store DB, chunked CAS | Phase 2 / 4 |
| `nix-rs-eval` | Lexer, parser, bytecode compiler, VM, non-Boehm memory model, parallel thunk scheduler | Phase 3 |
| `nix-rs-build` | Derivation scheduler, Linux/Darwin sandbox, CA derivations | Phase 5 |

## Verification & Benchmarks

```bash
python3 oracle/differential.py --nix-rs ./target/release/nix-rs
python3 bench/run_bench.py --nix-rs ./target/release/nix-rs --label v0.0.1
python3 bench/compat_bench.py --nix-rs ./target/release/nix-rs
```

See [PLAN.md](PLAN.md) for the complete multi-phase roadmap and [AGENTS.md](AGENTS.md) for autonomous contributor rules.

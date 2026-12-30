# nix-rs

<img src="docs/logo.png" alt="nix-rs logo" width="240" />

[Compatibility Matrix](docs/COMPAT_MATRIX.md) · [Unsafe Audit](docs/UNSAFE_AUDIT.md)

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

## Standalone operation

Set `NIX_RS_NO_BOOTSTRAP=1` to use native commands exclusively. This setting
overrides `NIX_RS_SHADOW` and prevents bootstrap discovery, including status
probes. Unsupported commands fail locally. SSH copy requires `nix-rs` on
the remote host. User-selected programs, builders and fetch tools still
need their own dependencies.

Start the foreground service for a local store in one terminal.

```bash
export NIX_RS_NO_BOOTSTRAP=1
nix-rs daemon --store "$HOME/.cache/nix-rs/local-store" --socket "$HOME/.cache/nix-rs/run/socket"
```

In a second terminal, build into that store and query it through the service.

```bash
export NIX_RS_NO_BOOTSTRAP=1
export NIX_RS_DAEMON_SOCKET="$HOME/.cache/nix-rs/run/socket"
nix-rs build --store "$HOME/.cache/nix-rs/local-store" --print-out-paths .#example
nix-rs path-info --store daemon --all --json
```

Replace `.#example` with a package from your flake. The socket defaults to
`$NIX_STATE_DIR/nix-rs-daemon/socket`, with `/nix/var/nix` as the default
state directory. `NIX_RS_DAEMON_SOCKET` overrides the socket and selects it
for implicit `path-info` queries. Use `--store local` for direct access.
`copy` accepts `daemon` or `unix:///absolute/socket` as a source or destination.

For multiple users, run the daemon with a dedicated service group and a
daemon-owned socket directory accessible to that group (mode 0750). The
socket has mode 0660. The service is read-only by default. On Linux,
`--write` enables imports from the daemon UID only. Use a dedicated store for
writable service. Builds and GC run locally. See [ADR 0022](docs/ADRs/0022-standalone-store-daemon.md)
for protocol and access limits.

## Architecture

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/architecture-dark.svg" />
  <source media="(prefers-color-scheme: light)" srcset="docs/architecture-light.svg" />
  <img src="docs/architecture-light.svg" alt="nix-rs architecture diagram" />
</picture>

*Source: [docs/architecture.mmd](docs/architecture.mmd) — rendered with [Pele](https://pele.run) (`cd web && bun run render:diagram`).*

| Crate | Responsibility | Target Phase |
| --- | --- | --- |
| `nix-rs-cli` | CLI router, bootstrap passthrough, shadow verifier, telemetry | Phase 0 |
| `nix-rs-core` | Store paths, nixbase32, SHA-256/512/BLAKE3, NAR codec, `.drv` ATerm | Phase 0 / 1 |
| `nix-rs-fetcher` | Git/path source ingestion, Lazy Trees (on-demand file hashing) | Phase 1 |
| `nix-rs-store` | Pipelined `.narinfo` substituter, parallel NAR unpack, lock-free/WAL store DB, chunked CAS | Phase 2 / 4 |
| `nix-rs-eval` | Lexer, parser, bytecode compiler, VM, non-Boehm memory model, parallel thunk scheduler | Phase 3 |
| `nix-rs-build` | Derivation scheduler, Linux/Darwin sandbox, CA derivations | Phase 5 |

## Verification & Benchmarks

After `forge build`, run `scripts/verify-standalone.sh` in a trusted checkout
to build stage 2 offline using the host compiler and caches in an unsandboxed
derivation. Run `python3 scripts/verify-no-nix-linux.py` on Linux with
unprivileged user namespaces, `unshare`, `mount`, `ldd` and `chroot` to test
in a minimal filesystem without upstream Nix.

```bash
python3 oracle/differential.py --nix-rs ./target/release/nix-rs
python3 bench/run_bench.py --nix-rs ./target/release/nix-rs --label v0.0.1
python3 bench/compat_bench.py --nix-rs ./target/release/nix-rs
```

See [PLAN.md](PLAN.md) for the complete multi-phase roadmap and [AGENTS.md](AGENTS.md) for autonomous contributor rules.

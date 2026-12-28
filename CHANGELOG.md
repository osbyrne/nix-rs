# Changelog

All notable changes to `nix-rs` are documented in this file.
Breaking API or CLI changes are also tracked in [docs/BREAKING_CHANGES.md](docs/BREAKING_CHANGES.md).

## [Unreleased]

### Added
- Native explicit flake evaluation (`eval .#attr`), v7 input graphs, lazy GitHub, Git and path fetching, and opt-in native or shadow `flake show` and evaluation-only `flake check`. Native execution leaves lock files unchanged. See [migration notes](docs/BREAKING_CHANGES.md) and [ADR 0017](docs/ADRs/0017-flake-evaluation.md).
- Native file `import`, `scopedImport`, `<searchPath>` / `NIX_PATH` / `-I` lookup (including `flake:` registry path resolution), `builtins.findFile`, `EvalConfig` / `evaluate_with_config` / `evaluate_file`, lexicographical lazy list ordering (`<`/`<=`/`>`/`>=`), and the complete `nixpkgs/lib` builtins tail in `nix-rs-eval` (`match`, `split`, `replaceStrings`, `stringLength`, `substring`, `fromTOML`, `parseDrvName`, `compareVersions`, `splitVersion`, `tryEval`, `trace`, `warn`, `addErrorContext`, `elem`, `concatMap`, `all`, `any`, `partition`, `sort`, `mapAttrs`, `intersectAttrs`, `catAttrs`, `groupBy`, `zipAttrsWith`, `functionArgs`, `genericClosure`, `add`, `sub`, `mul`, `div`, `lessThan`, `bitAnd`, `bitOr`, `bitXor`, `ceil`, `floor`, `getEnv`, `readFileType`, `unsafeGetAttrPos`, `convertHash`, `storePath`, `toXML`, `nixVersion`, `langVersion`, `nixPath`, and impure `currentSystem`), evaluating real `nixpkgs/lib` (including `nixpkgs/lib/tests/misc.nix`) natively with zero new `unsafe` blocks.
- Complete workspace `unsafe` code audit in [docs/UNSAFE_AUDIT.md](docs/UNSAFE_AUDIT.md), enforcing `#![forbid(unsafe_code)]` across `nix-rs-core`, `nix-rs-fetcher`, `nix-rs-cli`, `nix-rs-store` (library), and all pure modules of `nix-rs-eval` and `nix-rs-build`, eliminating 20 unnecessary `unsafe` sites via safe `rustix` wrappers and `ShardedArena::push_cyclic`/`push_n_cyclic`, isolating POSIX `getrusage(2)` into `nix_rs_build::rusage`, and adding `// SAFETY:` comments to every remaining `unsafe` site.
- Parallel derivation DAG build scheduler (`BuildDag`, `BuildScheduler`) and zero-allocation post-fork Linux namespace sandbox (`CLONE_NEWUSER | CLONE_NEWNS | CLONE_NEWPID | CLONE_NEWNET | CLONE_NEWUTS | CLONE_NEWIPC` with `pivot_root`, read-only bind-mounted store closures, loopback-only networking, `passAsFile` / `__structuredAttrs`, wall-clock and silence timeouts, fail-fast cancellation, `--keep-going`, reference scanning, fixed-output hash verification, canonicalization, atomic `renameat2` publication, and Nix-compatible SQLite registration) in `nix-rs-build`, plus opt-in `NIX_RS_NATIVE=build` / `NIX_RS_SHADOW=build` routing for local `.drv` builds in `nix-rs-cli`. See [ADR 0016](docs/ADRs/0016-derivation-dag-scheduler-and-linux-sandbox.md).
- Content-addressed chunk store (`nix_rs_store::cas`) using pure-Rust FastCDC 2020 chunking and BLAKE3 Merkle directory/file/root trees, with exact canonical NAR ingestion and reconstruction, atomic `/nix/store` materialization bridge, optional per-chunk zstd compression, and Merkle delta synchronization (`ChunkSource` / `ChunkStore::sync_from`). See [ADR 0015](docs/ADRs/0015-content-addressed-chunk-store.md).
- Parallel thunk evaluation in `nix-rs-eval` using sharded lock-free segmented arenas, atomic thunk state transitions (`Unevaluated -> Pending -> Awaited -> Evaluated/Failed`), cross-thread cycle detection, a lazy range-bisecting work-stealing thread pool, `builtins.parallel`, `builtins.deepSeq`, `EvalOptions` / `evaluate_with_options`, and automatic parallel evaluation of large attribute sets, derivation lists, `listToAttrs`, and `filter` (configurable via `NIX_RS_EVAL_THREADS`). See [ADR 0014](docs/ADRs/0014-parallel-thunk-evaluation.md).
- Core Nix `builtins` suite (`attrNames`, `listToAttrs`, `map`, `genList`, `foldl'`, `filter`, `toJSON`, `fromJSON`, `hashString`, `hashFile`, `readFile`, `readDir`, `pathExists`, `placeholder`, `derivationStrict`, `derivation`, `toFile`, `getContext`, `hasContext`, `unsafeDiscardStringContext`, `appendContext`, and type/path/attr helpers), string contexts, path values, and bit-for-bit native derivation instantiation in `nix-rs-eval`. See [ADR 0013](docs/ADRs/0013-builtins-string-contexts-and-derivations.md).
- Pure-Rust streaming MD5 and SHA-1 digests, `Hash::parse_nix` (SRI, `algo:digest`, hex, Nix32, base64), and `placeholder` in `nix-rs-core`.
- A heap-backed Nix VM with lazy, memoized thunks and cycle detection. See [ADR 0012](docs/ADRs/0012-lazy-stack-vm.md).
- Native Nix bytecode compiler and disassembler in `nix-rs-eval`, with lazy bindings, closure captures, dynamic scopes and source maps. See [ADR 0011](docs/ADRs/0011-eval-bytecode.md).
- Native Nix lexer and arena-backed expression parser in `nix-rs-eval`, with byte spans, source diagnostics and lazy string decoding. See [ADR 0010](docs/ADRs/0010-nix-syntax.md).
- Verified, streaming zstd and xz NAR imports in `nix-rs-store` with concurrent file writes, optional hardlinks or reflinks, and atomic publication. See [ADR 0009](docs/ADRs/0009-streaming-nar-import.md).
- Async HTTP/2 binary cache lookups in `nix-rs-store` with Ed25519 verification, streaming closure traversal, ordered substituter fallback, configurable timeouts and a bounded in-memory cache for hits and misses.
- Lock-contention-free, read-only WAL-friendly SQLite store database reader (`LocalStoreReader`) in `nix-rs-store` with `busy_timeout`, exponential backoff retry on `SQLITE_BUSY`/`SQLITE_LOCKED`, recursive closure queries, topological sorting, and closure-size computation.
- Native `nix-rs path-info` supporting `--json`, `--json-format 1|2|3`, `--pretty`/`--no-pretty`, `-r`/`--recursive`, `-s`/`--size`, `-S`/`--closure-size`, `-h`/`--human-readable`, `--sigs`, `--all`, `--stdin`, symlink resolution, and local `--store` roots.
- Version 7 flake lock validation, resolved input graphs and duplicate nixpkgs hints in `nix-rs-fetcher`.
- Opt-in native and shadow verification modes for `flake metadata --json` on locked local path and Git flakes. See the [compatibility matrix](docs/COMPAT_MATRIX.md).
- `LazyTree` in `nix-rs-fetcher` tracks evaluation requests and streams selected files or subtrees into a local Nix binary cache on demand.
- Parallel source discovery and streaming SHA-256 NAR hashing in `nix-rs-fetcher` for literal paths, Git working trees and directories with nested `.gitignore` rules.
- Byte-preserving derivation ATerm parsing and canonical serialization, including dynamic inputs, plus recursive modulo hashing in `nix-rs-core`.
- Native `derivation show` with Nix 2.35 version 4 JSON, recursive traversal, stdin and pretty printing.
- Native Nix32 encoding and decoding, SHA-256 and SHA-512 digests with SRI, Nix32 and hex formatting, and validated text and fixed-output store paths in `nix-rs-core`.
- Streaming NAR encoder and validating event decoder, streaming SHA-2 sinks, and byte-for-byte shadow verification with CPU and peak RSS telemetry.

### Changed
- `nix-rs eval` now runs `--impure`, `-I`/`--include`, and `--file`/`-f` evaluations natively by default (matching upstream `nix eval` pure/impure semantics for `currentSystem`, `nixPath`, `getEnv`, and `<searchPath>`). Flake installables (`nixpkgs#hello`, `.#attr`) and `search` remain `Passthrough`. See the [migration notes](docs/BREAKING_CHANGES.md) and [supported expressions](docs/COMPAT_MATRIX.md#expression-evaluation).
- `builtins.isFunction` now returns `false` for attribute sets with `__functor`, matching upstream Nix semantics.
- The `eval` subsystem now defaults to `Native` for pure `eval --expr` evaluations (including derivations) after passing 100% of the differential oracle. File/flake installables, `--impure`, and `search` remain `Passthrough`. See the [migration notes](docs/BREAKING_CHANGES.md) and [supported expressions](docs/COMPAT_MATRIX.md#expression-evaluation).
- `nix_rs_core::Hash` and `HashAlgorithm` added `Md5` and `Sha1` variants. See the [migration notes](docs/BREAKING_CHANGES.md).
- `eval --expr` now honors `NIX_RS_SHADOW=eval` and `NIX_RS_NATIVE=eval`. Default dispatch remains passthrough. See [supported expressions](docs/COMPAT_MATRIX.md#expression-evaluation).
- Rust literals for `bytecode::Program` now require `lambda_names` for named function output. See the [migration notes](docs/BREAKING_CHANGES.md).
- The `store` subsystem now defaults to Native for `path-info` after passing `ShadowVerify` against live upstream Nix store paths. Other `store` and `copy` operations remain Passthrough. See the [migration notes](docs/BREAKING_CHANGES.md) for flake installables and remote stores.
- `derivation show` now reads local `.drv` files by default. See the [migration notes](docs/BREAKING_CHANGES.md) for flake, expression and store-backed workflows.
- The `hash` and `nar` subsystems now default to Native for `hash file`, `hash path`, `nar pack` and its `dump-path` alias. Native hashing supports SHA-256 and SHA-512. See the [migration notes](docs/BREAKING_CHANGES.md) for other algorithms and options.

## [0.0.1] - 2026-12-27
### Added
- Initial Rust Cargo workspace (`nix-rs-core`, `nix-rs-fetcher`, `nix-rs-store`, `nix-rs-eval`, `nix-rs-build`, `nix-rs-cli`).
- Day-1 drop-in Nix CLI wrapper with bootstrap `nix` discovery, `internal status` introspection, telemetry logging (`NIX_RS_TELEMETRY=1`), and Strangler Fig routing (`Passthrough`, `ShadowVerify`, `Native`).
- Immutable differential oracle (`oracle/differential.py`) and reproducible benchmark harness (`bench/run_bench.py`).
- Nix flake with `github:0xtlt/forge` integration and phased AI roadmap (`PLAN.md`, `tasks/roadmap.json`).

# nix-rs Master Rewrite Plan

This document is the authoritative, AI-executable engineering plan for rewriting Nix in Rust via the **Strangler Fig** pattern.

## 1. Core Invariants (Non-Negotiable)

1. **Bit-for-bit `.drv` and store path equivalence:** Any package supported by `nix-rs` must produce the exact same `.drv` content, `.drv` hash, and output `/nix/store/<hash>-<name>` path as upstream Nix. Without this invariant, `cache.nixos.org` cache hits drop to 0%.
2. **Usable from Day 1:** Every commit on `main` must compile cleanly and pass all existing unit tests and the differential oracle against upstream Nix.
3. **Never brick the host:** `nix-rs` is always built using a pinned bootstrap Nix / Rust+Forge toolchain. Self-hosting (`stage1` builds `stage2`) is strictly a test verification stage, never the host's primary bootstrap binary.
4. **Immutable verification harness:** Autonomous agents must not weaken or modify `oracle/` or `bench/run_bench.py` without explicit human review.
5. **Forge-first compilation:** Use `forge build` and `forge test` (`github:0xtlt/forge`) as the primary compiler frontend/backend to minimize CPU and RAM load on the always-on NixOS host (`air`), while remaining 100% standard Cargo-compatible.
6. **Pragmatic 98% compatibility:** We explicitly allow dropping obscure Nix 1.x legacy flags, deprecated channel quirks, and esoteric bug-for-bug language edge cases if doing so unlocks major gains in speed, memory, disk, or CPU. Every intentional divergence must be documented in `docs/BREAKING_CHANGES.md` and tracked in `docs/COMPAT_MATRIX.md`.
7. **Zero C++ long-term target & minimal `unsafe`:** Long-term, `nix-rs` must run completely standalone with zero C++ `nix` dependency (`NIX_RS_NO_BOOTSTRAP=1`). Prefer safe Rust everywhere: enforce `#![forbid(unsafe_code)]` in pure-logic crates (`nix-rs-core`, `nix-rs-fetcher`, `nix-rs-cli`, and wherever feasible in `nix-rs-eval` / `nix-rs-store`). Any unavoidable OS syscall `unsafe` (e.g., Linux namespaces/seccomp in `nix-rs-build`) must be isolated in a small audited module with `// SAFETY:` comments and tracked in `docs/UNSAFE_AUDIT.md`.
8. **Reproducible speed AND compatibility benchmarks:** Every release tracks both performance (wall time, CPU, peak RSS, disk) and real-world compatibility (`compat_pct` across `nixpkgs/lib`, real `nixpkgs` `.drv` hashes, `direnv`, NixOS, and `nix-darwin`) in `bench/HISTORY.md` and `docs/COMPAT_MATRIX.md`.

---

## 2. Subsystem Dispatch Model (Strangler Fig)

Every CLI command passes through `nix-rs-cli`'s `Router`, which supports three execution modes per subsystem:

- `Passthrough`: Delegates cleanly to the pinned bootstrap `nix` binary (default for unimplemented subsystems).
- `ShadowVerify`: Runs the native Rust implementation AND bootstrap `nix`, compares outputs/hashes/exit codes, logs timing and RAM deltas, and fails loudly on mismatch.
- `Native`: Runs the native Rust implementation directly without invoking bootstrap `nix`.

A subsystem only flips its default from `Passthrough` to `Native` after passing `ShadowVerify` across the full differential oracle with zero regressions and demonstrable benchmark wins.

---

## 3. Phased Roadmap

### Phase 0: Day-1 Wrapper, Core Primitives, Oracle & Benchmarks (`v0.0.x`)
- **Goal:** Working drop-in CLI wrapper, telemetry, differential oracle, reproducible benchmark harness, and foundational Rust primitives (`nixbase32`, `StorePath`, NAR serialization/hashing).
- **Milestones:**
  - `P0-01`: Workspace scaffold, `nix-rs` wrapper, `internal status`, telemetry logging.
  - `P0-02`: `nixbase32` codec, SHA-256 / SHA-512 hashing, `StorePath` parser/validator, `makeStorePath` hash calculation verified against upstream `nix`.
  - `P0-03`: Native streaming NAR encoder/decoder + `nix-rs hash path` / `nix-rs hash file` / `nix-rs nar dump-path` in `ShadowVerify` and `Native` modes.
  - `P0-04`: `.drv` ATerm parser & canonical serializer in `nix-rs-core` (`nix-rs derivation show` native implementation, verified bit-for-bit against upstream `nix`).

### Phase 1: Fast Source Ingestion & Lazy Trees (`v0.1.x`)
- **Goal:** Eliminate whole-tree Git repository copying and slow source hashing on large repos.
- **Milestones:**
  - `P1-01`: Native `.gitignore`-aware Git tree walker and fast content hashing (using parallel directory traversal and streaming NAR hashing).
  - `P1-02`: Lazy Tree virtual filesystem layer (`LazyTree`) that tracks exact accessed subpaths and hashes/materializes only referenced files into the store.
  - `P1-03`: Native `flake.lock` parser, validator, and input graph deduplicator (`nix-rs flake metadata` native fast-path).
  - `P1-04`: Native tarball/Git fetcher cache with concurrent downloads and content-addressed dedup cache.

### Phase 2: High-Throughput Substituter & Store I/O (`v0.2.x`)
- **Goal:** Make binary cache queries, downloads, and NAR unpacking dramatically faster with lower disk/CPU overhead.
- **Milestones:**
  - `P2-01`: Native local store reader (SQLite WAL read-only pool + direct `/nix/store` path validation) implementing native `nix-rs path-info` and `nix-rs store verify`.
  - `P2-02`: Pipelined async HTTP/2 `.narinfo` batch fetcher with parallel negative/positive cache and graceful timeout handling across multiple substituters.
  - `P2-03`: Streaming parallel NAR decompression (zstd/xz) + concurrent file unpacker with hardlink/reflink deduplication support (`FICLONE` / APFS clonefile).
  - `P2-04`: Native `nix-rs copy` and substituter realization path for cache hits (bypassing upstream Nix entirely when all store paths are substitutable).

### Phase 3: High-Performance Parallel Evaluator (`v0.3.x`)
- **Goal:** Replace `libexpr` (single-threaded AST walker + Boehm GC) with a memory-efficient, multi-threaded Rust bytecode VM.
- **Milestones:**
  - `P3-01`: Complete Nix lexer and recursive-descent/Pratt parser producing a compact arena-allocated AST with rich diagnostics.
  - `P3-02`: Bytecode compiler (upvalues, lexical scopes, `with` resolution, attribute sets, string interpolation with string contexts).
  - `P3-03`: Stack-based VM with non-Boehm memory management (compact value representation, arena/cycle-safe GC or epoch collector, explicit heap stack to eliminate C++ stack overflows).
  - `P3-04`: Core `builtins` suite (`derivation`, `fetchTree`, `toJSON`, `fromJSON`, `readDir`, `hashString`, `hashFile`, `placeholder`, `storePath`, etc.) with exact string-context propagation.
  - `P3-05`: Parallel thunk evaluation using atomic thunk state transitions (`Unevaluated -> Pending -> Awaited -> Evaluated`) + `builtins.parallel` and parallel attribute traversal (`nix eval`, `nix flake show`, `nix search`).
  - `P3-06`: Full `nixpkgs` differential compatibility sweep (top 1,000 packages `.drv` hash match >= 98%, core NixOS closure `.drv` hash 100% match).

### Phase 4: Next-Gen Store DB, Daemon & Chunked CAS (`v0.4.x`)
- **Goal:** Eliminate SQLite write lock contention, legacy `nix-daemon` IPC overhead, and redundant whole-NAR storage.
- **Milestones:**
  - `P4-01`: Concurrent store metadata layer (eliminating `SQLITE_BUSY` across parallel builds and `direnv` sessions).
  - `P4-02`: Content-addressed chunk store (`castore`-style FastCDC chunking + merkle directory trees) for deduplicated local storage and delta transfers.
  - `P4-03`: Modern multiplexed async daemon protocol (compatible bridge to legacy `nix-daemon` socket when needed).

### Phase 5: Native Builder, Sandboxing & Incremental Builds (`v0.5.x`)
- **Goal:** Full standalone operation without bootstrap `nix` dependency.
- **Milestones:**
  - `P5-01`: Build dependency DAG scheduler with work stealing and optimal core utilization.
  - `P5-02`: Linux namespace/seccomp build sandbox (and macOS Seatbelt support).
  - `P5-03`: Content-Addressed (CA) derivations early-cutoff support and self-hosting verification (`stage1` builds `stage2`).

### Phase 6: Safe-Rust Audit, Real-World `nixpkgs` / `direnv` / Flakes & Compatibility Benchmarks (`v0.6.x`)
- **Goal:** Eliminate unnecessary `unsafe`, achieve real-world compatibility with `nixpkgs`, `flake.nix`, and `nix-direnv`, and measure both speed and compatibility reproducibly across versions.
- **Milestones:**
  - `P6-01`: Audit and eliminate unnecessary `unsafe` across the workspace; enforce `#![forbid(unsafe_code)]` in `nix-rs-core`, `nix-rs-fetcher`, `nix-rs-cli`, and pure `nix-rs-eval` modules; document any remaining OS syscall `unsafe` in `docs/UNSAFE_AUDIT.md`.
  - `P6-02`: Complete `nixpkgs/lib` builtins tail and file `import` / `NIX_PATH` support in `nix-rs-eval` so real `nixpkgs/lib` evaluates natively.
  - `P6-03`: Native `flake.nix` evaluation + `github:`/`git:`/`path:` input fetching (`nix-rs eval .#attr`, `nix-rs flake show`, `nix-rs flake check`).
  - `P6-04`: Reproducible real-world speed + compatibility benchmark suite (`bench/compat_bench.py` tracking `nixpkgs` `.drv` hash match `%`, wall time, and peak RSS vs upstream Nix).
  - `P6-05`: Native `nix-rs print-dev-env` and `nix-rs develop` fast-path for `direnv` / `nix-direnv`.
  - `P6-06`: End-to-end native `nix-rs build .#pkg` pipeline (`nix-rs-eval` -> `nix-rs-store` substitution -> `nix-rs-build` sandbox -> `result` symlink).
  - `P6-07`: Native `nix-rs shell`, `nix-rs run`, `nix-rs copy`, and `nix-rs store gc`.

### Phase 7: Zero-C++ Standalone Mode & Cross-Platform (`nix-darwin`) (`v0.7.x`)
- **Goal:** Run completely without C++ `nix` on both NixOS (`air`) and macOS (`water`).
- **Milestones:**
  - `P7-01`: macOS (`darwin`) Seatbelt sandbox + APFS clonefile unpacker for `water` (`nix-darwin`).
  - `P7-02`: Standalone `nix-rs-daemon` multi-user socket server + `NIX_RS_NO_BOOTSTRAP=1` zero-C++ mode + self-hosting `stage1 -> stage2` verification.

### Phase 8: Workspace Audit, Hardening, De-Crufting & Alien-Tech Performance (`v0.8.x`)
- **Goal:** Eliminate silent P0 concurrency/security/semantic bugs, remove cross-crate duplication and cruft (including `rnix`), and crush evaluator/store/fetcher CPU & RSS bottlenecks so `nix-rs` beats upstream Nix on real `nixpkgs` workloads while further reducing `unsafe`.
- **Milestones:**
  - `P8-01`: Compact `nix-rs-core` types (`Hash::Blake3`, O(1) `Arc<str>` `StorePath`, compact `Derivation`/`Output`/`Input`), strict LUT hex & `xp-dyn-drv` fixes, `nar::decode_one`, pre-framed static NAR tokens, safe `dirfd`-relative `nar::encode`, and cached streaming `hash_modulo`.
  - `P8-02`: Fix `nix-rs-store` P0s (`tokio::sync::mpsc` in `substituter`, `NarInfo.url` traversal/SSRF guards, `IMMEDIATE` SQLite batching + `ultimate`/`sigs` fixes, `gc.lock` + crash-safe batched GC, bounded daemon wire decoding), delete `StoreHash`, stream `copy`/`ssh_serve` in O(1) RAM, concurrent HTTP push, singleflight `NarInfoClient`, and CSR `StoreGraph`.
  - `P8-03`: Upgrade `nix-rs-store::cas` with SIMD `blake3` crate, `sync_from` `nar_sha256`/size verification + zstd decompression cap, `GEAR_WARMUP_BYTES = 64`, and zero-copy sliding-window `StreamingChunker`.
  - `P8-04`: Fix `nix-rs-build` P0s (parallel `fork()` pipe FD leak deadlock, `SIGPIPE`/`SIGCHLD` reset, `waitpid` error handling, `run_staged` grandchild hang, `.attrs.sh`, `publish_atomic` `--rebuild` DB corruption, `0o100` exec bit), single-pass `RefScanSink` teeing off `nar::encode`, `BinaryHeap` scheduler, and store DB dedup onto `nix-rs-store`.
  - `P8-05`: Fix `nix-rs-fetcher` bugs (canonicalized cache-miss `boundary`, dangling-symlink `lastModified`, URL percent-decoding, `"mercurial"`, empty `XDG_CACHE_HOME`), trust-on-commit flake cache (eliminating `nixpkgs` re-hashing), `openat2(RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS)` `LazyTree` + singleflight cache, flat byte-slab directory arena, and arena-indexed `LockFile`.
  - `P8-06`: Fix all 8 `nix-rs-eval` frontend/compiler Nix semantic bugs (`__curPos`, `Attr::Dynamic`, `rec`/explicit attrset merges, dynamic select short-circuit, CRLF indented strings, formal trailing comma, path lexing, iterative right-assoc chains), LUT+SWAR lexer, slim AST, WHNF/alias thunk elision, 4-byte packed `Instr(u32)` + flat `Program` arenas + sparse RLE spans + superinstructions.
  - `P8-07`: Overhaul `nix-rs-eval` VM with tight inner dispatch loop, popped LIFO `BuiltinFrame` + stack-allocated non-captured locals, NaN-boxed 8B `Value(u64)` + single-`AtomicU64` `EvalCell`, global lock-free `SymId(u32)` interner + immutable flat sorted `Attrs` (deleting `SetSlot` and 7 `unsafe` sites), compact `NixString`, and O(1) sliced lists.
  - `P8-08`: De-cruft `nix-rs-cli`: drop `rnix`, single-pass typed CLI parser, unified `StoreEndpoint`/`realize_targets` + multi-target single flake eval, split dirty-repo git fingerprinting, and harden `dev.rs` (`--phase` injection fix, `GET_ENV_SH` control-char/multiline `compgen -v` rewrite, `direnv` global arrays, race-free `--profile` generations).
  - `P8-09`: Refresh `docs/UNSAFE_AUDIT.md`, `docs/BREAKING_CHANGES.md`, `CHANGELOG.md`, ADRs, and run full test + differential oracle + standalone + release `compat_bench.py` verification gate.

### Phase 9: TigerStyle Invariants & Deterministic Simulation Testing (`v0.9.x`)
- **Goal:** Make concurrency, storage crash-recovery, and evaluation determinism provably verifiable via TigerStyle invariants, Sans-I/O state machines, and seed-reproducible Deterministic Simulation Testing (DST).
- **Milestones:**
  - `P9-01`: TigerStyle workspace discipline: per-crate `limits.rs` compile-time bounds, checked integer widths, paired always-on `assert!` invariants, workspace Clippy gate (deny `unwrap_used`/`expect_used` in libs, ban `RandomState` `HashMap`/`HashSet` in deterministic modules), iterative bounded stacks, and non-self-referential `PreparedSandbox`.
  - `P9-02`: `nix-rs-eval` concurrency verification: Miri test suite on `vm::heap`, Loom/exhaustive interleaving tests on `AtomicThunk` & `WaitGraph`, and `#[cfg(feature = "dst")]` seeded single-threaded worker interleaver proving `eval(N workers) == eval(1 worker)`.
  - `P9-03`: Extract `Clock`/`SimRng` seams and pure Sans-I/O state machines (`BuildSchedulerCore`, `SubstituterCore`/`CopyPlanner`, `ServeConn`) decoupled from ambient time, threads, and sockets.
  - `P9-04`: `StoreFs` trait + `SimFs` crash/power-loss/fault-injection model (`fsync` barriers, `ENOSPC`/`EEXIST`/`EIO`/bit-rot) + `SimNet` + `crates/nix-rs-sim` swarm-testing DST harness with `NIX_RS_SIM_SEED` replay and full store/GC/CAS/build invariant checkers.
  - `P9-05`: Parser/decoder/protocol fuzzing & property-test harnesses, CI deterministic DST + Miri + Clippy gate, Phase 9 ADRs, and full audit/benchmark verification.

---

## 4. Target Performance Metrics (vs. Upstream Nix on `air`)

| Metric | Target vs. Baseline |
| --- | --- |
| `nix eval` (large nixpkgs attrset / NixOS closure) | >= 3x faster wall time, >= 50% lower peak RSS |
| `nix flake metadata` / source ingestion on large repo | >= 5x faster wall time, >= 80% fewer disk bytes written |
| `nix hash path` / NAR streaming | >= 2x faster wall time |
| `nix path-info` / store metadata queries | >= 4x faster wall time, zero `SQLITE_BUSY` errors under 8x concurrency |
| Binary cache substitution (`narinfo` + download + unpack) | >= 2x higher throughput, lower CPU usage |

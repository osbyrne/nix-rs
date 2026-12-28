# ADR 0019 — End-to-End Native `nix-rs build` Pipeline

Accepted on 2026-12-29.

## Context

Prior to this milestone, `nix-rs` had independently implemented:
- Native evaluation and flake loading (`nix-rs-eval` + `nix-rs-fetcher`),
- Pipelined HTTP/2 binary cache `.narinfo` closure lookup and streaming zstd/xz NAR unpacking (`nix-rs-store`), and
- Parallel work-stealing derivation DAG scheduling and Linux namespace sandboxing (`nix-rs-build`).

However, `nix-rs build` only accepted pre-instantiated local `.drv` store paths, leaving default `.`, explicit flake installables (`.#pkg`, `path:`, `git+`, `github:`), `-f`/`--file`, and `--expr` builds in `Passthrough` mode, and it did not query binary caches before executing local sandbox builds.

## Decision

Wire all four subsystems into a unified, zero-C++ native `nix-rs build` pipeline (opt-in via `NIX_RS_NATIVE=build` / `NIX_RS_NATIVE=eval,fetcher,store,build` or `NIX_RS_SHADOW=build`, while keeping default `build` dispatch and registry installables like `nixpkgs#hello` in `Passthrough`):

1. **Installable evaluation & bit-for-bit source tracking (`nix-rs-eval` + `nix-rs-fetcher`)**:
   - Evaluate default `.`, explicit flake installables (with `build_select.nix` honoring `outputName`, `meta.outputsToInstall`, and explicit `^out`/`^*` selectors), `-f`/`--file` (with automatic function application and `--arg`/`--argstr`), `--expr`, and direct `.drv` paths using `EvalArtifacts`.
   - When coercing a flake root path (`./.`) to a store string, compute the content-addressed store path using the logical `<hash>-source` basename and the tree's (Git-filtered when in a Git repo) NAR hash, matching upstream `nix build` output store paths bit-for-bit.
   - Track `git_filtered_paths` in `EvalArtifacts` so local materialization streams Git-filtered flake trees through `nix_rs_fetcher::encode(..., SourceFilter::Git)` -> `nar::decode` in O(1) memory without ever copying `.git/` or untracked files into the store or build sandbox.
2. **Top-down DAG binary cache substitution (`nix-rs-store` + `nix-rs-build`)**:
   - Extend `RealizeReport` in `nix-rs-store` with verified `NarInfo` metadata (`narinfos`).
   - Walk the derivation DAG breadth-first from root targets before invoking `BuildScheduler`. At each level, query configured HTTP(S) binary caches (`nix.conf`, `NIX_CONFIG`, `--substituters`, `--extra-substituters`, `--trusted-public-keys`, `--extra-trusted-public-keys`) concurrently via `realize_paths`.
   - Register substituted store paths and their transitive runtime closures in `LocalBuildStore` via two-pass transactional batch SQLite upserts (`ON CONFLICT(path) DO UPDATE`, plus an auxiliary `ExternalRefs` table preserving references into read-only host `/nix/store` across process restarts without modifying Nix's `ValidPaths`/`Refs` schema).
   - Cache hits mark derivations valid in `LocalBuildStore`, pruning their entire `input_drvs` subtrees before `BuildScheduler` runs; cache misses fall back to local Linux namespace sandbox builds with substituted inputs and their full transitive runtime closures bind-mounted read-only.
3. **Unprivileged store layout and atomic `result` symlinks (`nix-rs-cli`)**:
   - When `--store` is omitted on systems with a read-only `/nix/store`, attach host `/nix/store` as a read-only backing store and materialize/substitute/build new store objects into `$XDG_CACHE_HOME/nix-rs/local-store` (or explicit `--store local?root=DIR`).
   - Inside the Linux namespace sandbox, all inputs are mounted at their exact logical `/nix/store/<hash>-<name>` paths, ensuring bit-for-bit identical hashes and build outputs.
   - Create `result` (and `-<out>` / `-<N>` multi-output/multi-target) out-links atomically via temporary symlink + `rename`, pointing to `store.resolve_physical_path(sp)`.

## Consequences

- `NIX_RS_NATIVE=eval,fetcher,store,build nix-rs build` evaluates, substitutes, sandboxes, verifies, registers, and links pure flake derivations end-to-end with zero C++ `nix` or `nix-daemon` calls.
- Binary cache hits bypass local builds entirely, and intermediate dependency cache hits bring their full runtime closures into downstream sandboxed builds.
- When running unprivileged without `--store`, newly built or substituted outputs live under `$XDG_CACHE_HOME/nix-rs/local-store/nix/store/...`, so `result` symlinks point into that local store while `--print-out-paths` and `--json` report canonical `/nix/store/...` paths. See [BREAKING_CHANGES.md](../BREAKING_CHANGES.md) and [COMPAT_MATRIX.md](../COMPAT_MATRIX.md).

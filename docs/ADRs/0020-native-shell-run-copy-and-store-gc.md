# ADR 0020 — Native `nix-rs shell`, `nix-rs run`, `nix-rs copy`, and `nix-rs store gc`

Accepted on 2026-12-29.

## Context

With end-to-end native evaluation, binary cache substitution, and Linux
namespace sandbox builds wired into `nix-rs build` (ADR 0019), four daily-driver
Nix CLI commands still fell back to bootstrap C++ `nix`:
- `nix-rs shell` (realizing packages into `PATH` and running a shell/command),
- `nix-rs run` (realizing and executing flake apps or package main programs),
- `nix-rs copy` (copying store closures across local stores, `file://` caches,
  HTTP(S) binary caches, and SSH stores), and
- `nix-rs store gc` (traversing GC roots and safely reclaiming unreferenced
  store paths).

Both `nix-rs-store` and `nix-rs-cli` enforce `#![forbid(unsafe_code)]`, and
zero C++ `nix` invocations are permitted on native paths.

## Decision

1. **Safe, Referentially-Checked Store Garbage Collection (`nix_rs_store::gc`)**:
   - Discover live GC roots across `<state_dir>/gcroots/` (handling both direct
     symlinks into the store and indirect `gcroots/auto/*` symlinks pointing to
     external links such as `./result`, resolving both logical `store_dir` and
     physical chroot store prefixes as well as subpaths), `<state_dir>/profiles/`,
     and `<state_dir>/temproots/`.
   - Mark the full transitive closure over SQLite `Refs` (plus optional
     `keep_derivations` and `keep_outputs`).
   - Group dead registered store paths into strongly connected components using
     iterative Tarjan SCC and delete them in reverse topological order
     (dependents before dependencies) so SQLite `ON DELETE RESTRICT` holds and
     mutual cycles in dead subgraphs are handled cleanly.
   - Before every DB deletion, verify inside an `IMMEDIATE` SQLite transaction
     that zero referrers outside the dead batch reference any path in the batch;
     remove the DB rows first and then force-remove canonical read-only
     (`0o555`/`0o444`) trees on disk without following symlinks.
   - `--dry-run` opens SQLite strictly read-only (`LocalStoreReader`) and never
     mutates disk or DB state; `--max SIZE` stops cleanly once the byte budget
     is met while preserving referential integrity.
2. **Multi-Endpoint Store Copy & Native Nix Serve Protocol (`nix_rs_store::copy`, `nix_rs_store::ssh_serve`)**:
   - Parse and support local stores (`local`, `auto`, `daemon`, `local?root=DIR`,
     `/DIR`), `file://` binary caches (zstd/xz/none compression + Ed25519
     signing via `SecretKey`), HTTP(S) binary caches (`NarInfoClient` pull with
     Ed25519 verification or explicit `--no-check-sigs`, and `hyper`/`hyper-rustls`
     `HEAD` + `PUT /nar/...` + `PUT /<hash>.narinfo` push), and `ssh://` /
     `ssh-ng://` stores.
   - Implement the standard Nix `nix-store --serve` binary wire protocol
     (`SERVE_MAGIC_1 = 0x390c9deb`, `SERVE_MAGIC_2 = 0x5452eecb`, protocol
     `0x0206`: `QueryValidPaths`, `QueryPathInfos`, `DumpStorePath`,
     `ImportPaths`, `QueryClosure`) natively in safe Rust, with an exact
     self-delimiting `copy_single_nar` stream framer that stops on the final
     closing `)` without reading ahead into `EXPORT_MAGIC`.
   - Provide the matching server-side `serve_local_store` (exposed via
     `nix-rs internal serve`) and `NIX_RS_SSH` transport override for zero-C++
     end-to-end SSH copy testing and standalone remote `nix-rs` serving.
   - Generalize cross-remote pairs (e.g. HTTP -> `file://`, SSH -> HTTP) via
     a temporary staged local store so the full N×N endpoint matrix works
     uniformly.
3. **Native `shell` and `run` Built on the Shared Realization Pipeline (`nix-rs-cli`)**:
   - Reuse `build.rs`'s evaluation, top-down DAG substitution, artifact
     materialization, and Linux namespace sandbox scheduler for `shell`, `run`,
     and flake-installable `copy`.
   - `nix-rs shell` follows `nix-support/propagated-user-env-packages`, prepends
     physical `<out>/bin` directories to `PATH`, resolves `-c`/`--command`
     against the updated `PATH`, applies `-i`/`-k`/`-u` environment filters,
     and inherits stdio directly to preserve exact child exit codes.
   - `nix-rs run` evaluates flake apps (`run_select.nix` extracting `program`
     and `builtins.getContext target.program` so all referenced derivations are
     realized) as well as package derivations (`meta.mainProgram` > `pname` >
     Nix `parseDrvName(name)`), remaps logical `/nix/store/...` paths into the
     physical store when running unprivileged, forwards `--` arguments, and
     propagates exact child exit codes.
4. **Subsystem Routing**:
   - `copy` and `store gc` default to `Native` under `Subsystem::Store`
     (falling back to `Passthrough` for unsupported schemes like `s3://`,
     remote `store gc` targets, and registry installables like `nixpkgs#hello`).
   - `shell` and `run` remain under `Subsystem::Build` (default `Passthrough`,
     opt-in via `NIX_RS_NATIVE=build` or `NIX_RS_NATIVE=shell,run`), keeping
     existing `build` subsystem default behavior unchanged.

## Consequences

- All four daily-driver commands work natively on test stores with zero C++
  `nix` calls and `#![forbid(unsafe_code)]` preserved across both `nix-rs-store`
  and `nix-rs-cli`.
- Integration tests prove GC never deletes live direct roots, indirect
  `gcroots/auto` roots, profile roots, temproots, or any path in their
  transitive closures, including shared dependencies across live and dead
  graphs.
- Copy works natively across local stores, signed `file://` caches, signed
  HTTP(S) caches, and SSH stores speaking the real Nix serve wire protocol.

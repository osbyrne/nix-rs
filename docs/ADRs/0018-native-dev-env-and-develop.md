# ADR 0018 — Native `print-dev-env` and `develop` fast-path for `direnv`

Accepted on 2026-12-28.

## Context

`nix print-dev-env` (invoked by `direnv`'s `use flake` and `nix-direnv`) and
`nix develop` are among the highest-frequency developer workflows. Upstream Nix
implements both by evaluating the target derivation in single-threaded C++
`libexpr`, synthesizing a `-env.drv`, submitting it to `nix-daemon`, setting up
a full sandbox chroot to run `get-env.sh`, hashing and registering the resulting
JSON output in SQLite, and then converting that JSON into a bash script.

Even on warm runs or lightweight devShells, daemon IPC, SQLite registration, and
sandbox setup add hundreds of milliseconds of latency and risk `SQLITE_BUSY`
contention under concurrent `direnv` sessions.

## Decision

Implement native `nix-rs print-dev-env` and `nix-rs develop` end-to-end in safe
Rust across `nix-rs-eval`, `nix-rs-store`, and `nix-rs-cli` (defaulting to
`Native` dispatch under the `eval` subsystem for explicit flake references,
`--file`/`-f`, `--expr`, local `.drv` paths, and saved `--profile` files, while
keeping registry installables like `nixpkgs#hello` in `Passthrough`):

1. **Artifact-preserving evaluation (`nix-rs-eval`)**: Extend evaluation entry
   points with `evaluate_flake_with_artifacts`, `evaluate_file_with_artifacts`,
   and `evaluate_with_config_and_artifacts` returning `EvalArtifacts`
   (`derivations`, `copied_paths`, `text_files`) without requiring daemon writes
   to `/nix/store`. Also resolve Nix's built-in `<nix/fetchurl.nix>` corepkg
   natively in pure evaluation mode so `nixpkgs` `pkgs.mkShell` flakes evaluate
   without `--impure`.
2. **Fast-path input realization (`nix-rs-store`)**: Add `nix_rs_store::realize`
   (`realize_paths` / `realize_paths_async`) and `NarInfoClient::download_and_unpack`.
   When all devShell inputs already exist in `/nix/store` (or the local cache
   store), realization completes synchronously in microseconds without starting
   a Tokio runtime or making network calls. Missing inputs are fetched
   concurrently via HTTP/2 `.narinfo` closure lookup and streaming zstd/xz NAR
   unpacking; unbuilt local input derivations fall back to `nix-rs-build`'s
   native Linux sandbox scheduler.
3. **Three-tier `DevEnv` computation (`nix-rs-cli`)**:
   - **Content-addressed cache**: Cache captured `DevEnv` JSON keyed by
     SHA-256 of `(drvPath, physical input remappings)` under
     `$XDG_CACHE_HOME/nix-rs/dev-env/` (bypassed by `--no-eval-cache` or
     `--refresh`).
   - **Zero-subprocess fast path**: For derivations without `stdenv`,
     `__structuredAttrs`, or `passAsFile`, assemble `DevEnv` directly in Rust
     without spawning `bash`.
   - **Direct scrubbed `bash` capture**: For `stdenv` / `__structuredAttrs` /
     `passAsFile` devShells, run an embedded `get-env.sh` inside a clean
     scrubbed temporary directory, avoiding `nix-daemon` IPC, SQLite writes, and
     chroot sandbox overhead.
4. **`direnv` / `nix-direnv` compatibility**: Emit the standard bash script
   (`unset shellHook`, `PATH`/`XDG_DATA_DIRS` save/restore without duplicating
   unchanged `PATH` or leaking `/path-not-set` / `/homeless-shelter`, single-quote
   escaping, arrays, associative arrays, bash functions, `$PWD/outputs/<out>`
   rewrites, `NIX_BUILD_TOP=$(mktemp -d -t nix-shell.XXXXXX)`, structured attrs,
   and `eval "${shellHook:-}"`), `--json` (`--pretty`/`--no-pretty`), and
   numbered `--profile` generation symlinks (which `nix-rs develop <profile>`
   can reload directly).

## Consequences

- `nix-rs print-dev-env` and `nix-rs develop` run natively without C++ `nix` or
  `nix-daemon` write locks, yielding substantial cold and warm speedups for
  `direnv` and `nix-direnv`.
- Pure derivations using `/bin/sh` (without `stdenv`) work natively rather than
  erroring on non-`bash` builders.
- When inputs are materialized or built outside a read-only `/nix/store`, their
  paths are stored under `$XDG_CACHE_HOME/nix-rs/local-store` (or `--store`) and
  remapped in the emitted environment so sourced shells work unprivileged.
- Registry installables and remote stores remain `Passthrough`. See
  [BREAKING_CHANGES.md](../BREAKING_CHANGES.md) and
  [COMPAT_MATRIX.md](../COMPAT_MATRIX.md).

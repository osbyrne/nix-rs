# ADR 0007 — Read-only WAL local store reader and native `path-info`

Accepted on 2026-12-28.

## Context

Upstream Nix queries local store metadata either through `nix-daemon` IPC or a
read-write SQLite handle that frequently triggers `SQLITE_BUSY` under parallel
builds, `direnv` sessions, or concurrent `path-info` invocations. Meanwhile,
`/nix/var/nix/db/db.sqlite` and its `-shm`/`-wal` sidecars are owned by `root`
(`0644`), so unprivileged readers must never attempt write pragmas or mutate
journal state.

## Decision

Implement `LocalStoreReader` in `nix-rs-store` backed by bundled SQLite
(`rusqlite` with `default-features = false, features = ["bundled"]`):

- Open connections strictly read-only via SQLite URI (`?mode=ro`,
  `SQLITE_OPEN_READ_ONLY | SQLITE_OPEN_URI | SQLITE_OPEN_NO_MUTEX`).
- Configure `busy_timeout`, `PRAGMA query_only = ON`, and
  `PRAGMA temp_store = MEMORY`, without issuing `PRAGMA journal_mode = WAL`
  (which requires write access).
- Fall back to `?mode=ro&immutable=1` only when opening fails with
  `SQLITE_READONLY`/`SQLITE_CANTOPEN` (e.g., a read-only directory lacking a
  `-shm` file) and the `-wal` file is absent or zero bytes.
- Pool idle connections in a `Mutex<Vec<Connection>>` while performing all opens
  and queries outside the mutex so concurrent threads execute fully in parallel
  without holding open read transactions between queries.
- Wrap connection opens and queries in an exponential backoff retry loop with
  per-thread jitter for transient `SQLITE_BUSY` / `SQLITE_LOCKED` errors.
- Detect optional schema extensions (`ValidPaths.provenance` in Determinate Nix)
  via `PRAGMA table_info(ValidPaths)` so JSON output matches both stock Nix and
  Determinate Nix installations byte-for-byte.
- Compute transitive closures in SQLite via `WITH RECURSIVE ... UNION` and
  perform topological sorting (matching `Store::topoSortPaths`) and closure
  size summation in memory using integer-indexed iterative DFS.

Wire `nix-rs path-info` in `nix-rs-cli` and flip `Subsystem::Store` default
dispatch to `Native` (leaving unimplemented `store` and `copy` commands in
`Passthrough`).

## Consequences

Unprivileged processes can query `/nix/var/nix/db/db.sqlite` concurrently with
zero `SQLITE_BUSY` errors and without `nix-daemon` IPC overhead. `nix-rs
path-info` no longer invokes bootstrap Nix for local store queries; flake
installables and remote stores require bootstrap `nix` directly until Phases 2
(substituter) and 3 (evaluator) land. See [BREAKING_CHANGES.md](../BREAKING_CHANGES.md)
and [COMPAT_MATRIX.md](../COMPAT_MATRIX.md).

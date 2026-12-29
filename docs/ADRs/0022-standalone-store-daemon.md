# ADR 0022 — Standalone dispatch and Unix store service

Accepted on 2026-12-29.

## Context

The router can start upstream Nix through passthrough, shadow verification
or a status probe. SSH copy also chooses a remote executable independently.
Clients sharing a local store need concurrent metadata reads without direct
write access to its directory or SQLite database.

## Decision

With `NIX_RS_NO_BOOTSTRAP=1`, every subsystem selects native routing.
Unsupported operations fail before lookup. The bootstrap resolver also
rejects lookup for status and future callers. SSH requests the remote Rust
serve command in standalone mode. Explicit user programs and derivation
builders still determine their own dependencies.

The foreground `daemon` command serves one operator-selected store using
the Rust serve implementation from ADR 0020. This separate socket speaks
the serve protocol, distinct from upstream Nix's worker protocol. Two
nix-rs operations return the logical store directory and full metadata for
a path set, closure or all paths. The latter preserves registration time,
ultimate and optional provenance, so CLI rendering is identical to a local
snapshot. Clients cannot select a server-side database, run builders or
request garbage collection.

A fixed pool of 16 workers handles independent sessions. The queue holds
16 connections and socket reads and writes have 30-second inactivity
timeouts. Requests for path sets are limited to 100,000 strings, 4 KiB
per path and 16 MiB total. Workers share a pooled read-only SQLite reader.
A store created after startup becomes visible on the next query. On Linux
`--write` opens one WAL writer and authorizes imports only for the daemon
UID using kernel peer credentials. Each session stages its objects before
taking the writer mutex for publication and transactional registration.
Slow clients never hold that mutex during network I/O.

## Consequences

The service directory must be owned by the daemon UID, with no group or
other write access. Restrict traversal to the intended service group.
The socket is published with mode 0660. A sibling lock file serializes
startup and allows recovery of an owned, disconnected socket after exit.
The service exports registered objects only. Treat the daemon UID as a
trusted importer since the serve protocol allows it to assert path names
and references. Other users can query and copy out. Builds still run
locally under the invoking user. Other Unix systems currently serve reads
only.

The Linux isolation check runs the CLI integration tests in a disposable
root with the CLI, test executables, shell and shared libraries. A separate
self-hosting check builds stage 2 offline with the host compiler and caches.
Neither check replaces the installed toolchain.

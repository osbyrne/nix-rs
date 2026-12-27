# ADR 0005 — Lazy source views and on-demand store ingestion

Accepted on 2026-12-28.

## Context

An evaluator may read a package expression, test for an optional file and pass
only a subdirectory to a build. Listing the repository must not cause every
child to become a store input. A directory explicitly passed to a build must
still have the canonical NAR of its entire contents.

## Decision

Use one `LazyTree` per stable, literal source directory. Opening it resolves
the trusted root without enumerating it. Clones and `subpath` views share a
request set and a digest cache. Slicing is lexical, performs no I/O and records
no dependency. Paths use raw Unix names relative to the original root. Empty
paths and `.` select the current view. Absolute paths, `..` and NUL are invalid.

`accesses()` returns distinct (operation, normalized path) pairs, including
failed lookups and negative probes. Prefix checks and internal NAR traversal
are implementation details. The operation determines the dependency's scope.

| Operation | Scope |
| --- | --- |
| `read_file` | Bytes of one regular file |
| `read_dir` | Sorted immediate names only |
| `path_exists` | Presence of one node, including dangling symlinks |
| `nar_hash` | SHA-256 of the current view's canonical NAR |
| `ingest` | The current view as one recursive fixed-output store object |

A symlink is a leaf. It can be archived as a link but cannot be traversed
or read as a regular file. Only explicit hash and ingestion requests recurse.
For example, after listing the root, `tree.subpath("pkg/src")?.ingest(cache, "src")`
includes all of `pkg/src` and no other root entries. This is the literal path
view from ADR 0004. Git index and ignore filtering remain separate APIs.

## Cache keys and publication

- Within one tree, a normalized relative path maps to its successful NAR
  SHA-256 and byte count. Opening another tree starts cold. No timestamps or
  absolute checkout paths participate in persistent content identity.
- Use a dedicated, trusted, existing directory disjoint from the checkout as
  a Nix `file://` binary cache. `nix-cache-info` declares `/nix/store`.
  `nar/<nix32-sha256>.nar` holds the uncompressed canonical stream.
- Core's recursive `make_fixed_output_path` combines the NAR hash, logical
  store directory and requested name. `<store-hash-part>.narinfo` maps that
  identity to the NAR with no references. Different names can share one NAR.

On a cold import, stream the core encoder into a temporary file and SHA-256
together. Publish complete files with no-clobber hard links, NAR before
metadata. Concurrent writers can race without exposing partial objects.
A hash-only request retains no bytes, so a later import into an empty cache
streams again and checks the digest. A known digest and matching cached NAR
size allow reuse without reading source contents. This assumes immutable
cache objects and does not detect same-size corruption.

## Consequences

Callers must keep the source stable for the evaluation and reopen it after
edits. Prefix checks do not protect against concurrent hostile replacements.
The binary cache is a usable Nix store backend. Registering paths with the
host daemon and wiring evaluator builtins remain separate roadmap work.
CLI dispatch is unchanged.

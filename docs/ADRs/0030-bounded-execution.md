# ADR 0030 — Bound traversal, caching and protocol work

Accepted for Phase 9.

## Context

A small input can expand into a large computation. Examples include a path
with many indirect references, a nested expression, and a session containing
many individually valid frames. Native stacks are particularly small on
evaluator and build worker threads.

## Decision

Keep resource ceilings in each crate's `limits.rs`. Charge work before
extending queues, allocating from wire counts or descending into a child.
Use explicit heap frames for parser continuations, NAR directories, Merkle
walks and build output copies. Count directory depth separately from file
contents. Stream regular files through fixed buffers. Use the core decoder
to delimit a forwarded NAR so a name or payload cannot be mistaken for a
structural token.

Each serve connection has a byte budget per direction and a command limit.
A separate metadata budget applies to a path-info response or import batch.
Explicit `ServeLimits` may reduce the defaults. The daemon shares the serve
implementation and also applies its own deadlines.

Use ordered collections for externally ordered results. Use deterministic
hashing for internal point lookups. Allocate regex and import LRUs on first
use. Compiled modules live in a separate bounded arena because an evicted
lookup can still have live closures. Module IDs remain stable. Derivation
hashing must retain all inputs until their dependents finish.

Validate external data with errors. Use release assertions for internal
contracts, including VM stack balance, thunk ownership, sorted attributes,
dependency counts and NAR sizes. Validate the order of every frozen set once
and check neighboring keys at lookup to keep lookup costs logarithmic or
better. Each build owns and checks its own staging paths so concurrent
publishers may use the same parent directory.

Before unlinking, GC checks reachability and rechecks incoming database
references in the deletion transaction. Resolve backing references that
have since become local. Restore a registered or live object left in trash
by a crash before considering deletion.

The Linux sandbox owns NUL-terminated byte buffers and offsets. The parent
builds the pointer arrays after the last mutation, immediately before
`fork()`. The child only reads these buffers through `execve()` or `_exit()`.

## Consequences

Over-limit inputs can fail earlier. Eviction can repeat compilation or
evaluation. See [migration notes](../BREAKING_CHANGES.md) for operational
limits. The Clippy gate rejects production unwraps, expects, randomized
standard collections and unused must-use values. Pure crate roots continue
to forbid unsafe code while inheriting the workspace lint configuration.

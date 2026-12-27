# ADR 0003 — Derivation encoding and modulo hashing

## Context

The store hashes the canonical ATerm bytes. Output path calculation uses a
related encoding that substitutes input hashes and can mask output paths.
The JSON used for inspection has different fields and omits some path data.

## Decision

Keep byte strings and ordered maps in the core derivation type. Use one
encoder for store bytes and hashing. Preserve the encoded `__json` environment
value in ATerm and decode it into `structuredAttrs` at the CLI boundary.
Use `serde_json` without derive macros for structured attributes and output.

Callers supply a derivation loader for modulo hashing. Traverse the graph
in postorder, cache unmasked input hashes and merge selections by hash.
Fixed outputs use their declared content and output path independently of
the recipe. Return a deferred result for unresolved dynamic or floating
dependencies.

## Consequences

Core hashing works with in-memory fixtures or a store reader. The CLI can
inspect a single file without loading its dependencies. Recursive display
follows local input derivations and retains the graph for ordered JSON output.
Changing the display schema does not change store bytes.

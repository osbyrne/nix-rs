# ADR 0028 — Immutable attribute sets with interned names

Accepted for Phase 8. This expands [ADR 0026](0026-compact-evaluator.md).

## Context

The VM used shared mutable `SetSlot` storage while assembling sets. Readers
depended on callers proving that a set had no aliases. Repeated string
comparisons also made lookup and updates expensive.

## Decision

Share an append-only interner across workers in one evaluation. A `SymId`
packs a six-bit shard and a checked 26-bit string index. A release
compare-and-exchange publishes a chain head. Readers acquire that head.
A writer that loses the race checks the new prefix for the same spelling
before retrying.

Collect bytecode fields in a worker's scratch vector. Recursive overrides
use an immutable snapshot for lexical rebinding before dynamic insertions.
`FinishSet` sorts the current range by symbol ID and publishes a boxed slice
of `(SymId, Value)` pairs. An error unwinds private construction state.
Builtins can freeze a map directly. Cyclic sets reserve handles before
initialization and expose them only after all members are ready.

## Consequences

Small sets use a linear scan. Larger sets use binary search. The `//`
operator merges two sorted slices and keeps the right value on ties.
IDs can vary with scheduling, so ordered consumers sort by spelling and
pay for a temporary view. Symbols and unused race candidates live until
evaluation teardown. Tests race eight workers on one interner and check lexical output
and update precedence with one, two, four and eight workers.

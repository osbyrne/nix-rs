# ADR 0026 — Compact evaluator and immutable publication

Accepted for P8-07.

## Context

A worker used to reserve shared heap cells for every invocation and retain completed builtin states. Attribute construction exposed mutable storage through shared references. A normal instruction also crossed the continuation stack twice.

## Decision

Keep the active frame, immutable module and span cursor in the bytecode loop. Suspend on a pending force, call or other continuation. Serialize module publication under the import cache mutex so module references remain valid for the evaluation. Reuse compiler buffers between sibling chunks.

Reserve locals on a worker value stack. On first capture, replace the local with a handle to an atomic cell, even for an uninitialized forward binding. Subsequent reads and writes follow that handle. Returns and tail calls reclaim the stack range. Each stateful builtin schedules a cleanup below its continuations. Speculative evaluation saves stack depths and restores them on error.

A value occupies one 64-bit word. Positive NaN encodings carry tags and a 48-bit payload. Numeric NaNs normalize to a negative quiet NaN. Signed integers outside the inline range use the integer arena. An internal empty tag makes each shared cell a single acquire/release atomic. A six-bit worker number and 34-bit arena index leave eight bits for partial builtin identifiers.

All workers share one append-only symbol table per evaluation. A release compare-and-exchange publishes each new chain head. Writers that lose the race check the newly published prefix for duplicates. A symbol packs the shard and a 26-bit string index. The evaluator checks the index before packing. Symbol order is private and may differ between runs.

Workers collect fields in a scratch vector. `FinishSet` freezes them in numeric symbol order. Recursive overrides take an immutable snapshot for lexical rebinding before dynamic insertions. Updates merge two sorted slices, preferring the right value on ties. Consumers that expose order, including comparisons and rendering, traverse keys lexically.

## Consequences

The set mutation boundary and seqlock disappear. A list tail shares the original allocation and advances its offset. The original list remains live for the evaluation. Context-free strings need only one optional context pointer alongside their text. Regex buffers and derivation input hashes are worker-local. The registry snapshot lasts one evaluation. Published objects, captured cells and interned strings are reclaimed together at evaluation teardown.

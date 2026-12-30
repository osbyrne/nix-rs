# ADR 0026 — NaN-boxed VM and immutable publication

Accepted for P8-07.

## Context

A worker used to reserve shared heap cells for every invocation and retain completed builtin states. Attribute construction exposed mutable storage through shared references. A normal instruction also crossed the continuation stack twice.

## Decision

Keep the active frame, immutable module and span cursor in the bytecode loop. Suspend on a pending force, call or other continuation. Serialize module publication under the import cache mutex so module references remain valid for the evaluation. Reuse compiler buffers between sibling chunks.

Reserve locals on a worker value stack. On first capture, replace the local with a handle to an atomic cell, even for an uninitialized forward binding. Subsequent reads and writes follow that handle. Returns and tail calls reclaim the stack range. Each stateful builtin schedules a cleanup below its continuations. Speculative evaluation saves stack depths and restores them on error.

## NaN boxing and captured locals

Represent `Value` as a single `u64`. Positive NaN encodings carry a tag and
48 payload bits. Normalize numeric NaNs to a negative quiet NaN on entry.
This preserves infinities, subnormals and both signed zeros. Inline signed
48-bit integers and keep larger `i64` values in an arena. A six-bit worker
number and 34-bit index form a handle, leaving eight bits for the builtin
identifier in a partial application.

A distinct empty tag represents an uninitialized binding. `EvalCell` can
therefore publish the complete word with one release store and read it
with one acquire load. The old multiword seqlock is unnecessary. Boundary
tests check the transition to arena integers and round-trip signed zeros
and numeric NaNs through cells. The tags and handles are private to this VM.

[ADR 0028](0028-interned-attrs.md) describes publication of immutable sets.

## Consequences

A list tail shares the original allocation and advances its offset. The original list remains live for the evaluation. Context-free strings need only one optional context pointer alongside their text. Regex buffers and derivation input hashes are worker-local. The registry snapshot lasts one evaluation. Published objects, captured cells and interned strings are reclaimed together at evaluation teardown.

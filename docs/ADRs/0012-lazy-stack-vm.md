# ADR 0012 — Lazy evaluation on an explicit stack

## Context

P3-03 executes the chunks from [ADR 0011](0011-eval-bytecode.md).
Recursive bindings can outlive their defining call, reference each other,
and return a lazy value that points back into the same environment.
A deep expression can exhaust the native stack during evaluation, printing
or destruction.

## Decision

Each call to `nix_rs_eval::evaluate` owns the operand stack, a stack of
pending operations, and typed arenas for runtime data. A value occupies
at most 16 bytes. Scalars fit inline. Lists, attribute sets, strings,
closures and thunks use indices. A frame reserves consecutive local cells
and captures hold cell indices. Forward references and replacements made by
`__overrides` are visible through existing closures.

The interpreter loop pops a pending operation. A strict consumer that needs
a suspended thunk records where its result belongs, saves its own operation
for retry and marks the thunk as evaluating. A second demand for the same
unfinished thunk reports infinite recursion. The memoization operation forces
aliases to weak head normal form before caching the result. List and set
members remain lazy. A generated list or map stores a suspended application
for each element.

Calls, coercion, structural equality and output traversal all use explicit
work stacks. Rendering JSON checks the active path for cycles so a shared
subtree can be printed twice. Plain Nix output marks repeated structures.
Static lambda names are indexed by source offset in the program for display.

## Consequences

The VM needs no tracing collector or unsafe pointers. Cycles cannot keep
an arena alive, and dropping it on success or error never follows a chain of
Nix references. Peak memory depends on total allocations during a single
evaluation. Unreachable cells are retained until that evaluation finishes.
The interpreter limits queued work and generated list length to one million
each. These limits do not bound total memory. Output is buffered until
evaluation succeeds.

`forge test -p nix-rs-eval vm::` exercises 30,000 non-tail calls, a chain of
20,000 delayed additions and 12,000 nested lists on a 256 KiB thread stack.

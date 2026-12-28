# ADR 0011 — Nix expression bytecode

## Context

P3-02 separates syntax from execution. The VM needs lazy arguments, recursive
environments, string contexts and source locations after the parser arena has
been dropped. Long operator chains and dotted paths can exceed the native
stack even within the parser's nesting limit.

## Decision

`nix_rs_eval::compile(&ast)` returns an owned `bytecode::Program`. Its first
chunk is the entry point. Lambdas and thunks have separate chunks, addressed
by index. Each chunk has a flat array of eight-byte instructions, a parallel
array of byte spans, a frame size and a capture list. A program-wide line
index maps byte offsets to one-based lines. Names and literal text share an
intern table. Numbers live in a separate pool. The instruction format is
internal to Rust and has no persistent binary encoding.

An explicit work stack expands expressions in execution order. Each frame
resolves forward labels to absolute instruction offsets when it closes.
Branches skip unneeded boolean operands, selection defaults and remaining
dynamic keys. All paths return one stack value. The disassembler prints
constant pools, frame layouts, captures, code and source positions in
deterministic order.

## VM contract

Allocate all local cells on frame entry. Captures reference cells in the
creating frame, either directly or through that frame's upvalues. A closure
can therefore capture a recursive binding before its initializer runs.
Creating a thunk captures its environment without executing its chunk.
Loads and selections can return thunks. Strict consumers force the values
they need. The VM supplies memoization, error handling and source file
identity.

A function receives the original argument in slot zero. Pattern calls check
required and unexpected fields, populate formal slots in declaration order
and leave omitted optionals empty for `InitDefault`. The alias sees the
original set. Defaults can refer to any formal.

Lexical bindings take priority over every `with`. The compiler stores a
persistent chain of namespace thunks in a hidden local and captures that
chain like any other cell. A namespace expression sees the previous chain.
The VM links `Global` against its base environment and reports undefined
names. For `ResolveWith`, check the same base environment first, then force
namespaces from newest to oldest until a match is found. Calling a closure
never adds the caller's namespaces.

Static dotted definitions merge before thunk creation. The first definition
determines recursion at each level. Plain inheritance uses the enclosing
binding. Projections from one inherit expression share a single source thunk
in the new scope. Recursive sets initialize all static bindings, apply any
static `__overrides` and refresh captured cells before computing dynamic keys.
Dynamic keys introduce no lexical bindings.

String coercion preserves references and may copy paths to the store. String
joins and string addition union their operand contexts. Path interpolation
uses a separate coercion that avoids store copies and rejects contextual
strings. Runtime path resolution and store access belong to the VM.

## Verification

`forge test -p nix-rs-eval` checks the parser corpus for valid frame references,
source spans, branch targets and matching operand stack heights. Focused tests
cover captures, shadowing, inheritance, merging, interpolation, deep paths and
disassembly snapshots. CLI evaluation remains in passthrough until P3-03.
The differential oracle checks workspace integration and cannot yet exercise
the bytecode at runtime.

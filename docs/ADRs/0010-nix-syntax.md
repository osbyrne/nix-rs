# ADR 0010 — Source-backed Nix syntax

## Context

The bytecode compiler needs expression structure and source locations. Parsing
must work without a store, an evaluator, filesystem access or a Nix process.
Large package sets also make per-node allocations and recursive destruction
expensive.

## Decision

Use `nix_rs_eval::parse(&str)` to build an immutable syntax tree. The caller
owns the input. The tree owns a contiguous arena of nodes addressed by
32-bit IDs. Typed side arenas store lists, bindings, attribute paths, pattern
formals and literal parts. Temporary stacks collect nested sequences so a
parent's children occupy one contiguous slice. Growing the vectors preserves
IDs and dropping the tree frees each arena without walking the tree.

The lexer streams byte spans and uses a mode stack to resume the enclosing
literal after interpolations. The parser needs at most two lookahead tokens
to distinguish a pattern from a set. Recursive descent separates application,
selection and list elements. Pratt binding powers cover prefix and infix
operators. Each pipe direction has its own associativity. The syntax API
accepts both directions independent of experimental feature settings.

Keep source spellings, static and dynamic keys, inheritance, pattern defaults,
grouping and both forms of let. Validate duplicate formals and static binding
conflicts, accounting for merges across dotted paths and nested sets.
`Ast::fragments` decodes escapes and strips indentation on demand. A compiler
can consume borrowed text and interpolation IDs in order. Name resolution,
path resolution, string contexts and evaluation belong to later stages.

## Limits and verification

Input must be UTF-8 and fit in 32-bit byte offsets. Recursive descent has a
128-level guard. Applications, pipes, assertion chains, lambda bodies and
else-if chains use loops. Diagnostics report half-open byte spans, a one-based
line and character column, and a source excerpt.

Run `forge test -p nix-rs-eval` for direct grammar, tree and diagnostic
coverage. CLI evaluation remains in passthrough mode, so the workspace
differential oracle checks integration and does not exercise this API.

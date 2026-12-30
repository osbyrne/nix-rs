# 0027. Parse native commands once and share realization

## Context

Separate routing and command parsers disagreed about option values and child
arguments. Several commands also opened stores independently and evaluated the
same flake once per requested attribute. Development environments and builds
used different source filters and substitution strategies.

## Decision

One argument scan produces a typed native command, a passthrough reason or an
early exit. The same typed command runs in native and shadow modes. The router
retains the original arguments for passthrough and reference execution.
The native Nix parser also handles static manifest inspection.

Parse store endpoints once and use a store layout to distinguish logical
identities from physical paths. The evaluator needs both to create store hashes
and read derivations from a separate root. Only the default overlay reuses host
outputs. A rooted store can still resolve sandbox tools such as NixOS `/bin/sh`
and, for impure builds, declared host inputs.

Group installables by source and evaluate one projection per group. Preserve
request order in a separate list of result slots. Persist evaluated derivations
before substitution. Start substitution at requested outputs and visit inputs
on misses. Development environments request the inputs of the shell derivation.
Materialize sources with the same Git filtering used for evaluation, canonicalize
them in private staging directories and publish atomically.

## Consequences

Changing the physical root preserves store identities. Changing the logical
prefix changes hashes. Separate evaluation and build stores must agree on the
logical prefix. Writing derivations makes them available to subsequent commands
and adds files that GC can collect. Shadow verification runs child commands
twice and is intended for reproducible, noninteractive checks.

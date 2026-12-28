# ADR 0017 — Evaluate flake graphs in the lazy VM

Accepted on 2026-12-28.

## Context

Flake outputs can refer to themselves and to other flakes through aliases.
Eager conversion to JSON would force unselected outputs and lose functions,
string contexts and shared identities. Fetching every locked input would
also require network access for unused dependencies.

## Decision

The fetcher validates the v7 graph and resolves follows and parent paths
using the existing lock parser. The evaluator compiles a small Nix driver
with the same parser and VM used for file evaluation. Each node uses one
memoized thunk. The driver applies the manifest's outputs function to
the input set and recursive self, then exposes source metadata and outputs.
The CLI supplies a selection or inspection function. Arguments such as
attribute paths are VM data. A private primitive passed to the driver
opens sources on demand and is absent from imported modules' globals.

Per-evaluation LazyTree views serve manifests, imports and file reads.
Separate thunks compute source hashes and contextual store paths on demand.
A mapping from logical store paths to physical roots supports reads through
input strings without daemon writes. Pinned NAR hashes are verified before
evaluation even on cache hits. Acquiring a remote source uses Git or a
GitHub archive, an isolated staging directory and an atomic rename into
`$XDG_CACHE_HOME/nix-rs/flake-inputs` (default `~/.cache/nix-rs/flake-inputs`).
Existing fixed-output source trees in the local store can satisfy the same
hash. Path inputs read the checkout directly.

## Consequences

The native path requires no bootstrap Nix. Shadow mode retains the existing
stdout and exit-status verifier. The evaluator assumes stable input trees.
The cache has no automatic eviction. Lock mutation, custom schemas and
building checks remain separate work. See the [compatibility matrix](../COMPAT_MATRIX.md).

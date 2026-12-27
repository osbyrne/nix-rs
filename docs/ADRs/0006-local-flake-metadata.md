# ADR 0006 — Read-only local flake metadata

Accepted on 2026-12-28.

## Context

Metadata needs the root description and a lock graph before a general Nix
evaluator and network fetchers are available. Resolving follows aliases in
the serialized lock would change both its JSON and the flake fingerprint.

## Decision

Keep the version 7 document and a separate index of resolved edges in
`nix-rs-fetcher`. Validate direct edges before expanding root-relative
follows paths. An explicit stack and memoized targets handle long chains.
An empty follows path denotes the root. Canonical serialization assigns
node names on a depth-first traversal and preserves the follows arrays.
Report distinct nixpkgs nodes as suggestions because differing revisions
can be intentional.

Use rnix to parse literal root attributes in the CLI without evaluating
outputs. Read the manifest and lock through LazyTree. Use Git for local
index and history queries and the Rust NAR and hash implementations for
source paths and fingerprints. Native execution never runs bootstrap Nix.

## Consequences

The fast path depends on an up-to-date lock and does not fetch inputs,
write a lock, or populate the daemon store. Default dispatch stays in
passthrough. The existing shadow verifier checks stdout bytes and exit
status against a matching Nix installation. See the [compatibility
matrix](../COMPAT_MATRIX.md) for mode selection and limitations.

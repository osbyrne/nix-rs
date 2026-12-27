# ADR 0002 — Streaming NAR and shadow verification

Accepted on 2026-12-27.

## Context

Path hashing and packing must produce identical NAR bytes. A tree can contain
files larger than memory, and shadow verification must work for those files too.

## Decision

Use one encoder with a `Write` destination. Path hashing sends it to the digest
sink and packing sends it to buffered stdout. Flat hashing copies file bytes
directly to the same digest sink. The encoder sorts raw Unix names per directory
and walks the tree with an explicit stack. The decoder visits one event at a
time and lends the visitor a size-limited reader for each file. It drains unread
contents before validating padding and continuing.

Route the supported operations before resolving bootstrap Nix. In shadow mode,
read the bootstrap process's stdout through a bounded pipe and compare it with
native writes. Check EOF in both directions and wait for the child's exit code.
Inherit bootstrap stderr so diagnostics cannot block a separate unread pipe.
With telemetry enabled, report CPU time and peak RSS differences as native minus
bootstrap. Wall time includes both processes running concurrently.

## Consequences

Neither mode stages archives in memory or on disk. A failure late in shadow
verification can leave a matching prefix on stdout. Callers must check the exit
status before consuming an archive as complete. Verification assumes the input
tree remains stable while both processes read it. The decoder rejects metadata
over 4096 bytes per name or symlink target and nesting over 1024 directories.

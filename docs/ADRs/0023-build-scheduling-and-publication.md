# ADR 0023 — Native build scheduling and publication

## Context

The deques in ADR 0016 shared one mutex. Scanning them under that lock added work to each scheduling decision. Completion hooks could prevent peers from publishing their results. Local store metadata had a second representation that discarded signatures and converted content addresses through strings.

## Decision

Use one binary heap ordered by descending critical path depth and ascending node ID. Update active and pending counts, publish results and wake peers before invoking completion hooks. Callbacks can overlap. A failed keep-going run returns an error carrying its report. Only completed and already valid roots appear in the resolved target map.

The DAG shares immutable derivations with the store cache. Use the store's layout, metadata, transaction writer and force-removal primitive throughout. Resolve all transitive inputs before launch and surface missing paths and reader failures.

## Verification and publication

Reserve a private staging path per output and let its guard own all cleanup, including partial copies. Stage directories as siblings of the final path because moving a sealed directory between parents requires write access on Linux. Canonicalize first and compute size, digests and reference hits from one NAR stream. See [ADR 0029](0029-single-pass-reference-scanning.md) for reference matching and flat hashing.

Publish with exclusive rename. If another tree is present, compare its actual NAR hash and size before accepting it. Preserve matching registrations and reject divergent rebuilds before touching SQLite. This provides atomicity per filesystem entry and one database transaction per batch.

## Builder lifetime

The parent serializes the short interval during which it owns pipe writers. Linux helpers close unrelated descriptors before the PID namespace fork. Both launch paths drain one nonblocking log pipe and monitor process exit independently of pipe EOF. This avoids blocking reader threads when descendants inherit the writer. A pidfd wakes the monitor on Linux when available. Poll waits are bounded by the nearest timeout and a cancellation check interval.

Resolve output placeholders and staging paths before creating file attributes. Structured builds and development shells share the same Bash renderer.

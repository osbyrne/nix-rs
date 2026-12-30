# ADR 0023 — Native build scheduling and publication

## Context

The deques in ADR 0016 shared one mutex. Scanning them under that lock added work to each scheduling decision. Completion hooks could prevent peers from publishing their results. Local store metadata had a second representation that discarded signatures and converted content addresses through strings.

## Decision

Use one binary heap ordered by descending critical path depth and ascending node ID. Update active and pending counts, publish results and wake peers before invoking completion hooks. Callbacks can overlap. A failed keep-going run returns an error carrying its report. Only completed and already valid roots appear in the resolved target map.

The DAG shares immutable derivations with the store cache. Use the store's layout, metadata, transaction writer and force-removal primitive throughout. Resolve all transitive inputs before launch and surface missing paths and reader failures.

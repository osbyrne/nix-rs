# ADR 0014 — Parallel thunk evaluation, sharded arenas, and work-stealing pool

## Context

P3-05 upgrades the single-threaded bytecode VM from [ADR 0012](0012-lazy-stack-vm.md)
and [ADR 0013](0013-builtins-string-contexts-and-derivations.md) to evaluate
independent thunks, large attribute sets, derivation lists, and explicit
`builtins.parallel` workloads across multiple CPU cores without introducing a
global garbage-collector lock, data races, deadlocks, or nondeterministic
output.

## Decision

1. **Sharded lock-free segmented arenas (`vm/heap.rs`)**:
   Each evaluation owns a heap-allocated `SharedState` containing per-worker
   segmented arenas (`ShardedArena<T>`) for strings, paths, lists, attribute
   sets, closures, captures, cells, namespaces, partials, and thunks. Each
   handle (`ArenaId(u64)`) encodes `(shard, index)`, preserving the <= 16 byte
   `Value` representation and flat O(N) destruction. Each worker writes
   exclusively to its own cache-line-padded shard with zero global lock
   contention, while any thread reads from any shard lock-free via
   `Acquire`/`Release` power-of-two buckets that never relocate existing
   entries. Local frame cells (`EvalCell`) use an even/odd version seqlock over
   two `AtomicU64` words so concurrent reads are 100% safe and data-race-free.

2. **Lock-free atomic thunk state machine (`AtomicThunk`)**:
   Every thunk packs its state (`Unevaluated`, `Pending`, `Awaited`,
   `Evaluated`, `Failed`) and owning worker ID into a single `AtomicU32`.
   - Uncontended thunks transition `Unevaluated -> Pending -> Evaluated/Failed`
     using only atomic CAS/swap operations and never touch a mutex.
   - Contended thunks transition `Pending -> Awaited` and park on a 64-way
     striped `(Mutex<()>, Condvar)` wait table, waking waiters when the owning
     worker completes.
   - Both errors and source byte offsets are cached in `Failed(offset, msg)`,
     ensuring speculative parallel work never loses errors or perturbs error
     locations.

3. **Cycle detection and deadlock freedom (`WaitGraph`)**:
   Same-worker recursion is detected in O(1) via the packed owner ID; cycles
   involving nested parallel batches or cross-thread mutual recursion
   (`let x = y + 1; y = x + 1; in builtins.parallel [ x y ] x`) are detected
   via batch ancestor inheritance and a lock-free O(num_workers) wait-for graph
   tracking `WaitingOnThunk` and `WaitingOnBatch` edges across workers.

4. **Lazy scoped work-stealing thread pool (`vm/pool.rs`)**:
   Worker threads (`1..N`) are spawned lazily inside `std::thread::scope` on
   the first parallel batch, keeping small expressions at zero thread-spawning
   overhead and statically guaranteeing all workers exit before arenas drop.
   Each worker owns a range-bisecting work-stealing deque with adaptive chunk
   sizing (`chunk_size_for`) and strictly monotonic `u64` batch IDs carrying
   `Arc<Batch>` directly to eliminate ABA races. Workers executing nested
   batches only help drain their own batch to prevent false recursion cycles
   and starvation.

5. **Parallel evaluation entry points and determinism**:
   - `builtins.parallel list result` evaluates unevaluated thunks in `list`
     (and `result` if unevaluated) in parallel, caching errors on individual
     thunks without raising them unless demanded by `result`, matching
     Determinate Nix semantics.
   - `builtins.deepSeq x y` forces nested lists and attribute sets (with cycle
     tracking) using parallel pre-forcing on large collections.
   - Rendering (`Output::Json`, `Output::Nix`, `builtins.toJSON`),
     `builtins.listToAttrs`, `builtins.filter`, `builtins.concatLists`, and
     `builtins.concatStringsSep` automatically pre-force large collections in
     parallel before walking results sequentially in canonical deterministic
     key/index order.
   - Worker count is configurable via `EvalOptions::threads` or
     `NIX_RS_EVAL_THREADS` (defaulting to available CPU parallelism).

## Consequences

Single-threaded (`threads = 1`) and multi-threaded (`threads = N`) evaluations
produce bit-for-bit identical plain Nix output (including `«repeated»` sharing
identity), JSON output, derivation `.drv`/output paths, and deterministic
first-error diagnostics. On a 4-core host, parallel evaluation of a 64-entry
derivation/hashing attrset achieves ~2.5–2.8x wall-clock speedup while small
expressions incur no thread-pool startup overhead.

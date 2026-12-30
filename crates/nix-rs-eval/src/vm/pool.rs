//! Range-bisecting work-stealing thread pool for parallel thunk evaluation.
//!
//! Workers are spawned lazily inside a `std::thread::scope` on the first
//! parallel batch so small expressions pay zero thread-spawning overhead.

use super::heap::ArenaId;
use super::{SharedState, Value, WorkerVm};
use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, RwLock};
use std::thread::Scope;
use std::time::Duration;

#[derive(Clone, Copy, Debug)]
pub(super) enum BatchKind {
    /// Force each item to weak head normal form (`builtins.parallel`, lists).
    Whnf,
    /// Force each item (and shallow children / derivation `outPath`) for rendering.
    DeepRender { json: bool, max_depth: u8 },
    /// Force each `{ name, value }` entry and its `name` attribute for `listToAttrs`.
    ListToAttrs,
}

struct WorkRange {
    batch_id: u64,
    batch: Arc<Batch>,
    start: usize,
    end: usize,
}

pub(super) struct Batch {
    pub(super) items: Vec<Value>,
    pub(super) kind: BatchKind,
    pub(super) ancestors: Vec<ArenaId>,
    remaining: AtomicUsize,
    active_workers: AtomicU64,
    done_lock: Mutex<()>,
    done_cv: Condvar,
}

impl Batch {
    fn new(items: Vec<Value>, kind: BatchKind, ancestors: Vec<ArenaId>) -> Self {
        let len = items.len();
        Self {
            items,
            kind,
            ancestors,
            remaining: AtomicUsize::new(len),
            active_workers: AtomicU64::new(0),
            done_lock: Mutex::new(()),
            done_cv: Condvar::new(),
        }
    }

    #[inline]
    pub(super) fn active_workers_mask(&self) -> u64 {
        self.active_workers.load(Ordering::SeqCst)
    }

    #[inline]
    fn finish_n(&self, count: usize) {
        if self.remaining.fetch_sub(count, Ordering::AcqRel) == count {
            let _guard = self
                .done_lock
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            self.done_cv.notify_all();
        }
    }
}

/// RAII guard ensuring a worker clears its `active_workers` bit and decrements
/// `batch.remaining` by the chunk size even if evaluation unwinds.
#[must_use]
struct ChunkGuard<'a> {
    batch: &'a Batch,
    worker_bit: u64,
    count: usize,
}

impl<'a> ChunkGuard<'a> {
    #[inline]
    fn enter(batch: &'a Batch, worker_id: usize, count: usize) -> Self {
        let worker_bit = 1u64 << worker_id;
        batch.active_workers.fetch_or(worker_bit, Ordering::SeqCst);
        Self {
            batch,
            worker_bit,
            count,
        }
    }
}

impl Drop for ChunkGuard<'_> {
    #[inline]
    fn drop(&mut self) {
        self.batch
            .active_workers
            .fetch_and(!self.worker_bit, Ordering::SeqCst);
        self.batch.finish_n(self.count);
    }
}

/// Choose a chunk size that amortizes synchronization for large homogeneous
/// batches while tapering down to 1 for small or tail ranges (e.g. derivations).
#[inline]
const fn chunk_size_for(range_len: usize) -> usize {
    if range_len <= 16 {
        1
    } else {
        let c = range_len / 8;
        if c > 32 {
            32
        } else {
            c
        }
    }
}

#[repr(align(64))]
struct WorkDeque {
    queue: Mutex<VecDeque<WorkRange>>,
}

impl WorkDeque {
    fn new() -> Self {
        Self {
            queue: Mutex::new(VecDeque::new()),
        }
    }

    fn push_back(&self, range: WorkRange) {
        let mut queue = self
            .queue
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        assert!(range.start < range.end && range.end <= range.batch.items.len());
        assert!(queue.len() < crate::limits::MAX_WORK);
        queue.push_back(range);
    }

    /// Pop an adaptive chunk from the back of our own deque (LIFO for cache locality).
    /// If `only_batch` is `Some(id)`, only pop from ranges matching `id`.
    fn pop_chunk(&self, only_batch: Option<u64>) -> Option<WorkRange> {
        let mut q = self
            .queue
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let pos = match only_batch {
            None => q.len().checked_sub(1)?,
            Some(target) => q.iter().rposition(|r| r.batch_id == target)?,
        };
        let len = q[pos].end - q[pos].start;
        let take = chunk_size_for(len);
        if take >= len {
            q.remove(pos)
        } else {
            let range = &mut q[pos];
            let chunk = WorkRange {
                batch_id: range.batch_id,
                batch: Arc::clone(&range.batch),
                start: range.start,
                end: range.start + take,
            };
            range.start += take;
            Some(chunk)
        }
    }

    /// Steal the upper half of the oldest matching range (FIFO) to balance load
    /// in O(log N) steals. Uses `try_lock` during optimistic stealing and
    /// blocking `lock` on the final scan before parking.
    fn steal_half(&self, only_batch: Option<u64>, blocking: bool) -> Option<WorkRange> {
        let mut q = if blocking {
            self.queue
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
        } else {
            self.queue.try_lock().ok()?
        };
        let pos = match only_batch {
            None => {
                if q.is_empty() {
                    return None;
                }
                0
            }
            Some(target) => q.iter().position(|r| r.batch_id == target)?,
        };
        let len = q[pos].end - q[pos].start;
        if len >= 2 {
            let mid = q[pos].start + len / 2;
            let stolen = WorkRange {
                batch_id: q[pos].batch_id,
                batch: Arc::clone(&q[pos].batch),
                start: mid,
                end: q[pos].end,
            };
            q[pos].end = mid;
            Some(stolen)
        } else {
            q.remove(pos)
        }
    }
}

pub(super) struct WorkStealingPool {
    num_workers: usize,
    deques: Box<[WorkDeque]>,
    next_batch_id: AtomicU64,
    /// Live batches indexed by strictly monotonic `batch_id` (zero ABA risk).
    active_batches: RwLock<Vec<(u64, Arc<Batch>)>>,
    spawned: AtomicBool,
    spawn_lock: Mutex<()>,
    shutdown: AtomicBool,
    wake_gen: AtomicU64,
    wake_lock: Mutex<()>,
    wake_cv: Condvar,
}

impl WorkStealingPool {
    pub(super) fn new(num_workers: usize) -> Self {
        let deques = (0..num_workers).map(|_| WorkDeque::new()).collect();
        Self {
            num_workers,
            deques,
            next_batch_id: AtomicU64::new(1),
            active_batches: RwLock::new(Vec::new()),
            spawned: AtomicBool::new(false),
            spawn_lock: Mutex::new(()),
            shutdown: AtomicBool::new(false),
            wake_gen: AtomicU64::new(0),
            wake_lock: Mutex::new(()),
            wake_cv: Condvar::new(),
        }
    }

    #[inline]
    pub(super) fn num_workers(&self) -> usize {
        self.num_workers
    }

    #[inline]
    pub(super) fn batch_active_workers(&self, batch_id: u64) -> u64 {
        let batches = self
            .active_batches
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        batches
            .iter()
            .find(|(id, _)| *id == batch_id)
            .map_or(0, |(_, b)| b.active_workers_mask())
    }

    fn register_batch(&self, batch: Arc<Batch>) -> u64 {
        let id = self.next_batch_id.fetch_add(1, Ordering::Relaxed);
        let mut batches = self
            .active_batches
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        assert!(batches.len() < crate::limits::MAX_WORK);
        batches.push((id, batch));
        id
    }

    fn unregister_batch(&self, batch_id: u64) {
        let mut batches = self
            .active_batches
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(pos) = batches.iter().position(|(id, _)| *id == batch_id) {
            batches.swap_remove(pos);
        }
    }

    #[inline]
    fn notify_workers(&self) {
        let _guard = self
            .wake_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        self.wake_gen.fetch_add(1, Ordering::Release);
        self.wake_cv.notify_all();
    }

    pub(super) fn shutdown(&self) {
        self.shutdown.store(true, Ordering::Release);
        self.notify_workers();
    }

    /// Lazily spawn worker threads `1..num_workers` inside the evaluation scope.
    fn ensure_spawned<'scope, 'a>(
        &self,
        shared: &'scope SharedState<'a>,
        scope: &'scope Scope<'scope, 'a>,
    ) {
        if self.num_workers <= 1 || self.spawned.load(Ordering::Acquire) {
            return;
        }
        let _guard = self
            .spawn_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if self.spawned.load(Ordering::Relaxed) {
            return;
        }
        for worker_id in 1..self.num_workers {
            scope.spawn(move || {
                worker_loop(shared, scope, worker_id);
            });
        }
        self.spawned.store(true, Ordering::Release);
    }

    fn try_steal(
        &self,
        thief: usize,
        only_batch: Option<u64>,
        blocking: bool,
    ) -> Option<WorkRange> {
        let n = self.num_workers;
        for offset in 1..n {
            let victim = (thief + offset) % n;
            if let Some(range) = self.deques[victim].steal_half(only_batch, blocking) {
                return Some(range);
            }
        }
        None
    }

    /// Submit a parallel batch from `worker` and help execute items from that
    /// batch (and only that batch, avoiding false recursion cycles) until all
    /// items complete.
    pub(super) fn submit_and_wait<'scope, 'a>(
        &self,
        worker: &mut WorkerVm<'scope, 'a>,
        items: Vec<Value>,
        kind: BatchKind,
    ) {
        if items.is_empty() {
            return;
        }
        if self.num_workers <= 1 || items.len() == 1 {
            for item in items {
                worker.run_batch_item(item, kind);
            }
            return;
        }

        self.ensure_spawned(worker.shared, worker.scope);

        let len = items.len();
        let mut ancestors =
            Vec::with_capacity(worker.ancestor_thunks.len() + worker.owned_thunks.len());
        ancestors.extend_from_slice(&worker.ancestor_thunks);
        ancestors.extend_from_slice(&worker.owned_thunks);
        let batch = Arc::new(Batch::new(items, kind, ancestors));
        let batch_id = self.register_batch(Arc::clone(&batch));

        let worker_id = worker.worker_id;
        self.deques[worker_id].push_back(WorkRange {
            batch_id,
            batch: Arc::clone(&batch),
            start: 0,
            end: len,
        });
        self.notify_workers();

        // Execute items strictly from our own batch until none remain.
        loop {
            if let Some(chunk) = self.deques[worker_id].pop_chunk(Some(batch_id)) {
                execute_local_chunk(worker, &chunk.batch, chunk.start, chunk.end);
                continue;
            }
            if batch.remaining.load(Ordering::Acquire) == 0 {
                break;
            }
            // Try to steal back unfinished ranges of *this* batch from peers.
            if let Some(mut stolen) = self.try_steal(worker_id, Some(batch_id), false) {
                let take = chunk_size_for(stolen.end - stolen.start);
                let start = stolen.start;
                let end = start + take;
                let b = Arc::clone(&stolen.batch);
                stolen.start = end;
                if stolen.start < stolen.end {
                    self.deques[worker_id].push_back(stolen);
                }
                execute_local_chunk(worker, &b, start, end);
                continue;
            }
            // Blocking final scan before parking so no unclaimed range is missed.
            if let Some(mut stolen) = self.try_steal(worker_id, Some(batch_id), true) {
                let take = chunk_size_for(stolen.end - stolen.start);
                let start = stolen.start;
                let end = start + take;
                let b = Arc::clone(&stolen.batch);
                stolen.start = end;
                if stolen.start < stolen.end {
                    self.deques[worker_id].push_back(stolen);
                }
                execute_local_chunk(worker, &b, start, end);
                continue;
            }
            // All remaining items are actively running on other workers.
            worker
                .shared
                .heap
                .wait_graph
                .set_waiting_batch(worker_id, batch_id);
            let mut guard = batch
                .done_lock
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if batch.remaining.load(Ordering::Acquire) > 0 {
                guard = batch
                    .done_cv
                    .wait_timeout(guard, Duration::from_millis(2))
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .0;
            }
            drop(guard);
            worker.shared.heap.wait_graph.clear(worker_id);
            if batch.remaining.load(Ordering::Acquire) == 0 {
                break;
            }
        }

        self.unregister_batch(batch_id);
    }
}

/// Ensures pool threads are always signaled to exit when the evaluation scope
/// returns (whether normally, on error, or on panic).
#[must_use]
pub(super) struct PoolShutdownGuard<'a>(pub(super) &'a WorkStealingPool);

impl Drop for PoolShutdownGuard<'_> {
    fn drop(&mut self) {
        self.0.shutdown();
    }
}

fn worker_loop<'scope, 'a>(
    shared: &'scope SharedState<'a>,
    scope: &'scope Scope<'scope, 'a>,
    worker_id: usize,
) {
    let mut worker = WorkerVm::new_worker(shared, scope, worker_id);
    let pool = &shared.pool;

    loop {
        if let Some(chunk) = pool.deques[worker_id].pop_chunk(None) {
            execute_stolen_chunk(&mut worker, &chunk.batch, chunk.start, chunk.end);
            continue;
        }

        let gen_before = pool.wake_gen.load(Ordering::Acquire);
        if let Some(mut stolen) = pool.try_steal(worker_id, None, false) {
            let take = chunk_size_for(stolen.end - stolen.start);
            let start = stolen.start;
            let end = start + take;
            let b = Arc::clone(&stolen.batch);
            stolen.start = end;
            if stolen.start < stolen.end {
                pool.deques[worker_id].push_back(stolen);
            }
            execute_stolen_chunk(&mut worker, &b, start, end);
            continue;
        }

        if pool.shutdown.load(Ordering::Acquire) {
            break;
        }

        let mut guard = pool
            .wake_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        while !pool.shutdown.load(Ordering::Acquire)
            && pool.wake_gen.load(Ordering::Acquire) == gen_before
        {
            guard = pool
                .wake_cv
                .wait(guard)
                .unwrap_or_else(std::sync::PoisonError::into_inner);
        }
        if pool.shutdown.load(Ordering::Acquire) {
            break;
        }
    }
}

fn execute_local_chunk(worker: &mut WorkerVm<'_, '_>, batch: &Batch, start: usize, end: usize) {
    let _guard = ChunkGuard::enter(batch, worker.worker_id, end - start);
    for idx in start..end {
        worker.run_batch_item(batch.items[idx], batch.kind);
    }
}

fn execute_stolen_chunk(worker: &mut WorkerVm<'_, '_>, batch: &Batch, start: usize, end: usize) {
    let _guard = ChunkGuard::enter(batch, worker.worker_id, end - start);
    let ancestor_base = worker.ancestor_thunks.len();
    worker.ancestor_thunks.extend_from_slice(&batch.ancestors);
    for idx in start..end {
        worker.run_batch_item(batch.items[idx], batch.kind);
    }
    worker.ancestor_thunks.truncate(ancestor_base);
}

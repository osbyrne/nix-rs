//! Thread-safe sharded arenas, lock-free atomic thunks, and wait-graph cycle
//! detection for parallel Nix evaluation without a global GC lock.

use super::{Attrs, Closure, Value};
use super::context::NixString;
use nix_rs_core::{derivation::Derivation, StorePath};
use std::cell::UnsafeCell;
use std::collections::BTreeMap;
use std::mem::MaybeUninit;
use std::path::PathBuf;
use std::sync::atomic::{AtomicPtr, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, RwLock};

/// Maximum number of concurrent worker shards (fits cleanly in a u64 bitmask).
pub(super) const MAX_WORKERS: usize = 64;

/// Sentinel worker ID indicating no worker owns a thunk.
pub(super) const NO_WORKER: u16 = u16::MAX;

/// Atomic thunk states (bits 0..8 of `AtomicThunk::state_owner`).
pub(super) const STATE_UNEVALUATED: u8 = 0;
pub(super) const STATE_PENDING: u8 = 1;
pub(super) const STATE_AWAITED: u8 = 2;
pub(super) const STATE_EVALUATED: u8 = 3;
pub(super) const STATE_FAILED: u8 = 4;

const INDEX_BITS: u32 = 40;
const INDEX_MASK: u64 = (1u64 << INDEX_BITS) - 1;

/// Compact handle into a [ShardedArena]: top bits store the owning shard,
/// bottom 40 bits store the monotonic per-shard index.
/// Shard 0 indices equal their raw integer value, preserving direct lookup
/// for pre-loaded `Program::strings` symbols.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(super) struct ArenaId(pub(super) u64);

impl ArenaId {
    #[inline]
    pub(super) const fn new(shard: usize, index: usize) -> Self {
        debug_assert!(shard < MAX_WORKERS);
        debug_assert!((index as u64) <= INDEX_MASK);
        Self(((shard as u64) << INDEX_BITS) | (index as u64))
    }

    #[inline]
    pub(super) const fn from_shard0(index: usize) -> Self {
        Self(index as u64)
    }

    #[inline]
    pub(super) const fn shard(self) -> usize {
        (self.0 >> INDEX_BITS) as usize
    }

    #[inline]
    pub(super) const fn index(self) -> usize {
        (self.0 & INDEX_MASK) as usize
    }

    #[inline]
    pub(super) const fn offset(self, delta: usize) -> Self {
        Self(self.0 + delta as u64)
    }
}

// Power-of-two segmented storage per shard:
//   bucket 0: cap 64  -> [0, 64)
//   bucket 1: cap 64  -> [64, 128)
//   bucket 2: cap 128 -> [128, 256)
//   bucket k: cap 64 << (k - 1)
// 28 buckets cover 64 << 26 = 4+ billion items per shard.
const BASE_SHIFT: usize = 6;
const BASE_CAP: usize = 1 << BASE_SHIFT;
const NUM_BUCKETS: usize = 28;

#[inline]
const fn bucket_location(index: usize) -> (usize, usize) {
    if index < BASE_CAP {
        (0, index)
    } else {
        let msb = (usize::BITS - 1 - index.leading_zeros()) as usize;
        let bucket = msb - (BASE_SHIFT - 1);
        let offset = index - (1usize << msb);
        (bucket, offset)
    }
}

#[inline]
const fn bucket_cap(bucket: usize) -> usize {
    if bucket == 0 {
        BASE_CAP
    } else {
        BASE_CAP << (bucket - 1)
    }
}

/// One single-writer, multi-reader segmented arena shard, cache-line padded
/// to eliminate false sharing between adjacent workers.
#[repr(align(64))]
struct Shard<T> {
    buckets: [AtomicPtr<UnsafeCell<MaybeUninit<T>>>; NUM_BUCKETS],
    len: AtomicUsize,
}

impl<T> Shard<T> {
    fn new() -> Self {
        Self {
            buckets: std::array::from_fn(|_| AtomicPtr::new(std::ptr::null_mut())),
            len: AtomicUsize::new(0),
        }
    }

    #[inline]
    fn ensure_bucket(&self, bucket: usize) -> *mut UnsafeCell<MaybeUninit<T>> {
        let ptr = self.buckets[bucket].load(Ordering::Relaxed);
        if !ptr.is_null() {
            return ptr;
        }
        let cap = bucket_cap(bucket);
        let mut vec: Vec<UnsafeCell<MaybeUninit<T>>> = Vec::with_capacity(cap);
        for _ in 0..cap {
            vec.push(UnsafeCell::new(MaybeUninit::uninit()));
        }
        let boxed = vec.into_boxed_slice();
        let raw = Box::into_raw(boxed) as *mut UnsafeCell<MaybeUninit<T>>;
        self.buckets[bucket].store(raw, Ordering::Release);
        raw
    }

    /// Push one element. Caller MUST guarantee exclusive writer access to this shard.
    #[inline]
    fn push(&self, value: T) -> usize {
        let index = self.len.load(Ordering::Relaxed);
        let (bucket, offset) = bucket_location(index);
        let base = self.ensure_bucket(bucket);
        // SAFETY: `offset < bucket_cap(bucket)` by `bucket_location`, `base` points
        // to an allocated bucket of that capacity, and single-writer ownership of
        // this shard guarantees exclusive write access to the uninitialized slot
        // before `self.len` is published with `Ordering::Release`.
        unsafe {
            (*base.add(offset)).get().write(MaybeUninit::new(value));
        }
        self.len.store(index + 1, Ordering::Release);
        index
    }

    /// Push `count` items produced by `make`. Caller MUST guarantee exclusive writer access.
    #[inline]
    fn push_n(&self, count: usize, mut make: impl FnMut() -> T) -> usize {
        let start = self.len.load(Ordering::Relaxed);
        for i in 0..count {
            let idx = start + i;
            let (bucket, offset) = bucket_location(idx);
            let base = self.ensure_bucket(bucket);
            // SAFETY: `offset < bucket_cap(bucket)` by `bucket_location`, `base`
            // points to an allocated bucket of that capacity, and single-writer
            // ownership of this shard guarantees exclusive access to each
            // uninitialized slot prior to the `Ordering::Release` store of `len`.
            unsafe {
                (*base.add(offset)).get().write(MaybeUninit::new(make()));
            }
        }
        self.len.store(start + count, Ordering::Release);
        start
    }

    /// Lock-free read of an initialized element from any thread.
    #[inline]
    fn get(&self, index: usize) -> &T {
        let (bucket, offset) = bucket_location(index);
        let base = self.buckets[bucket].load(Ordering::Acquire);
        debug_assert!(!base.is_null(), "arena index {index} out of bounds");
        // SAFETY: `index` came from a previously returned `ArenaId` whose
        // publication synchronized-with `push`/`push_n`, and `buckets[bucket]`
        // was loaded with `Ordering::Acquire`, so `base.add(offset)` is in-bounds,
        // fully initialized, and never relocated for the lifetime of `self`.
        unsafe { (*(*base.add(offset)).get()).assume_init_ref() }
    }
}

impl<T> Drop for Shard<T> {
    fn drop(&mut self) {
        let len = *self.len.get_mut();
        for b in 0..NUM_BUCKETS {
            let ptr = *self.buckets[b].get_mut();
            if ptr.is_null() {
                break;
            }
            let cap = bucket_cap(b);
            let start = if b == 0 { 0 } else { BASE_CAP << (b - 1) };
            let init_count = len.saturating_sub(start).min(cap);
            let slice_ptr = std::ptr::slice_from_raw_parts_mut(ptr, cap);
            // SAFETY: `ptr` was allocated in `ensure_bucket` via
            // `Box::into_raw(vec.into_boxed_slice())` with length `cap`, and
            // `&mut self` guarantees exclusive ownership during `Drop`.
            let boxed = unsafe { Box::from_raw(slice_ptr) };
            for slot in &boxed[..init_count] {
                // SAFETY: Indices `0..init_count` in bucket `b` were initialized
                // by `push`/`push_n` and are dropped exactly once here.
                unsafe {
                    (*slot.get()).assume_init_drop();
                }
            }
        }
    }
}

/// Lock-free multi-reader, per-worker single-writer segmented arena.
/// Existing items never relocate, and destruction is flat O(N).
pub(super) struct ShardedArena<T> {
    shards: Box<[Shard<T>]>,
}

// SAFETY: Each shard is written exclusively by its owning worker thread
// (single writer), and published pointers use Release/Acquire ordering so
// concurrent readers only observe fully initialized `T: Sync` values.
unsafe impl<T: Send + Sync> Sync for ShardedArena<T> {}
unsafe impl<T: Send> Send for ShardedArena<T> {}

impl<T> ShardedArena<T> {
    pub(super) fn new(num_workers: usize) -> Self {
        let shards = (0..num_workers).map(|_| Shard::new()).collect();
        Self { shards }
    }

    #[inline]
    pub(super) fn push(&self, shard: usize, value: T) -> ArenaId {
        let index = self.shards[shard].push(value);
        ArenaId::new(shard, index)
    }

    #[inline]
    pub(super) fn push_n(&self, shard: usize, count: usize, make: impl FnMut() -> T) -> ArenaId {
        let index = self.shards[shard].push_n(count, make);
        ArenaId::new(shard, index)
    }

    /// Allocate one slot on `shard`, passing its reserved `ArenaId` to `make` so
    /// self-referential structures (e.g. `builtins.builtins`) can be built without
    /// post-publication mutation. `make` must not allocate from this arena's `shard`.
    #[inline]
    pub(super) fn push_cyclic(&self, shard: usize, make: impl FnOnce(ArenaId) -> T) -> ArenaId {
        let index = self.shards[shard].len.load(Ordering::Relaxed);
        let id = ArenaId::new(shard, index);
        let value = make(id);
        let actual = self.shards[shard].push(value);
        assert_eq!(actual, index, "push_cyclic callback re-entered same shard");
        id
    }

    /// Reserve `count` consecutive slots on `shard`, passing their `ArenaId`s to
    /// `make` so mutually-referential structures (e.g. multi-output derivations)
    /// can be initialized safely. `make` must not allocate from this arena's `shard`.
    pub(super) fn push_n_cyclic(
        &self,
        shard: usize,
        count: usize,
        make: impl FnOnce(&[ArenaId]) -> Vec<T>,
    ) -> Vec<ArenaId> {
        let start = self.shards[shard].len.load(Ordering::Relaxed);
        let ids: Vec<ArenaId> = (0..count).map(|i| ArenaId::new(shard, start + i)).collect();
        let values = make(&ids);
        assert_eq!(values.len(), count);
        for (i, value) in values.into_iter().enumerate() {
            let actual = self.shards[shard].push(value);
            assert_eq!(
                actual,
                start + i,
                "push_n_cyclic callback re-entered same shard"
            );
        }
        ids
    }

    #[inline]
    pub(super) fn get(&self, id: ArenaId) -> &T {
        self.shards[id.shard()].get(id.index())
    }
}

/// Attribute set slot stored in `SharedHeap::sets`.
///
/// Safety invariant: an attribute set is only mutated via `as_mut_unshared`
/// by its owning worker while it is still private on that worker's stack
/// (during `NewSet`/`Insert`/`InsertDynamic`/`Overrides`), before its
/// `ArenaId` is ever published to any other thread. After publication, it is
/// read-only across all threads.
pub(super) struct SetSlot(UnsafeCell<Attrs>);

// SAFETY: `Attrs` (`BTreeMap<Arc<str>, Value>`) is `Send + Sync`, and all
// mutation occurs exclusively on the creating worker before publication;
// post-publication access is strictly shared read-only.
unsafe impl Send for SetSlot {}
// SAFETY: See `Send` justification above; concurrent threads only ever obtain
// `&Attrs` via `as_ref` after the owning worker finishes constructing the set.
unsafe impl Sync for SetSlot {}

impl SetSlot {
    #[inline]
    pub(super) fn new(attrs: Attrs) -> Self {
        Self(UnsafeCell::new(attrs))
    }

    #[inline]
    pub(super) fn as_ref(&self) -> &Attrs {
        // SAFETY: Any shared reference to `SetSlot` outside the active
        // construction sequence is read-only; no concurrent `&mut Attrs` exists.
        unsafe { &*self.0.get() }
    }

    /// Return a mutable reference to an attribute set still private to its creator.
    ///
    /// # Safety
    /// Caller must hold exclusive logical ownership of this `SetSlot` (still
    /// private on the creating worker's stack, never published to another
    /// thread) and must not hold any overlapping `&Attrs` reference.
    #[inline]
    #[allow(clippy::mut_from_ref)]
    pub(super) unsafe fn as_mut_unshared(&self) -> &mut Attrs {
        // SAFETY: Caller guarantees exclusive access and no aliasing borrows.
        unsafe { &mut *self.0.get() }
    }
}

/// Lock-free atomic cell holding `Option<Value>` using an even/odd version
/// seqlock over two `AtomicU64` words (100% safe Rust, zero data races).
///
/// `ver_tag` layout:
/// - `0` => uninitialized (`None`)
/// - bits 16..64 => monotonic version counter (odd while writing, even when stable)
/// - bits 0..16 => encoded `Value` tag (plus `Builtin` discriminant for `Partial`)
pub(super) struct EvalCell {
    ver_tag: AtomicU64,
    payload: AtomicU64,
}

impl EvalCell {
    #[inline]
    pub(super) fn empty() -> Self {
        Self {
            ver_tag: AtomicU64::new(0),
            payload: AtomicU64::new(0),
        }
    }

    #[inline]
    pub(super) fn read(&self) -> Option<Value> {
        loop {
            let vt1 = self.ver_tag.load(Ordering::Acquire);
            if vt1 == 0 {
                return None;
            }
            if ((vt1 >> 16) & 1) != 0 {
                std::hint::spin_loop();
                continue;
            }
            let payload = self.payload.load(Ordering::Acquire);
            let vt2 = self.ver_tag.load(Ordering::Acquire);
            if vt1 == vt2 {
                return Some(Value::decode((vt1 & 0xFFFF) as u16, payload));
            }
        }
    }

    /// Write a value into the cell. Local frame cells are written only by the
    /// thread executing that frame (`call`, `Init`, `InitDefault`), so plain
    /// Release stores suffice while keeping concurrent reads 100% atomic.
    #[inline]
    pub(super) fn write(&self, value: Value) {
        let (tag, payload) = value.encode();
        let old = self.ver_tag.load(Ordering::Relaxed);
        let writing_ver = (old >> 16) + 1; // odd
        self.ver_tag.store(writing_ver << 16, Ordering::Release);
        self.payload.store(payload, Ordering::Release);
        let done_ver = writing_ver + 1; // even
        self.ver_tag
            .store((done_ver << 16) | (tag as u64), Ordering::Release);
    }

    #[inline]
    pub(super) fn write_if_empty(&self, value: Value) {
        if self.ver_tag.load(Ordering::Relaxed) != 0 {
            return;
        }
        self.write(value);
    }
}

/// Unevaluated thunk body.
#[derive(Clone, Copy)]
pub(super) enum ThunkExpr {
    SourceHash(usize, bool),
    Suspended(Closure),
    Apply(Value, Value),
    Apply2(Value, Value, Value),
    Select(Value, ArenaId),
}

enum ThunkPayload {
    Unevaluated(ThunkExpr),
    Evaluated(Value),
    Failed(u32, u32, Arc<str>, bool),
}

/// Result of attempting to claim or read an [AtomicThunk].
pub(super) enum ClaimResult {
    /// Current worker won `Unevaluated -> Pending` and must evaluate `ThunkExpr`.
    Claimed(ThunkExpr),
    /// Already evaluated to a WHNF value.
    Evaluated(Value),
    /// Previously failed with `(program_id, source_offset, error_message, catchable)`.
    Failed(u32, u32, Arc<str>, bool),
    /// Currently being evaluated by another worker (`owner` worker ID).
    InProgress(u16),
}

/// Lock-free thunk supporting atomic state transitions:
/// `Unevaluated -> Pending -> Awaited -> Evaluated | Failed`.
///
/// `state_owner` packs `state: u8` in bits `0..8` and `owner: u16` in bits `8..24`.
pub(super) struct AtomicThunk {
    state_owner: AtomicU32,
    payload: UnsafeCell<ThunkPayload>,
}

// SAFETY: Access to `payload` is strictly synchronized by `state_owner`:
// - Initially `Unevaluated`: read exclusively by the single CAS winner of
//   `Unevaluated -> Pending`.
// - Written exclusively by that same owner before Release-swapping to
//   `Evaluated` or `Failed`.
// - After `Evaluated` or `Failed`, `payload` is immutable and read only after
//   an Acquire load observes the terminal state.
unsafe impl Send for AtomicThunk {}
unsafe impl Sync for AtomicThunk {}

#[inline]
const fn pack_state_owner(state: u8, owner: u16) -> u32 {
    (state as u32) | ((owner as u32) << 8)
}

#[inline]
const fn unpack_state(raw: u32) -> u8 {
    (raw & 0xFF) as u8
}

#[inline]
const fn unpack_owner(raw: u32) -> u16 {
    ((raw >> 8) & 0xFFFF) as u16
}

impl AtomicThunk {
    #[inline]
    pub(super) fn new(expr: ThunkExpr) -> Self {
        Self {
            state_owner: AtomicU32::new(pack_state_owner(STATE_UNEVALUATED, NO_WORKER)),
            payload: UnsafeCell::new(ThunkPayload::Unevaluated(expr)),
        }
    }

    #[inline]
    pub(super) fn is_unevaluated(&self) -> bool {
        unpack_state(self.state_owner.load(Ordering::Relaxed)) == STATE_UNEVALUATED
    }

    #[inline]
    pub(super) fn owner(&self) -> u16 {
        unpack_owner(self.state_owner.load(Ordering::Acquire))
    }

    /// Fast lock-free check for already-finished thunks.
    #[inline]
    pub(super) fn try_read_finished(
        &self,
    ) -> Option<std::result::Result<Value, (u32, u32, Arc<str>, bool)>> {
        let st = unpack_state(self.state_owner.load(Ordering::Acquire));
        match st {
            // SAFETY: `Acquire` load observed `STATE_EVALUATED`, synchronizing
            // with `finish_ok`'s `AcqRel` swap; `payload` is now immutable.
            STATE_EVALUATED => match unsafe { &*self.payload.get() } {
                ThunkPayload::Evaluated(v) => Some(Ok(*v)),
                _ => unreachable!(),
            },
            // SAFETY: `Acquire` load observed `STATE_FAILED`, synchronizing
            // with `finish_err`'s `AcqRel` swap; `payload` is now immutable.
            STATE_FAILED => match unsafe { &*self.payload.get() } {
                ThunkPayload::Failed(prog, offset, msg, catchable) => {
                    Some(Err((*prog, *offset, msg.clone(), *catchable)))
                }
                _ => unreachable!(),
            },
            _ => None,
        }
    }

    /// Attempt to read a finished value or claim an unevaluated thunk for `worker_id`.
    #[inline]
    pub(super) fn try_claim(&self, worker_id: usize) -> ClaimResult {
        let mut cur = self.state_owner.load(Ordering::Acquire);
        loop {
            match unpack_state(cur) {
                STATE_EVALUATED => {
                    // SAFETY: `Acquire` load observed `STATE_EVALUATED`;
                    // `payload` was finalized by `finish_ok` and is immutable.
                    return match unsafe { &*self.payload.get() } {
                        ThunkPayload::Evaluated(v) => ClaimResult::Evaluated(*v),
                        _ => unreachable!(),
                    };
                }
                STATE_FAILED => {
                    // SAFETY: `Acquire` load observed `STATE_FAILED`;
                    // `payload` was finalized by `finish_err` and is immutable.
                    return match unsafe { &*self.payload.get() } {
                        ThunkPayload::Failed(prog, offset, msg, catchable) => {
                            ClaimResult::Failed(*prog, *offset, msg.clone(), *catchable)
                        }
                        _ => unreachable!(),
                    };
                }
                STATE_UNEVALUATED => {
                    let desired = pack_state_owner(STATE_PENDING, worker_id as u16);
                    match self.state_owner.compare_exchange_weak(
                        cur,
                        desired,
                        Ordering::AcqRel,
                        Ordering::Acquire,
                    ) {
                        Ok(_) => {
                            // SAFETY: This worker won the unique CAS from
                            // `STATE_UNEVALUATED -> STATE_PENDING`, so it has
                            // exclusive access to `payload` until `finish_ok`
                            // or `finish_err` transitions to a terminal state.
                            let expr = match unsafe { &*self.payload.get() } {
                                ThunkPayload::Unevaluated(e) => *e,
                                _ => unreachable!(),
                            };
                            return ClaimResult::Claimed(expr);
                        }
                        Err(actual) => cur = actual,
                    }
                }
                STATE_PENDING | STATE_AWAITED => {
                    return ClaimResult::InProgress(unpack_owner(cur));
                }
                _ => unreachable!(),
            }
        }
    }

    /// Transition `Pending -> Awaited`, preserving the current `owner`.
    /// Returns `Ok(owner)` if the thunk is now `Awaited`, or `Err(state)` if it
    /// transitioned to a terminal state before we could mark it awaited.
    #[inline]
    pub(super) fn mark_awaited(&self) -> std::result::Result<u16, u8> {
        let mut cur = self.state_owner.load(Ordering::Acquire);
        loop {
            let st = unpack_state(cur);
            let owner = unpack_owner(cur);
            match st {
                STATE_AWAITED => return Ok(owner),
                STATE_PENDING => {
                    let desired = pack_state_owner(STATE_AWAITED, owner);
                    match self.state_owner.compare_exchange_weak(
                        cur,
                        desired,
                        Ordering::AcqRel,
                        Ordering::Acquire,
                    ) {
                        Ok(_) => return Ok(owner),
                        Err(actual) => cur = actual,
                    }
                }
                other => return Err(other),
            }
        }
    }

    /// Publish a successful result. Returns `true` if waiters were parked (`STATE_AWAITED`).
    #[inline]
    pub(super) fn finish_ok(&self, value: Value) -> bool {
        // SAFETY: Only the single owner that won `try_claim` calls `finish_ok`,
        // while the thunk is in `Pending`/`Awaited` and no other thread may read
        // `payload`; the subsequent `AcqRel` swap publishes the write.
        unsafe {
            *self.payload.get() = ThunkPayload::Evaluated(value);
        }
        let prev = self.state_owner.swap(
            pack_state_owner(STATE_EVALUATED, NO_WORKER),
            Ordering::AcqRel,
        );
        unpack_state(prev) == STATE_AWAITED
    }

    /// Publish a failure result. Returns `true` if waiters were parked (`STATE_AWAITED`).
    #[inline]
    pub(super) fn finish_err(
        &self,
        program: u32,
        offset: u32,
        message: Arc<str>,
        catchable: bool,
    ) -> bool {
        // SAFETY: Only the single owner that won `try_claim` calls `finish_err`,
        // while the thunk is in `Pending`/`Awaited` and no other thread may read
        // `payload`; the subsequent `AcqRel` swap publishes the write.
        unsafe {
            *self.payload.get() = ThunkPayload::Failed(program, offset, message, catchable);
        }
        let prev = self.state_owner.swap(
            pack_state_owner(STATE_FAILED, NO_WORKER),
            Ordering::AcqRel,
        );
        unpack_state(prev) == STATE_AWAITED
    }
}

/// Striped condition-variable table so `AtomicThunk` itself stays compact and
/// uncontended evaluations never touch a mutex.
const NUM_WAIT_STRIPES: usize = 64;

#[repr(align(64))]
pub(super) struct WaitStripe {
    pub(super) mutex: Mutex<()>,
    pub(super) cv: Condvar,
}

impl WaitStripe {
    fn new() -> Self {
        Self {
            mutex: Mutex::new(()),
            cv: Condvar::new(),
        }
    }
}

/// Lock-free wait-for graph tracking what each worker is currently waiting on
/// (`NotWaiting`, `WaitingOnThunk(ArenaId)`, or `WaitingOnBatch(batch_id)`).
/// Enables exact O(num_workers) cross-thread infinite-recursion detection.
#[repr(align(64))]
struct WorkerWaitSlot(AtomicU64);

const WAIT_NONE: u64 = 0;
const WAIT_THUNK: u64 = 1;
const WAIT_BATCH: u64 = 2;
const WAIT_KIND_MASK: u64 = 3;

pub(super) struct WaitGraph {
    slots: Box<[WorkerWaitSlot]>,
}

impl WaitGraph {
    pub(super) fn new(num_workers: usize) -> Self {
        let slots = (0..num_workers)
            .map(|_| WorkerWaitSlot(AtomicU64::new(WAIT_NONE)))
            .collect();
        Self { slots }
    }

    #[inline]
    pub(super) fn set_waiting_thunk(&self, worker: usize, thunk: ArenaId) {
        self.slots[worker]
            .0
            .store((thunk.0 << 2) | WAIT_THUNK, Ordering::SeqCst);
    }

    #[inline]
    pub(super) fn set_waiting_batch(&self, worker: usize, batch_id: u64) {
        self.slots[worker]
            .0
            .store((batch_id << 2) | WAIT_BATCH, Ordering::SeqCst);
    }

    #[inline]
    pub(super) fn clear(&self, worker: usize) {
        self.slots[worker].0.store(WAIT_NONE, Ordering::SeqCst);
    }

    /// Returns `true` if `self_worker` waiting on `target_thunk` closes a
    /// directed cycle back to `self_worker` through thunk owners and active
    /// parallel batches.
    pub(super) fn detects_cycle(
        &self,
        self_worker: usize,
        target_thunk: ArenaId,
        thunks: &ShardedArena<AtomicThunk>,
        batch_active_workers: impl Fn(u64) -> u64,
    ) -> bool {
        let start_owner = thunks.get(target_thunk).owner();
        if start_owner == NO_WORKER {
            return false;
        }
        let start_owner = start_owner as usize;
        if start_owner == self_worker {
            return true;
        }

        let num_workers = self.slots.len();
        let mut visited: u64 = 0;
        let mut frontier: u64 = 1u64 << start_owner;

        while frontier != 0 {
            let w = frontier.trailing_zeros() as usize;
            frontier &= !(1u64 << w);
            if w >= num_workers || (visited & (1u64 << w)) != 0 {
                continue;
            }
            visited |= 1u64 << w;

            let raw = self.slots[w].0.load(Ordering::SeqCst);
            match raw & WAIT_KIND_MASK {
                WAIT_NONE => {}
                WAIT_THUNK => {
                    let next_thunk = ArenaId(raw >> 2);
                    let owner = thunks.get(next_thunk).owner();
                    if owner != NO_WORKER {
                        let owner = owner as usize;
                        if owner == self_worker {
                            return true;
                        }
                        if owner < num_workers && (visited & (1u64 << owner)) == 0 {
                            frontier |= 1u64 << owner;
                        }
                    }
                }
                WAIT_BATCH => {
                    let batch_id = raw >> 2;
                    let active = batch_active_workers(batch_id);
                    if (active & (1u64 << self_worker)) != 0 {
                        return true;
                    }
                    frontier |= active & !visited;
                }
                _ => {}
            }
        }
        false
    }
}

/// Shared concurrent heap owned by one `evaluate()` call and accessed lock-free
/// by all workers in the thread pool.
pub(super) struct SharedHeap {
    pub(super) cells: ShardedArena<EvalCell>,
    pub(super) captures: ShardedArena<ArenaId>,
    pub(super) closures: ShardedArena<(Closure, u32)>,
    pub(super) thunks: ShardedArena<AtomicThunk>,
    pub(super) partials: ShardedArena<Vec<Value>>,
    pub(super) namespaces: ShardedArena<(Value, Value)>,
    pub(super) strings: ShardedArena<NixString>,
    pub(super) paths: ShardedArena<PathBuf>,
    pub(super) lists: ShardedArena<Vec<Value>>,
    pub(super) sets: ShardedArena<SetSlot>,
    pub(super) derivations: RwLock<BTreeMap<StorePath, Derivation>>,
    pub(super) copied_paths: RwLock<BTreeMap<StorePath, PathBuf>>,
    pub(super) git_filtered_paths: RwLock<std::collections::BTreeSet<StorePath>>,
    pub(super) text_files: RwLock<BTreeMap<StorePath, Vec<u8>>>,
    wait_stripes: Box<[WaitStripe]>,
    pub(super) wait_graph: WaitGraph,
}

impl SharedHeap {
    pub(super) fn new(num_workers: usize, program_strings: &[Arc<str>]) -> Self {
        let strings = ShardedArena::new(num_workers);
        for s in program_strings {
            strings.push(0, NixString::plain(s.clone()));
        }
        let wait_stripes = (0..NUM_WAIT_STRIPES).map(|_| WaitStripe::new()).collect();
        Self {
            cells: ShardedArena::new(num_workers),
            captures: ShardedArena::new(num_workers),
            closures: ShardedArena::new(num_workers),
            thunks: ShardedArena::new(num_workers),
            partials: ShardedArena::new(num_workers),
            namespaces: ShardedArena::new(num_workers),
            strings,
            paths: ShardedArena::new(num_workers),
            lists: ShardedArena::new(num_workers),
            sets: ShardedArena::new(num_workers),
            derivations: RwLock::new(BTreeMap::new()),
            copied_paths: RwLock::new(BTreeMap::new()),
            git_filtered_paths: RwLock::new(std::collections::BTreeSet::new()),
            text_files: RwLock::new(BTreeMap::new()),
            wait_stripes,
            wait_graph: WaitGraph::new(num_workers),
        }
    }

    #[inline]
    pub(super) fn wait_stripe(&self, id: ArenaId) -> &WaitStripe {
        // Mix shard and index bits so thunks across shards spread evenly.
        let h = id.0.wrapping_mul(0x9E37_79B9_7F4A_7C15);
        let idx = ((h >> 32) ^ h) as usize & (NUM_WAIT_STRIPES - 1);
        &self.wait_stripes[idx]
    }

    #[inline]
    pub(super) fn notify_thunk(&self, id: ArenaId) {
        let stripe = self.wait_stripe(id);
        let _guard = stripe.mutex.lock().unwrap();
        stripe.cv.notify_all();
    }
}

//! Parallel lazy bytecode VM. One evaluation owns a [SharedHeap] of sharded
//! lock-free arenas and a lazy work-stealing thread pool. Values stay compact
//! (<= 16 bytes), thunks transition atomically across threads
//! (`Unevaluated -> Pending -> Awaited -> Evaluated/Failed`), and even cyclic
//! environments have flat destruction with no tracing GC.
#[forbid(unsafe_code)]
mod call;
#[forbid(unsafe_code)]
mod context;
#[forbid(unsafe_code)]
mod derivation;
mod heap;
#[forbid(unsafe_code)]
mod ops;
#[forbid(unsafe_code)]
mod output;
#[forbid(unsafe_code)]
mod pool;

use crate::bytecode::{Capture, Number, Op, Program, Symbol};
use call::{
    AppendContextState, Builtin, ConcatListsState, FilterState, ListToAttrsState,
    ParallelFilterState, RemoveAttrsState,
};
use context::{NixString, StringContext};
use derivation::{DrvBuild, DrvWrapperState};
use heap::{
    ArenaId, AtomicThunk, ClaimResult, EvalCell, SetSlot, SharedHeap, ThunkExpr, MAX_WORKERS,
    STATE_EVALUATED, STATE_FAILED,
};
pub use output::Output;
use pool::{BatchKind, PoolShutdownGuard, WorkStealingPool};
use std::collections::{BTreeMap, HashSet};
use std::path::PathBuf;
use std::sync::Arc;
use std::thread::Scope;
use std::time::Duration;

type Result<T> = std::result::Result<T, String>;
const MAX_WORK: usize = 1_000_000;
type Attrs = BTreeMap<Arc<str>, Value>;

/// Configuration for [evaluate_with_options].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EvalOptions {
    pub output: Output,
    /// Worker thread count: `0` selects available CPU parallelism (capped by
    /// `NIX_RS_EVAL_THREADS` if set), `1` forces single-threaded evaluation.
    pub threads: usize,
}

impl Default for EvalOptions {
    fn default() -> Self {
        Self {
            output: Output::Nix,
            threads: 0,
        }
    }
}

fn resolve_threads(requested: usize) -> usize {
    let n = if requested > 0 {
        requested
    } else if let Ok(raw) = std::env::var("NIX_RS_EVAL_THREADS") {
        raw.trim().parse::<usize>().unwrap_or(0)
    } else {
        0
    };
    let n = if n > 0 {
        n
    } else {
        std::thread::available_parallelism()
            .map(|c| c.get())
            .unwrap_or(1)
    };
    n.clamp(1, MAX_WORKERS)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct CoerceMode {
    coerce_more: bool,
    copy_to_store: bool,
}

impl CoerceMode {
    const INTERPOLATE: Self = Self {
        coerce_more: false,
        copy_to_store: true,
    };
    const TO_STRING: Self = Self {
        coerce_more: true,
        copy_to_store: false,
    };
    const DERIVATION: Self = Self {
        coerce_more: true,
        copy_to_store: true,
    };
    const NO_COPY: Self = Self {
        coerce_more: false,
        copy_to_store: false,
    };
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Value {
    Null,
    Bool(bool),
    Int(i64),
    Float(f64),
    String(ArenaId),
    Path(ArenaId),
    List(ArenaId),
    Set(ArenaId),
    Closure(ArenaId),
    Thunk(ArenaId),
    With(ArenaId),
    Builtin(Builtin),
    Partial(Builtin, ArenaId),
}

impl Value {
    #[inline]
    fn encode(self) -> (u16, u64) {
        match self {
            Self::Null => (0, 0),
            Self::Bool(b) => (1, b as u64),
            Self::Int(i) => (2, i as u64),
            Self::Float(f) => (3, f.to_bits()),
            Self::String(id) => (4, id.0),
            Self::Path(id) => (5, id.0),
            Self::List(id) => (6, id.0),
            Self::Set(id) => (7, id.0),
            Self::Closure(id) => (8, id.0),
            Self::Thunk(id) => (9, id.0),
            Self::With(id) => (10, id.0),
            Self::Builtin(b) => (11, b as u64),
            Self::Partial(b, id) => (12 | ((b as u16) << 8), id.0),
        }
    }

    #[inline]
    fn decode(tag: u16, payload: u64) -> Self {
        match tag & 0xFF {
            0 => Self::Null,
            1 => Self::Bool(payload != 0),
            2 => Self::Int(payload as i64),
            3 => Self::Float(f64::from_bits(payload)),
            4 => Self::String(ArenaId(payload)),
            5 => Self::Path(ArenaId(payload)),
            6 => Self::List(ArenaId(payload)),
            7 => Self::Set(ArenaId(payload)),
            8 => Self::Closure(ArenaId(payload)),
            9 => Self::Thunk(ArenaId(payload)),
            10 => Self::With(ArenaId(payload)),
            11 => Self::Builtin(Builtin::from_u8(payload as u8)),
            12 => Self::Partial(Builtin::from_u8((tag >> 8) as u8), ArenaId(payload)),
            _ => unreachable!("corrupt Value tag"),
        }
    }
}

#[derive(Clone, Copy)]
struct Closure {
    chunk: usize,
    captures: ArenaId,
}

#[derive(Clone, Copy)]
struct Frame {
    closure: Closure,
    locals: ArenaId,
    pc: usize,
}

struct RenderState {
    text: String,
    context: StringContext,
    output: Output,
    seen: HashSet<(bool, ArenaId)>,
}

impl RenderState {
    fn new(output: Output) -> Self {
        Self {
            text: String::new(),
            context: StringContext::default(),
            output,
            seen: HashSet::new(),
        }
    }
}

// Each continuation consumes its inputs from the operand stack. In
// particular, forcing, calling and printing never re-enter the interpreter.
#[derive(Clone, Copy)]
enum Task {
    Run(Frame),
    ForceTop,
    DeepForce,
    EndDeepForce,
    Memoize(ArenaId, usize),
    Lookup(Symbol, Value),
    SelectAttr(ArenaId),
    Overrides,
    Call,
    Apply(Value),
    Builtin(Builtin),
    Coerce(CoerceMode),
    CoercePath,
    DiscardContext,
    Stringify(Value, CoerceMode),
    Throw,
    Join(usize, &'static str),
    JoinSep(usize, ArenaId),
    JoinPath(usize),
    Compare,
    Print(Value),
    Render,
    FinishToJson,
    Key(ArenaId),
    Emit(&'static str),
    Unmark(bool, ArenaId),
    EndCoerce(bool, ArenaId),
    FoldlStep { op: Value, list: ArenaId, index: usize },
    FilterNext(usize),
    FilterCheck(usize),
    ParallelFilterCollect(usize),
    ListToAttrsElem(usize),
    ListToAttrsName(usize),
    ListToAttrsInsert(usize, Value),
    ConcatListsStep(usize),
    RemoveAttrsStep(usize),
    AppendContextStep(usize),
    DrvStrictStep(usize),
    DrvWrapperOutputs(usize),
}

struct SharedState<'env> {
    program: &'env Program,
    base_dir: PathBuf,
    heap: SharedHeap,
    globals: Attrs,
    pool: WorkStealingPool,
}

impl<'env> SharedState<'env> {
    fn new(program: &'env Program, base_dir: PathBuf, num_workers: usize) -> Self {
        let heap = SharedHeap::new(num_workers, &program.strings);
        let globals = call::build_globals(&heap);
        Self {
            program,
            base_dir,
            heap,
            globals,
            pool: WorkStealingPool::new(num_workers),
        }
    }
}

struct WorkerVm<'scope, 'env> {
    worker_id: usize,
    shared: &'scope SharedState<'env>,
    scope: &'scope Scope<'scope, 'env>,
    stack: Vec<Value>,
    work: Vec<Task>,
    renders: Vec<RenderState>,
    coercing: HashSet<(bool, ArenaId)>,
    deep_seen: Vec<HashSet<(bool, ArenaId)>>,
    comparisons: Vec<ops::Comparison>,
    filters: Vec<FilterState>,
    parallel_filters: Vec<ParallelFilterState>,
    list_to_attrs: Vec<ListToAttrsState>,
    concat_lists: Vec<ConcatListsState>,
    remove_attrs: Vec<RemoveAttrsState>,
    append_contexts: Vec<AppendContextState>,
    drv_builds: Vec<DrvBuild>,
    drv_wrappers: Vec<DrvWrapperState>,
    /// Ancestor thunks inherited from an enclosing parallel batch (checked only
    /// on contended `InProgress` thunks owned by another worker).
    ancestor_thunks: Vec<ArenaId>,
    /// Thunks directly claimed by this worker that must transition to `Failed`
    /// if evaluation unwinds with an error.
    owned_thunks: Vec<ArenaId>,
    offset: u32,
}

/// Execute a program produced by [crate::compile] using the default parallel
/// thread pool configuration. Returns the rendered value without a trailing
/// newline. All runtime storage is freed on return.
pub fn evaluate(program: &Program, output: Output) -> Result<String> {
    evaluate_with_options(
        program,
        EvalOptions {
            output,
            threads: 0,
        },
    )
}

/// Execute a program produced by [crate::compile] with explicit [EvalOptions].
pub fn evaluate_with_options(program: &Program, options: EvalOptions) -> Result<String> {
    let base_dir = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("/"));
    let num_workers = resolve_threads(options.threads);
    // Keep SharedState heap-allocated so evaluate() stays safe on small thread stacks (e.g. 256 KiB).
    let shared = Box::new(SharedState::new(program, base_dir, num_workers));

    std::thread::scope(|scope| {
        let _shutdown = PoolShutdownGuard(&shared.pool);
        let mut vm = WorkerVm::new_main(&shared, scope, options.output);
        vm.enter(Closure {
            chunk: 0,
            captures: ArenaId::from_shard0(0),
        });
        while let Some(task) = vm.work.pop() {
            if vm.work.len() > MAX_WORK {
                let msg = "evaluation stack limit exceeded".to_string();
                vm.fail_owned_thunks_from(0, &msg);
                let (line, column) = vm.position(vm.offset);
                return Err(format!("«string»:{line}:{column}: {msg}"));
            }
            if let Err(message) = vm.step(task) {
                vm.fail_owned_thunks_from(0, &message);
                let (line, column) = vm.position(vm.offset);
                return Err(format!("«string»:{line}:{column}: {message}"));
            }
        }
        if options.output == Output::Raw {
            return Ok(vm.nix_string(vm.stack[0])?.text.to_string());
        }
        Ok(vm.renders.pop().unwrap().text)
    })
}

impl<'scope, 'env> WorkerVm<'scope, 'env> {
    fn new_main(
        shared: &'scope SharedState<'env>,
        scope: &'scope Scope<'scope, 'env>,
        output: Output,
    ) -> Self {
        let mut vm = Self::new_worker(shared, scope, 0);
        vm.work.push(match output {
            Output::Raw => Task::Coerce(CoerceMode::INTERPOLATE),
            _ => Task::Render,
        });
        vm.renders.push(RenderState::new(output));
        vm
    }

    fn new_worker(
        shared: &'scope SharedState<'env>,
        scope: &'scope Scope<'scope, 'env>,
        worker_id: usize,
    ) -> Self {
        Self {
            worker_id,
            shared,
            scope,
            stack: Vec::new(),
            work: Vec::new(),
            renders: Vec::new(),
            coercing: HashSet::new(),
            deep_seen: Vec::new(),
            comparisons: Vec::new(),
            filters: Vec::new(),
            parallel_filters: Vec::new(),
            list_to_attrs: Vec::new(),
            concat_lists: Vec::new(),
            remove_attrs: Vec::new(),
            append_contexts: Vec::new(),
            drv_builds: Vec::new(),
            drv_wrappers: Vec::new(),
            ancestor_thunks: Vec::new(),
            owned_thunks: Vec::new(),
            offset: 0,
        }
    }

    #[inline]
    fn program(&self) -> &'env Program {
        self.shared.program
    }

    #[inline]
    fn position(&self, offset: u32) -> (usize, u32) {
        let line = self.program().line(offset);
        (line, offset - self.program().line_starts[line - 1] + 1)
    }

    #[inline]
    fn pop(&mut self) -> Value {
        self.stack.pop().expect("compiler emitted stack underflow")
    }

    #[inline]
    fn string_entry(&self, id: ArenaId) -> &NixString {
        self.shared.heap.strings.get(id)
    }

    #[inline]
    fn path_entry(&self, id: ArenaId) -> &PathBuf {
        self.shared.heap.paths.get(id)
    }

    #[inline]
    fn list_items(&self, id: ArenaId) -> &[Value] {
        self.shared.heap.lists.get(id)
    }

    #[inline]
    fn set_attrs(&self, id: ArenaId) -> &Attrs {
        self.shared.heap.sets.get(id).as_ref()
    }

    /// Mutate a set under construction on its owning worker prior to publication.
    ///
    /// # Safety
    /// The caller must guarantee that `id` was allocated by `self.worker_id`,
    /// is still private on this worker's stack (never published to another
    /// thread or captured by any concurrent reader), and has no active shared
    /// `&Attrs` borrow.
    #[inline]
    unsafe fn set_attrs_mut_unshared(&self, id: ArenaId) -> &mut Attrs {
        debug_assert_eq!(id.shard(), self.worker_id);
        // SAFETY: Caller upholds the unshared single-owner invariant for `id`.
        unsafe { self.shared.heap.sets.get(id).as_mut_unshared() }
    }

    fn nix_string(&self, value: Value) -> Result<&NixString> {
        match value {
            Value::String(id) => Ok(self.string_entry(id)),
            _ => Err("expected a string".into()),
        }
    }

    fn string_no_context(&self, value: Value) -> Result<&str> {
        let s = self.nix_string(value)?;
        if !s.context.is_empty() {
            return Err(format!(
                "the string '{}' is not allowed to refer to a store path",
                s.text
            ));
        }
        Ok(&s.text)
    }

    #[inline]
    fn alloc_string(&self, s: NixString) -> ArenaId {
        self.shared.heap.strings.push(self.worker_id, s)
    }

    #[inline]
    fn push_nix_string(&mut self, s: NixString) {
        let id = self.alloc_string(s);
        self.stack.push(Value::String(id));
    }

    #[inline]
    fn push_string(&mut self, text: String) {
        self.push_nix_string(NixString::plain(text));
    }

    #[inline]
    fn push_path(&mut self, path: PathBuf) {
        let id = self.shared.heap.paths.push(self.worker_id, path);
        self.stack.push(Value::Path(id));
    }

    #[inline]
    fn alloc_list(&self, list: Vec<Value>) -> ArenaId {
        self.shared.heap.lists.push(self.worker_id, list)
    }

    #[inline]
    fn push_list(&mut self, list: Vec<Value>) {
        let id = self.alloc_list(list);
        self.stack.push(Value::List(id));
    }

    #[inline]
    fn alloc_set(&self, set: Attrs) -> ArenaId {
        self.shared.heap.sets.push(self.worker_id, SetSlot::new(set))
    }

    #[inline]
    fn push_set(&mut self, set: Attrs) {
        let id = self.alloc_set(set);
        self.stack.push(Value::Set(id));
    }

    #[inline]
    fn thunk(&self, expr: ThunkExpr) -> Value {
        let id = self
            .shared
            .heap
            .thunks
            .push(self.worker_id, AtomicThunk::new(expr));
        Value::Thunk(id)
    }

    fn enter(&mut self, closure: Closure) -> ArenaId {
        let count = self.program().chunks[closure.chunk].locals as usize;
        let locals = self
            .shared
            .heap
            .cells
            .push_n(self.worker_id, count, EvalCell::empty);
        self.work.push(Task::Run(Frame {
            closure,
            locals,
            pc: 0,
        }));
        locals
    }

    #[inline]
    fn finish_thunk_ok(&self, id: ArenaId, value: Value) {
        if self.shared.heap.thunks.get(id).finish_ok(value) {
            self.shared.heap.notify_thunk(id);
        }
    }

    #[inline]
    fn finish_thunk_err(&self, id: ArenaId, offset: u32, msg: Arc<str>) {
        if self.shared.heap.thunks.get(id).finish_err(offset, msg) {
            self.shared.heap.notify_thunk(id);
        }
    }

    fn fail_owned_thunks_from(&mut self, base: usize, message: &str) {
        if self.owned_thunks.len() <= base {
            return;
        }
        let msg: Arc<str> = message.into();
        let offset = self.offset;
        while self.owned_thunks.len() > base {
            let id = self.owned_thunks.pop().unwrap();
            self.finish_thunk_err(id, offset, msg.clone());
        }
    }

    /// Block on a thunk currently owned by another worker, transitioning it
    /// `Pending -> Awaited` and checking the lock-free wait graph for cross-thread
    /// cycles.
    fn wait_for_thunk(&mut self, id: ArenaId) -> std::result::Result<Value, (u32, Arc<str>)> {
        let thunk = self.shared.heap.thunks.get(id);
        // Short spin in case the owner finishes in a few nanoseconds.
        for _ in 0..16 {
            if let Some(done) = thunk.try_read_finished() {
                return done;
            }
            std::hint::spin_loop();
        }

        let stripe = self.shared.heap.wait_stripe(id);
        let mut guard = stripe.mutex.lock().unwrap();
        loop {
            if let Some(done) = thunk.try_read_finished() {
                drop(guard);
                self.shared.heap.wait_graph.clear(self.worker_id);
                return done;
            }
            match thunk.mark_awaited() {
                Ok(_) => {}
                Err(STATE_EVALUATED | STATE_FAILED) => {
                    continue;
                }
                Err(_) => {
                    // Unexpectedly Unevaluated shouldn't happen, but re-check safely.
                    continue;
                }
            }
            self.shared
                .heap
                .wait_graph
                .set_waiting_thunk(self.worker_id, id);
            if self.shared.heap.wait_graph.detects_cycle(
                self.worker_id,
                id,
                &self.shared.heap.thunks,
                |batch_id| self.shared.pool.batch_active_workers(batch_id),
            ) {
                self.shared.heap.wait_graph.clear(self.worker_id);
                drop(guard);
                return Err((self.offset, "infinite recursion encountered".into()));
            }
            if let Some(done) = thunk.try_read_finished() {
                self.shared.heap.wait_graph.clear(self.worker_id);
                drop(guard);
                return done;
            }
            guard = stripe
                .cv
                .wait_timeout(guard, Duration::from_millis(2))
                .unwrap()
                .0;
        }
    }

    // Suspend the consumer if needed. The thunk's result goes above all
    // existing operands, even when the requested slot isn't the top one.
    fn ready(&mut self, slot: usize, resume: Task) -> Result<bool> {
        let Value::Thunk(id) = self.stack[slot] else {
            return Ok(true);
        };
        match self.shared.heap.thunks.get(id).try_claim(self.worker_id) {
            ClaimResult::Evaluated(value) => {
                self.stack[slot] = value;
                Ok(true)
            }
            ClaimResult::Failed(offset, msg) => {
                self.offset = offset;
                Err(msg.to_string())
            }
            ClaimResult::InProgress(owner) => {
                if owner as usize == self.worker_id || self.ancestor_thunks.contains(&id) {
                    return Err("infinite recursion encountered".into());
                }
                match self.wait_for_thunk(id) {
                    Ok(value) => {
                        self.stack[slot] = value;
                        Ok(true)
                    }
                    Err((offset, msg)) => {
                        self.offset = offset;
                        Err(msg.to_string())
                    }
                }
            }
            ClaimResult::Claimed(expr) => {
                self.owned_thunks.push(id);
                self.work.push(resume);
                self.work.push(Task::Memoize(id, slot));
                match expr {
                    ThunkExpr::Suspended(closure) => {
                        self.enter(closure);
                    }
                    ThunkExpr::Apply(f, arg) => {
                        self.stack.extend([f, arg]);
                        self.work.push(Task::Call);
                    }
                    ThunkExpr::Select(target, key) => {
                        self.stack.push(target);
                        self.work.push(Task::SelectAttr(key));
                    }
                }
                Ok(false)
            }
        }
    }

    /// Force a single value to WHNF in an isolated sub-execution on this worker.
    /// Any error fails ONLY thunks claimed during this sub-execution and restores
    /// all worker state stacks cleanly.
    fn eval_value_to_whnf(&mut self, value: Value) -> Result<Value> {
        let Value::Thunk(id) = value else {
            return Ok(value);
        };
        if let Some(done) = self.shared.heap.thunks.get(id).try_read_finished() {
            return done.map_err(|(_, msg)| msg.to_string());
        }

        let stack_base = self.stack.len();
        let work_base = self.work.len();
        let renders_base = self.renders.len();
        let deep_seen_base = self.deep_seen.len();
        let comparisons_base = self.comparisons.len();
        let filters_base = self.filters.len();
        let parallel_filters_base = self.parallel_filters.len();
        let list_to_attrs_base = self.list_to_attrs.len();
        let concat_lists_base = self.concat_lists.len();
        let remove_attrs_base = self.remove_attrs.len();
        let append_contexts_base = self.append_contexts.len();
        let drv_builds_base = self.drv_builds.len();
        let drv_wrappers_base = self.drv_wrappers.len();
        let owned_base = self.owned_thunks.len();
        let saved_coercing = std::mem::take(&mut self.coercing);
        let saved_offset = self.offset;

        self.stack.push(value);
        self.work.push(Task::ForceTop);

        let mut err: Option<String> = None;
        while self.work.len() > work_base {
            if self.work.len() > MAX_WORK {
                err = Some("evaluation stack limit exceeded".into());
                break;
            }
            let task = self.work.pop().unwrap();
            if let Err(msg) = self.step(task) {
                err = Some(msg);
                break;
            }
        }

        let outcome = if let Some(msg) = err {
            self.fail_owned_thunks_from(owned_base, &msg);
            self.stack.truncate(stack_base);
            self.work.truncate(work_base);
            Err(msg)
        } else {
            let val = self.stack.pop().unwrap();
            debug_assert_eq!(self.stack.len(), stack_base);
            debug_assert_eq!(self.owned_thunks.len(), owned_base);
            Ok(val)
        };

        self.renders.truncate(renders_base);
        self.deep_seen.truncate(deep_seen_base);
        self.comparisons.truncate(comparisons_base);
        self.filters.truncate(filters_base);
        self.parallel_filters.truncate(parallel_filters_base);
        self.list_to_attrs.truncate(list_to_attrs_base);
        self.concat_lists.truncate(concat_lists_base);
        self.remove_attrs.truncate(remove_attrs_base);
        self.append_contexts.truncate(append_contexts_base);
        self.drv_builds.truncate(drv_builds_base);
        self.drv_wrappers.truncate(drv_wrappers_base);
        self.coercing = saved_coercing;
        self.offset = saved_offset;
        outcome
    }

    /// Execute one speculative item from a parallel [Batch]. Errors are cached
    /// inside their respective [AtomicThunk]s so sequential consumers observe
    /// exact deterministic errors in canonical order.
    fn run_batch_item(&mut self, item: Value, kind: BatchKind) {
        match kind {
            BatchKind::ForceWhnf => {
                let _ = self.eval_value_to_whnf(item);
            }
            BatchKind::ForceListToAttrs => {
                if let Ok(Value::Set(set_id)) = self.eval_value_to_whnf(item) {
                    if let Some(&name_val) = self.set_attrs(set_id).get("name") {
                        let _ = self.eval_value_to_whnf(name_val);
                    }
                }
            }
            BatchKind::ForceDeepRender { json, max_depth } => {
                self.force_deep_for_render(item, json, max_depth);
            }
        }
    }

    /// Locally force an item and shallow descendants (plus derivation `outPath`
    /// in JSON mode) without spawning nested batches.
    fn force_deep_for_render(&mut self, root: Value, json: bool, max_depth: u8) {
        let mut queue: Vec<(Value, u8)> = vec![(root, max_depth)];
        let mut visited: HashSet<(bool, ArenaId)> = HashSet::new();
        let mut budget: usize = 512;

        while let Some((val, depth)) = queue.pop() {
            if budget == 0 {
                break;
            }
            budget -= 1;
            let Ok(forced) = self.eval_value_to_whnf(val) else {
                continue;
            };
            match forced {
                Value::Set(id) => {
                    if !visited.insert((true, id)) {
                        continue;
                    }
                    let attrs = self.set_attrs(id);
                    if json {
                        if attrs.contains_key("__toString") {
                            // Leave custom __toString invocations to the sequential renderer.
                            continue;
                        }
                        if let Some(&out_path) = attrs.get("outPath") {
                            let _ = self.eval_value_to_whnf(out_path);
                            continue;
                        }
                    }
                    if depth > 0 {
                        let children: Vec<Value> = attrs.values().copied().collect();
                        for child in children.into_iter().rev() {
                            queue.push((child, depth - 1));
                        }
                    }
                }
                Value::List(id) => {
                    if depth == 0 || !visited.insert((false, id)) {
                        continue;
                    }
                    let children: Vec<Value> = self.list_items(id).to_vec();
                    for child in children.into_iter().rev() {
                        queue.push((child, depth - 1));
                    }
                }
                _ => {}
            }
        }
    }

    fn step(&mut self, task: Task) -> Result<()> {
        match task {
            Task::Run(frame) => return self.run(frame),
            Task::ForceTop => {
                let top = self.stack.len() - 1;
                let _ = self.ready(top, Task::ForceTop)?;
                return Ok(());
            }
            Task::DeepForce => return self.deep_force(),
            Task::EndDeepForce => {
                self.deep_seen.pop();
            }
            Task::Call => return self.call(),
            Task::Apply(arg) => {
                self.stack.push(arg);
                self.work.push(Task::Call);
            }
            Task::Builtin(b) => return self.builtin(b),
            Task::Compare => return self.compare(),
            Task::Join(count, separator) => return self.join(count, separator),
            Task::JoinSep(count, sep_id) => return self.join_with_sep(count, sep_id),
            Task::JoinPath(count) => return self.join_path(count),
            Task::Stringify(value, mode) => {
                self.stack.push(value);
                self.work.push(Task::Coerce(mode));
            }
            Task::Throw => {
                let message = self.pop();
                return Err(self.nix_string(message)?.text.to_string());
            }
            Task::DiscardContext => {
                let val = self.pop();
                let text = self.nix_string(val)?.text.clone();
                self.push_nix_string(NixString::plain(text));
            }
            Task::Print(value) => {
                self.stack.push(value);
                self.work.push(Task::Render);
            }
            Task::FinishToJson => {
                let rendered = self.renders.pop().unwrap();
                self.push_nix_string(NixString::with_context(rendered.text, rendered.context));
            }
            Task::Emit(text) => self.renders.last_mut().unwrap().text.push_str(text),
            Task::Unmark(set, id) => {
                self.renders.last_mut().unwrap().seen.remove(&(set, id));
            }
            Task::EndCoerce(set, id) => {
                self.coercing.remove(&(set, id));
            }
            Task::Key(name) => self.key(name),
            Task::FoldlStep { op, list, index } => return self.foldl_step(op, list, index),
            Task::FilterNext(id) => return self.filter_next(id),
            Task::FilterCheck(id) => return self.filter_check(id),
            Task::ParallelFilterCollect(id) => return self.parallel_filter_collect(id),
            Task::ListToAttrsElem(id) => return self.list_to_attrs_elem(id),
            Task::ListToAttrsName(id) => return self.list_to_attrs_name(id),
            Task::ListToAttrsInsert(id, v) => return self.list_to_attrs_insert(id, v),
            Task::ConcatListsStep(id) => return self.concat_lists_step(id),
            Task::RemoveAttrsStep(id) => return self.remove_attrs_step(id),
            Task::AppendContextStep(id) => return self.append_context_step(id),
            Task::DrvStrictStep(id) => return self.drv_strict_step(id),
            Task::DrvWrapperOutputs(id) => return self.drv_wrapper_outputs(id),
            _ if !self.ready(self.stack.len() - 1, task)? => {}
            Task::Memoize(id, slot) => {
                // Force through chains of aliases before clearing a blackhole.
                let result = self.pop();
                let popped_owned = self.owned_thunks.pop();
                debug_assert_eq!(popped_owned, Some(id));
                self.finish_thunk_ok(id, result);
                self.stack[slot] = result;
            }
            Task::SelectAttr(key) => {
                let set = self.pop().set()?;
                let name = self.string_entry(key).text.clone();
                let value = *self
                    .set_attrs(set)
                    .get(&name)
                    .ok_or_else(|| format!("attribute '{name}' missing"))?;
                self.stack.push(value);
            }
            Task::Lookup(name, parent) => {
                let set = self.pop().set()?;
                if let Some(value) = self.set_attrs(set).get(self.program().string(name)) {
                    self.stack.push(*value);
                } else {
                    self.lookup(name, parent)?;
                }
            }
            Task::Overrides => {
                let overlay = self.pop().set()?;
                let set = self.stack.last().unwrap().set()?;
                let extra = self.set_attrs(overlay).clone();
                // SAFETY: `set` is under construction on the owning worker's stack
                // and has never been published to any other thread.
                unsafe { self.set_attrs_mut_unshared(set) }.extend(extra);
            }
            Task::Coerce(mode) => return self.coerce(mode),
            Task::CoercePath => return self.coerce_path(),
            Task::Render => return self.render(),
        }
        Ok(())
    }

    fn deep_force(&mut self) -> Result<()> {
        let top = self.stack.len() - 1;
        if !self.ready(top, Task::DeepForce)? {
            return Ok(());
        }
        let val = self.pop();
        match val {
            Value::List(id) => {
                if !self.deep_seen.last_mut().unwrap().insert((false, id)) {
                    return Ok(());
                }
                let items = self.list_items(id).to_vec();
                self.pre_force_parallel_values(&items, 16, BatchKind::ForceWhnf);
                for item in items.into_iter().rev() {
                    self.stack.push(item);
                    self.work.push(Task::DeepForce);
                }
            }
            Value::Set(id) => {
                if !self.deep_seen.last_mut().unwrap().insert((true, id)) {
                    return Ok(());
                }
                let values: Vec<Value> = self.set_attrs(id).values().copied().collect();
                self.pre_force_parallel_values(&values, 16, BatchKind::ForceWhnf);
                for v in values.into_iter().rev() {
                    self.stack.push(v);
                    self.work.push(Task::DeepForce);
                }
            }
            _ => {}
        }
        Ok(())
    }

    /// Speculatively evaluate unevaluated thunks in `values` across the
    /// work-stealing thread pool when enough parallel work is present.
    fn pre_force_parallel_values(
        &mut self,
        values: &[Value],
        min_thunks: usize,
        kind: BatchKind,
    ) {
        if self.shared.pool.num_workers() <= 1 || values.len() < min_thunks {
            return;
        }
        let mut to_eval = Vec::new();
        for &v in values {
            if let Value::Thunk(tid) = v {
                if self.shared.heap.thunks.get(tid).is_unevaluated() {
                    to_eval.push(v);
                }
            }
        }
        if to_eval.len() >= min_thunks {
            self.shared.pool.submit_and_wait(self, to_eval, kind);
        }
    }

    fn lookup(&mut self, name: Symbol, chain: Value) -> Result<()> {
        let key = self.program().string(name);
        if let Some(value) = self.shared.globals.get(key) {
            self.stack.push(*value);
        } else if let Value::With(id) = chain {
            let &(scope, parent) = self.shared.heap.namespaces.get(id);
            self.stack.push(scope);
            self.work.push(Task::Lookup(name, parent));
        } else {
            return Err(format!("undefined variable '{key}'"));
        }
        Ok(())
    }

    fn run(&mut self, mut frame: Frame) -> Result<()> {
        let chunk = &self.program().chunks[frame.closure.chunk];
        let op = chunk.code[frame.pc];
        self.offset = chunk.spans[frame.pc].start;
        let n = self.stack.len();
        let retry = Task::Run(frame);
        use Op::*;
        match op {
            Select | TrySelect(_) | HasAttr | Binary(_) => {
                if !self.ready(n - 2, retry)? || !self.ready(n - 1, retry)? {
                    return Ok(());
                }
            }
            InsertDynamic if !self.ready(n - 2, retry)? => return Ok(()),
            Unary(_) | Assert | JumpIfFalse(_) | AndJump(_) | OrJump(_) | ImplyJump(_)
            | CheckBool
                if !self.ready(n - 1, retry)? =>
            {
                return Ok(())
            }
            _ => {}
        }
        frame.pc += 1;
        let local = |i: u32| frame.locals.offset(i as usize);
        let capture = |i: u32| *self.shared.heap.captures.get(frame.closure.captures.offset(i as usize));
        match op {
            Return => return Ok(()),
            Number(id) => self.stack.push(self.program().numbers[id as usize].into()),
            Text(s) => self.stack.push(Value::String(ArenaId::from_shard0(s.0 as usize))),
            Bool(b) => self.stack.push(Value::Bool(b)),
            CurrentPosition => self.stack.push(Value::Null),
            SearchPath(_) => return Err("search path evaluation requires NIX_PATH support".into()),
            ToPathPart => {
                self.work.push(Task::Run(frame));
                self.work.push(Task::Coerce(CoerceMode::NO_COPY));
                return Ok(());
            }
            JoinPath(count) => {
                self.work.push(Task::Run(frame));
                self.work.push(Task::JoinPath(count as usize));
                return Ok(());
            }
            Local(i) | Upvalue(i) => {
                let slot = if matches!(op, Local(_)) {
                    local(i)
                } else {
                    capture(i)
                };
                let value = self
                    .shared
                    .heap
                    .cells
                    .get(slot)
                    .read()
                    .ok_or("uninitialized variable")?;
                self.stack.push(value);
            }
            Init(i) => {
                let value = self.pop();
                self.shared.heap.cells.get(local(i)).write(value);
            }
            InitDefault(i) => {
                let value = self.pop();
                self.shared.heap.cells.get(local(i)).write_if_empty(value);
            }
            Global(name) | ResolveWith(name) => {
                let chain = if matches!(op, ResolveWith(_)) {
                    self.pop()
                } else {
                    Value::Null
                };
                self.work.push(Task::Run(frame));
                return self.lookup(name, chain);
            }
            EmptyWith => self.stack.push(Value::Null),
            ExtendWith => {
                let scope = self.pop();
                let parent = self.pop();
                let id = self
                    .shared
                    .heap
                    .namespaces
                    .push(self.worker_id, (scope, parent));
                self.stack.push(Value::With(id));
            }
            Thunk(id) | Closure(id) => {
                let chunk_idx = id as usize;
                let cap_specs = &self.program().chunks[chunk_idx].captures;
                let mut spec_iter = cap_specs.iter();
                let captures = self.shared.heap.captures.push_n(
                    self.worker_id,
                    cap_specs.len(),
                    || match *spec_iter.next().unwrap() {
                        Capture::Local(i) => local(i),
                        Capture::Upvalue(i) => capture(i),
                    },
                );
                let closure = self::Closure {
                    chunk: chunk_idx,
                    captures,
                };
                let value = if matches!(op, Thunk(_)) {
                    self.thunk(ThunkExpr::Suspended(closure))
                } else {
                    let cid = self
                        .shared
                        .heap
                        .closures
                        .push(self.worker_id, (closure, self.offset));
                    Value::Closure(cid)
                };
                self.stack.push(value);
            }
            Call => {
                self.work.push(Task::Run(frame));
                self.work.push(Task::Call);
                return Ok(());
            }
            List(count) => {
                let items = self.stack.split_off(n - count as usize);
                self.push_list(items);
            }
            NewSet => self.push_set(Attrs::new()),
            Dup => self.stack.push(self.stack[n - 1]),
            Insert(_) | InsertDynamic => {
                let value = self.pop();
                let key = match op {
                    Insert(s) => Value::String(ArenaId::from_shard0(s.0 as usize)),
                    _ => self.pop(),
                };
                if key != Value::Null {
                    let name: Arc<str> = self.string_no_context(key)?.into();
                    let set = self.stack.last().unwrap().set()?;
                    // SAFETY: `set` is under construction on the owning worker's stack
                    // and has not been published to any other thread.
                    if unsafe { self.set_attrs_mut_unshared(set) }
                        .insert(name.clone(), value)
                        .is_some()
                    {
                        return Err(format!("attribute '{name}' already defined"));
                    }
                }
            }
            ApplyOverrides => {
                let set = self.stack[n - 1].set()?;
                let overrides = self.set_attrs(set)["__overrides"];
                self.stack.push(overrides);
                self.work.push(Task::Run(frame));
                self.work.push(Task::Overrides);
                return Ok(());
            }
            Select | TrySelect(_) | HasAttr => {
                let key = self.pop();
                let base = self.pop();
                let name = self.string_no_context(key)?.to_string();
                let found = match base {
                    Value::Set(id) => self.set_attrs(id).get(name.as_str()).copied(),
                    _ => None,
                };
                match (op, found) {
                    (HasAttr, _) => self.stack.push(Value::Bool(found.is_some())),
                    (_, Some(value)) => self.stack.push(value),
                    (TrySelect(target), None) => frame.pc = target as usize,
                    _ => return Err(format!("attribute '{name}' missing")),
                }
            }
            Unary(op) => self.unary(op)?,
            Binary(op) => {
                self.work.push(Task::Run(frame));
                return self.binary(op);
            }
            Jump(target) => frame.pc = target as usize,
            CheckBool => {
                self.stack[n - 1].boolean()?;
            }
            Assert => {
                if !self.pop().boolean()? {
                    return Err("assertion failed".into());
                }
            }
            JumpIfFalse(target) => {
                if !self.pop().boolean()? {
                    frame.pc = target as usize;
                }
            }
            AndJump(target) | OrJump(target) | ImplyJump(target) => {
                let value = self.pop().boolean()?;
                if value == matches!(op, OrJump(_)) {
                    self.stack.push(Value::Bool(!matches!(op, AndJump(_))));
                    frame.pc = target as usize;
                }
            }
            ToStringWithContext => {
                self.work.push(Task::Run(frame));
                self.work.push(Task::Coerce(CoerceMode::INTERPOLATE));
                return Ok(());
            }
            JoinString(count) => self.join(count as usize, "")?,
        }
        self.work.push(Task::Run(frame));
        Ok(())
    }
}

impl Value {
    fn boolean(self) -> Result<bool> {
        match self {
            Self::Bool(value) => Ok(value),
            _ => Err("expected a Boolean".into()),
        }
    }

    fn set(self) -> Result<ArenaId> {
        match self {
            Self::Set(id) => Ok(id),
            _ => Err("expected an attribute set".into()),
        }
    }
}

impl From<Number> for Value {
    fn from(value: Number) -> Self {
        match value {
            Number::Integer(i) => Self::Int(i),
            Number::Float(f) => Self::Float(f),
        }
    }
}

#[cfg(test)]
#[forbid(unsafe_code)]
mod tests;

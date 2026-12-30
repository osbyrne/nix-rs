//! Parallel lazy bytecode VM. One evaluation owns a [SharedHeap] of sharded
//! lock-free arenas and a lazy work-stealing thread pool. Values stay compact
//! (8 bytes), thunks transition atomically across threads
//! (`Unevaluated -> Pending -> Awaited -> Evaluated/Failed`), and even cyclic
//! environments have flat destruction with no tracing GC.
#[forbid(unsafe_code)]
mod attrs;
use attrs::{Attrs, SymId};
use rustc_hash::FxHashMap;
use rustc_hash::FxHashSet;
#[forbid(unsafe_code)]
mod builtins_ext;
#[forbid(unsafe_code)]
mod call;
#[forbid(unsafe_code)]
mod context;
#[forbid(unsafe_code)]
mod derivation;
#[forbid(unsafe_code)]
pub(crate) mod flake;
mod heap;
#[forbid(unsafe_code)]
mod ops;
#[forbid(unsafe_code)]
mod output;
#[forbid(unsafe_code)]
mod pool;
#[forbid(unsafe_code)]
mod regex;
#[forbid(unsafe_code)]
mod search_path;
#[forbid(unsafe_code)]
mod toml;
#[forbid(unsafe_code)]
mod version;

use crate::bytecode::{decode_binary, decode_unary, Number as LiteralNumber, OpCode, Program};
use builtins_ext::{
    AllAnyState, CatAttrsState, ConcatMapState, ConvertHashState, ElemState, FindFileState,
    GenericClosureState, GroupByState, PartitionState, ReplaceStringsState, SortState, ToXmlState,
    ZipAttrsState,
};
use call::{
    AppendContextState, Builtin, ConcatListsState, FilterState, ListToAttrsState,
    ParallelFilterState, RemoveAttrsState,
};
use context::{normalize_path, NixString, StringContext};
use derivation::{DrvBuild, DrvWrapperState};
use heap::{
    ArenaId, AtomicThunk, ClaimResult, EvalCell, SharedHeap, ThunkExpr, MAX_WORKERS,
    STATE_EVALUATED, STATE_FAILED,
};
pub use output::Output;
use pool::{BatchKind, PoolShutdownGuard, WorkStealingPool};
use regex::CompiledRegex;
pub use search_path::{host_system, parse_nix_path, SearchPathEntry};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};
use std::thread::Scope;
use std::time::Duration;

#[derive(Clone, Debug)]
struct EvalError {
    message: String,
    catchable: bool,
}

impl EvalError {
    fn thrown(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            catchable: true,
        }
    }

    fn fatal(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            catchable: false,
        }
    }
}

impl From<String> for EvalError {
    fn from(message: String) -> Self {
        Self::fatal(message)
    }
}

impl From<&str> for EvalError {
    fn from(message: &str) -> Self {
        Self::fatal(message)
    }
}

type Result<T> = std::result::Result<T, EvalError>;
use crate::limits::MAX_WORK;
type AttrBuilder = BTreeMap<Arc<str>, Value>;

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

/// Full evaluator configuration supporting impure evaluation, `NIX_PATH` / `-I`
/// search path entries, custom base directories, and file source metadata.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EvalConfig {
    /// Logical path prefix used for all store identities.
    pub store_dir: String,
    /// Optional physical directory for loading existing derivations.
    pub physical_store_dir: Option<PathBuf>,
    pub output: Output,
    pub threads: usize,
    pub impure: bool,
    pub nix_path: Vec<SearchPathEntry>,
    pub base_dir: Option<PathBuf>,
    pub source_name: Option<String>,
    pub is_file: bool,
    pub current_system: Option<String>,
}

impl Default for EvalConfig {
    fn default() -> Self {
        Self {
            store_dir: nix_rs_core::DEFAULT_STORE_DIR.to_owned(),
            physical_store_dir: None,
            output: Output::Nix,
            threads: 0,
            impure: false,
            nix_path: Vec::new(),
            base_dir: None,
            source_name: None,
            is_file: false,
            current_system: None,
        }
    }
}

impl From<EvalOptions> for EvalConfig {
    fn from(opts: EvalOptions) -> Self {
        Self {
            output: opts.output,
            threads: opts.threads,
            ..Self::default()
        }
    }
}

impl EvalConfig {
    pub fn with_output(mut self, output: Output) -> Self {
        self.output = output;
        self
    }

    pub fn with_threads(mut self, threads: usize) -> Self {
        self.threads = threads;
        self
    }

    pub fn with_impure(mut self, impure: bool) -> Self {
        self.impure = impure;
        self
    }

    pub fn with_nix_path(mut self, nix_path: Vec<SearchPathEntry>) -> Self {
        self.nix_path = nix_path;
        self
    }

    pub fn with_base_dir(mut self, base_dir: PathBuf) -> Self {
        self.base_dir = Some(base_dir);
        self
    }

    pub fn with_source_name(mut self, name: impl Into<String>, is_file: bool) -> Self {
        self.source_name = Some(name.into());
        self.is_file = is_file;
        self
    }

    pub fn with_current_system(mut self, system: impl Into<String>) -> Self {
        self.current_system = Some(system.into());
        self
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

#[forbid(unsafe_code)]
mod value;
use value::{Kind, Value};

#[derive(Clone, Copy)]
struct Closure {
    program: u32,
    chunk: u32,
    captures: ArenaId,
    scope: Option<std::num::NonZeroU64>,
}

#[derive(Clone, Copy)]
struct Frame {
    stack_base: u32,
    owned_base: u32,
    closure: Closure,
    locals: usize,
    pc: u32,
    span: u32,
}

enum ProgramStorage<'env> {
    Borrowed(&'env Program),
    Owned(Box<Program>),
}

impl ProgramStorage<'_> {
    #[inline]
    fn as_ref(&self) -> &Program {
        match self {
            Self::Borrowed(p) => p,
            Self::Owned(p) => p,
        }
    }
}

pub(super) struct Module<'env> {
    program: ProgramStorage<'env>,
    base_dir: PathBuf,
    source_name: Arc<str>,
    is_file: bool,
    string_ids: Vec<SymId>,
    /// Pre-resolved constant path literals for this module.
    path_constants: Vec<std::result::Result<ArenaId, Arc<str>>>,
}

fn resolve_path_constants(
    heap: &SharedHeap,
    shard: usize,
    base_dir: &std::path::Path,
    program: &Program,
) -> Vec<std::result::Result<ArenaId, Arc<str>>> {
    program
        .path_constants
        .iter()
        .map(
            |&symbol| match normalize_path(base_dir, program.string(symbol)) {
                Ok(path) => Ok(heap.paths.push(shard, path)),
                Err(message) => Err(message.into()),
            },
        )
        .collect()
}

impl<'env> Module<'env> {
    #[inline]
    fn program(&self) -> &Program {
        self.program.as_ref()
    }

    #[inline]
    fn position(&self, offset: u32) -> (usize, u32) {
        let p = self.program();
        let line = p.line(offset);
        (line, offset - p.line_starts[line - 1] + 1)
    }
}

type Cache<K, V> = lru::LruCache<K, V, std::hash::BuildHasherDefault<rustc_hash::FxHasher>>;

fn cache<K: std::hash::Hash + Eq, V>(capacity: usize) -> Cache<K, V> {
    let Some(cap) = std::num::NonZeroUsize::new(capacity) else {
        unreachable!("cache capacities are positive");
    };
    Cache::with_hasher(cap, Default::default())
}

struct ImportCache {
    modules_by_path: Cache<PathBuf, u32>,
    values_by_path: Cache<PathBuf, Value>,
    // IDs escape into closures and cannot be recycled when a lookup is evicted.
    module_count: usize,
}

impl Default for ImportCache {
    fn default() -> Self {
        Self {
            modules_by_path: cache(crate::limits::IMPORTS),
            values_by_path: cache(crate::limits::IMPORTS),
            module_count: 0,
        }
    }
}

struct RenderState {
    text: String,
    context: StringContext,
    output: Output,
    seen: FxHashSet<(bool, ArenaId)>,
}

impl RenderState {
    fn new(output: Output) -> Self {
        Self {
            text: String::new(),
            context: StringContext::default(),
            output,
            seen: FxHashSet::default(),
        }
    }
}

// Each continuation consumes its inputs from the operand stack. In
// particular, forcing, calling and printing never re-enter the interpreter.
#[derive(Clone, Copy)]
enum Task {
    Run(Frame),
    EndBuiltin {
        id: usize,
        stack_base: usize,
        owned_base: usize,
    },
    ForceTop,
    DeepForce,
    EndDeepForce,
    Memoize(ArenaId, usize),
    Lookup(ArenaId, Value),
    SelectAttr(ArenaId),
    Overrides,
    Call,
    Apply(Value),
    Builtin(Builtin),
    Coerce(CoerceMode),
    CoercePath,
    AddPath(bool),
    DiscardContext,
    Stringify(Value, CoerceMode),
    Throw,
    Abort,
    Join(usize, &'static str),
    JoinSep(usize, ArenaId),
    JoinPath(usize, u32),
    Compare,
    CompareSetType(ArenaId, ArenaId, bool),
    CompareOrder,
    Print(Value),
    Render,
    FinishToJson,
    FinishTrace(bool),
    Key(ArenaId),
    Emit(&'static str),
    Unmark(bool, ArenaId),
    EndCoerce(bool, ArenaId),
    FoldlStep {
        op: Value,
        list: ArenaId,
        index: usize,
    },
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
    ImportLoad {
        scope: Option<ArenaId>,
    },
    ElemStep(usize),
    AllAnyStep(usize),
    PartitionStep(usize),
    ConcatMapStep(usize),
    GroupByStep(usize),
    CatAttrsStep(usize),
    ZipAttrsStep(usize),
    ReplaceStringsStep(usize),
    SortStep(usize),
    GenericClosureStep(usize),
    FindFileStep(usize),
    ConvertHashStep(usize),
    ToXmlStep(usize),
    ToXmlValue(usize),
}

// Each state lives exactly as long as its continuation chain. EndBuiltin
// runs after the final step, including early exits, and tryEval unwinds to
// one depth on errors.
macro_rules! builtin_frames {
    ($($accessor:ident => $state:ident),* $(,)?) => {
        enum BuiltinFrame { $($state($state)),* }
        impl BuiltinFrame {
            $(fn $accessor(&mut self) -> &mut $state {
                let Self::$state(state) = self else { unreachable!("wrong builtin continuation") };
                state
            })*
        }
    };
}

builtin_frames! {
    filters => FilterState,
    parallel_filters => ParallelFilterState,
    list_to_attrs => ListToAttrsState,
    concat_lists => ConcatListsState,
    remove_attrs => RemoveAttrsState,
    append_contexts => AppendContextState,
    drv_builds => DrvBuild,
    drv_wrappers => DrvWrapperState,
    elems => ElemState,
    all_anys => AllAnyState,
    partitions => PartitionState,
    concat_maps => ConcatMapState,
    group_bys => GroupByState,
    cat_attrs => CatAttrsState,
    zip_attrs => ZipAttrsState,
    replace_strings => ReplaceStringsState,
    sorts => SortState,
    generic_closures => GenericClosureState,
    find_files => FindFileState,
    convert_hashes => ConvertHashState,
    xml_states => ToXmlState,
}

struct SharedState<'env> {
    store_dir: String,
    physical_store_dir: PathBuf,
    root_module: Module<'env>,
    modules: heap::ShardedArena<Module<'static>>,
    import_cache: std::sync::LazyLock<Mutex<ImportCache>>,
    flakes: Option<flake::Sources>,
    registry: OnceLock<FxHashMap<String, PathBuf>>,
    root_base_dir: PathBuf,
    impure: bool,
    nix_path: Vec<SearchPathEntry>,
    heap: SharedHeap,
    globals: ArenaId,
    name_key: SymId,
    value_key: SymId,
    file_types: [Value; 4],
    pool: WorkStealingPool,
}

impl<'env> SharedState<'env> {
    fn new(program: &'env Program, config: &EvalConfig, num_workers: usize) -> std::io::Result<Self> {
        let root_base_dir = match &config.base_dir {
            Some(path) => path.clone(),
            None => std::env::current_dir()?,
        };
        let source_name: Arc<str> = config.source_name.as_deref().unwrap_or("«string»").into();
        let heap = SharedHeap::new(num_workers);
        for name in [
            "",
            "1",
            "outPath",
            "__toString",
            "null",
            "bool",
            "int",
            "float",
            "string",
            "path",
            "list",
            "set",
            "lambda",
        ] {
            heap.intern(0, name);
        }
        let string_ids = program
            .strings
            .iter()
            .map(|s| heap.intern_with(0, s, || s.clone()))
            .collect();
        let path_constants = resolve_path_constants(&heap, 0, &root_base_dir, program);
        let modules = heap::ShardedArena::new(1);
        let root_module = Module {
            program: ProgramStorage::Borrowed(program),
            base_dir: root_base_dir.clone(),
            source_name,
            is_file: config.is_file,
            string_ids,
            path_constants,
        };
        let current_system = if config.impure {
            Some(
                config
                    .current_system
                    .as_deref()
                    .unwrap_or_else(|| host_system()),
            )
        } else {
            None
        };
        let globals = heap.sets.push(
            0,
            heap.freeze(
                0,
                call::build_globals(&heap, &config.nix_path, current_system, &config.store_dir),
            ),
        );
        Ok(Self {
            modules,
            root_module,
            import_cache: std::sync::LazyLock::new(Mutex::default),
            flakes: None,
            registry: OnceLock::new(),
            root_base_dir,
            store_dir: config.store_dir.clone(),
            physical_store_dir: config.physical_store_dir.clone().unwrap_or_else(|| PathBuf::from(&config.store_dir)),
            impure: config.impure,
            nix_path: config.nix_path.clone(),
            name_key: heap.intern(0, "name"),
            value_key: heap.intern(0, "value"),
            file_types: ["regular", "directory", "symlink", "unknown"]
                .map(|s| Value::symbol(heap.intern(0, s))),
            heap,
            globals,
            pool: WorkStealingPool::new(num_workers),
        })
    }
}

struct WorkerVm<'scope, 'env> {
    worker_id: usize,
    shared: &'scope SharedState<'env>,
    scope: &'scope Scope<'scope, 'env>,
    drv_hashes: nix_rs_core::derivation::HashModuloCache,
    regex_cache: [Option<Cache<String, CompiledRegex>>; 2],
    locals: Vec<Value>,
    fields: Vec<(SymId, Value)>,
    set_marks: Vec<usize>,
    stack: Vec<Value>,
    work: Vec<Task>,
    renders: Vec<RenderState>,
    coercing: FxHashSet<(bool, ArenaId)>,
    deep_seen: Vec<FxHashSet<(bool, ArenaId)>>,
    comparisons: Vec<ops::Comparison>,
    order_comparisons: Vec<ops::OrderCompare>,
    states: Vec<BuiltinFrame>,
    /// Ancestor thunks inherited from an enclosing parallel batch (checked only
    /// on contended `InProgress` thunks owned by another worker).
    ancestor_thunks: Vec<ArenaId>,
    /// Thunks directly claimed by this worker that must transition to `Failed`
    /// if evaluation unwinds with an error.
    owned_thunks: Vec<ArenaId>,
    current_program: u32,
    offset: u32,
}

/// Execute a program produced by [crate::compile] using the default parallel
/// thread pool configuration. Returns the rendered value without a trailing
/// newline. All runtime storage is freed on return.
pub fn evaluate(program: &Program, output: Output) -> std::result::Result<String, String> {
    evaluate_with_options(program, EvalOptions { output, threads: 0 })
}

/// Execute a program produced by [crate::compile] with explicit [EvalOptions].
pub fn evaluate_with_options(
    program: &Program,
    options: EvalOptions,
) -> std::result::Result<String, String> {
    evaluate_with_config(program, &EvalConfig::from(options))
}

/// Store artifacts synthesized in memory during evaluation (derivations,
/// copied local paths, and `builtins.toFile` files) without requiring write
/// access to `/nix/store`.
#[derive(Clone, Debug, Default)]
pub struct EvalArtifacts {
    pub derivations: BTreeMap<nix_rs_core::StorePath, nix_rs_core::derivation::Derivation>,
    pub copied_paths: BTreeMap<nix_rs_core::StorePath, PathBuf>,
    pub git_filtered_paths: std::collections::BTreeSet<nix_rs_core::StorePath>,
    pub text_files: BTreeMap<nix_rs_core::StorePath, Vec<u8>>,
}

impl EvalArtifacts {
    pub fn extend(&mut self, other: Self) {
        self.derivations.extend(other.derivations);
        self.copied_paths.extend(other.copied_paths);
        self.git_filtered_paths.extend(other.git_filtered_paths);
        self.text_files.extend(other.text_files);
    }
}

/// Rendered evaluation result paired with the in-memory store artifacts
/// produced while computing it.
#[derive(Clone, Debug)]
pub struct EvalOutput {
    pub rendered: String,
    pub artifacts: EvalArtifacts,
}

/// Parse, compile, and evaluate a `.nix` file (or directory containing
/// `default.nix`) with explicit [EvalConfig].
pub fn evaluate_file(path: &Path, config: &EvalConfig) -> std::result::Result<String, String> {
    evaluate_file_with_artifacts(path, config).map(|out| out.rendered)
}

/// Parse, compile, and evaluate a `.nix` file (or directory containing
/// `default.nix`), returning both the rendered value and synthesized store
/// artifacts.
pub fn evaluate_file_with_artifacts(
    path: &Path,
    config: &EvalConfig,
) -> std::result::Result<EvalOutput, String> {
    let mut target = path.to_path_buf();
    if target.is_dir() {
        target = target.join("default.nix");
    }
    let canon = fs::canonicalize(&target)
        .map_err(|e| format!("cannot read file '{}': {e}", target.display()))?;
    let source = fs::read_to_string(&canon)
        .map_err(|e| format!("cannot read file '{}': {e}", canon.display()))?;
    let ast = crate::parser::parse_file(&source)
        .map_err(|e| format!("syntax error in '{}': {e}", canon.display()))?;
    let program = crate::compile(&ast);
    let mut file_cfg = config.clone();
    file_cfg.base_dir = Some(
        canon
            .parent()
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("/")),
    );
    file_cfg.source_name = Some(canon.to_string_lossy().into_owned());
    file_cfg.is_file = true;
    evaluate_with_config_and_artifacts(&program, &file_cfg)
}

/// Execute a program produced by [crate::compile] with full [EvalConfig].
pub fn evaluate_with_config(
    program: &Program,
    config: &EvalConfig,
) -> std::result::Result<String, String> {
    run_program_with_artifacts(program, config, None).map(|out| out.rendered)
}

/// Execute a program produced by [crate::compile] with full [EvalConfig],
/// returning both the rendered output and synthesized store artifacts.
pub fn evaluate_with_config_and_artifacts(
    program: &Program,
    config: &EvalConfig,
) -> std::result::Result<EvalOutput, String> {
    run_program_with_artifacts(program, config, None)
}

fn run_program_with_artifacts(
    program: &Program,
    config: &EvalConfig,
    flakes: Option<flake::Sources>,
) -> std::result::Result<EvalOutput, String> {
    let num_workers = resolve_threads(config.threads);
    // Keep SharedState heap-allocated so evaluate() stays safe on small thread stacks (e.g. 256 KiB).
    let mut shared = Box::new(
        SharedState::new(program, config, num_workers)
            .map_err(|e| format!("resolving evaluation directory: {e}"))?,
    );
    shared.flakes = flakes;

    let rendered = std::thread::scope(|scope| {
        let _shutdown = PoolShutdownGuard(&shared.pool);
        let mut vm = WorkerVm::new_main(&shared, scope, config.output);
        if let Some(sources) = &shared.flakes {
            let request = vm
                .import_json_value(sources.request.clone())
                .map_err(|e| e.message)?;
            vm.work.push(Task::Apply(request));
            vm.work
                .push(Task::Apply(Value::Builtin(Builtin::FlakeSource)));
        }
        vm.enter(Closure {
            program: 0,
            chunk: 0,
            captures: ArenaId::from_shard0(0),
            scope: None,
        });
        while let Some(task) = vm.work.pop() {
            if vm.work.len() > MAX_WORK {
                let err = EvalError::fatal("evaluation stack limit exceeded");
                vm.fail_owned_thunks_from(0, &err);
                let module = vm.module(vm.current_program);
                let (line, column) = module.position(vm.offset);
                return Err(format!(
                    "{}:{line}:{column}: {}",
                    module.source_name, err.message
                ));
            }
            if let Err(err) = vm.step(task) {
                vm.fail_owned_thunks_from(0, &err);
                let module = vm.module(vm.current_program);
                let (line, column) = module.position(vm.offset);
                return Err(format!(
                    "{}:{line}:{column}: {}",
                    module.source_name, err.message
                ));
            }
        }
        assert!(vm.owned_thunks.is_empty());
        assert!(vm.locals.is_empty() && vm.states.is_empty());
        assert!(vm.set_marks.is_empty() && vm.fields.is_empty());
        if config.output == Output::Raw {
            return Ok(vm
                .nix_string(vm.stack[0])
                .map_err(|e| e.message)?
                .text
                .to_string());
        }
        Ok(vm.renders.pop().ok_or("missing render frame")?.text)
    })?;

    let derivations = std::mem::take(
        &mut *shared
            .heap
            .derivations
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner),
    );
    let mut copied_paths = std::mem::take(
        &mut *shared
            .heap
            .copied_paths
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner),
    );
    let mut git_filtered_paths = std::mem::take(
        &mut *shared
            .heap
            .git_filtered_paths
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner),
    );
    if let Some(sources) = &shared.flakes {
        for (sp, root, is_git) in sources.mounted_store_paths() {
            copied_paths.entry(sp.clone()).or_insert(root);
            if is_git {
                git_filtered_paths.insert(sp);
            }
        }
    }
    let text_files = std::mem::take(
        &mut *shared
            .heap
            .text_files
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner),
    );

    Ok(EvalOutput {
        rendered,
        artifacts: EvalArtifacts {
            derivations,
            copied_paths,
            git_filtered_paths,
            text_files,
        },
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
            drv_hashes: Default::default(),
            regex_cache: [None, None],
            locals: Vec::new(),
            fields: Vec::new(),
            set_marks: Vec::new(),
            stack: Vec::new(),
            work: Vec::new(),
            renders: Vec::new(),
            coercing: FxHashSet::default(),
            deep_seen: Vec::new(),
            comparisons: Vec::new(),
            order_comparisons: Vec::new(),
            states: Vec::new(),
            ancestor_thunks: Vec::new(),
            owned_thunks: Vec::new(),
            current_program: 0,
            offset: 0,
        }
    }

    #[inline]
    pub(super) fn module(&self, program_id: u32) -> &'scope Module<'env> {
        if program_id == 0 {
            &self.shared.root_module
        } else {
            self.shared
                .modules
                .get(ArenaId::from_shard0(program_id as usize - 1))
        }
    }

    #[inline]
    fn pop(&mut self) -> Value {
        let Some(value) = self.stack.pop() else {
            unreachable!("compiler emitted stack underflow")
        };
        value
    }

    #[inline]
    fn string_entry(&self, id: ArenaId) -> &'scope NixString {
        self.shared.heap.strings.get(id)
    }

    #[inline]
    fn path_entry(&self, id: ArenaId) -> &PathBuf {
        self.shared.heap.paths.get(id)
    }

    #[inline]
    fn list_items(&self, id: ArenaId) -> &'scope [Value] {
        self.shared.heap.lists.get(id)
    }

    #[inline]
    fn set_attrs(&self, id: ArenaId) -> attrs::AttrView<'scope> {
        self.shared.heap.attrs(id)
    }

    fn push_frozen(&mut self, attrs: Attrs) {
        assert!(attrs.windows(2).all(|p| p[0].0 < p[1].0));
        self.stack.push(Value::Set(
            self.shared.heap.sets.push(self.worker_id, attrs),
        ));
    }

    fn finish_set(&mut self) {
        let start = self
            .set_marks
            .pop()
            .unwrap_or_else(|| unreachable!("missing attribute set mark"));
        self.fields[start..].sort_unstable_by_key(|x| x.0);
        let attrs = self.fields[start..].into();
        self.fields.truncate(start);
        self.pop();
        self.push_frozen(attrs);
    }

    fn nix_string(&self, value: Value) -> Result<&'scope NixString> {
        match value.kind(&self.shared.heap) {
            Kind::String(id) => Ok(self.string_entry(id)),
            _ => Err("expected a string".into()),
        }
    }

    fn string_no_context(&self, value: Value) -> Result<&'scope str> {
        let s = self.nix_string(value)?;
        if !s.context.is_empty() {
            return Err(format!(
                "the string '{}' is not allowed to refer to a store path",
                s.text
            )
            .into());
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
    fn push_static(&mut self, text: &'static str) {
        self.stack.push(Value::String(
            self.shared.heap.intern(self.worker_id, text).string(),
        ));
    }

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
        self.shared.heap.lists.push(self.worker_id, list.into())
    }

    #[inline]
    fn push_list(&mut self, list: Vec<Value>) {
        let id = self.alloc_list(list);
        self.stack.push(Value::List(id));
    }

    #[inline]
    fn alloc_set(&self, set: AttrBuilder) -> ArenaId {
        self.shared
            .heap
            .sets
            .push(self.worker_id, self.shared.heap.freeze(self.worker_id, set))
    }

    #[inline]
    fn push_set(&mut self, set: AttrBuilder) {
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

    fn enter(&mut self, closure: Closure) -> usize {
        let module = self.module(closure.program);
        let program = module.program();
        let chunk = &program.chunks[closure.chunk as usize];
        let count = chunk.locals as usize;
        let pc = chunk.code_start;
        let locals = self.locals.len();
        self.locals.resize(locals + count, Value::EMPTY);
        self.work.push(Task::Run(Frame {
            stack_base: u32::try_from(self.stack.len())
                .unwrap_or_else(|_| unreachable!("operand stack limit")),
            owned_base: u32::try_from(self.owned_thunks.len())
                .unwrap_or_else(|_| unreachable!("thunk stack limit")),
            closure,
            locals,
            span: chunk.spans_start,
            pc,
        }));
        locals
    }

    #[inline]
    fn read_local(&self, slot: usize) -> Option<Value> {
        let v = self.locals[slot];
        match v.as_cell() {
            Some(id) => self.shared.heap.cells.get(id).read(),
            None => (v != Value::EMPTY).then_some(v),
        }
    }

    fn write_local(&mut self, slot: usize, value: Value) {
        if let Some(id) = self.locals[slot].as_cell() {
            self.shared.heap.cells.get(id).write(value);
        } else {
            self.locals[slot] = value;
        }
    }

    // Dynamic escape analysis. Promote exactly once, including when a
    // recursive binding captures an as-yet uninitialized forward reference.
    fn capture_local(&mut self, slot: usize) -> ArenaId {
        let value = self.locals[slot];
        if let Some(id) = value.as_cell() {
            return id;
        }
        let id = self
            .shared
            .heap
            .cells
            .push(self.worker_id, EvalCell::new(value));
        self.locals[slot] = Value::cell(id);
        id
    }

    #[inline]
    fn finish_thunk_ok(&self, id: ArenaId, value: Value) {
        if self.shared.heap.thunks.get(id).finish_ok(value) {
            self.shared.heap.notify_thunk(id);
        }
    }

    #[inline]
    fn finish_thunk_err(
        &self,
        id: ArenaId,
        program: u32,
        offset: u32,
        msg: Arc<str>,
        catchable: bool,
    ) {
        if self
            .shared
            .heap
            .thunks
            .get(id)
            .finish_err(program, offset, msg, catchable)
        {
            self.shared.heap.notify_thunk(id);
        }
    }

    fn fail_owned_thunks_from(&mut self, base: usize, err: &EvalError) {
        if self.owned_thunks.len() <= base {
            return;
        }
        let msg: Arc<str> = err.message.as_str().into();
        let program = self.current_program;
        let offset = self.offset;
        let catchable = err.catchable;
        while self.owned_thunks.len() > base {
            let Some(id) = self.owned_thunks.pop() else {
                unreachable!("thunk ownership underflow")
            };
            self.finish_thunk_err(id, program, offset, msg.clone(), catchable);
        }
    }

    /// Block on a thunk currently owned by another worker, transitioning it
    /// `Pending -> Awaited` and checking the lock-free wait graph for cross-thread
    /// cycles.
    fn wait_for_thunk(
        &mut self,
        id: ArenaId,
    ) -> std::result::Result<Value, (u32, u32, Arc<str>, bool)> {
        let thunk = self.shared.heap.thunks.get(id);
        // Short spin in case the owner finishes in a few nanoseconds.
        for _ in 0..16 {
            if let Some(done) = thunk.try_read_finished() {
                return done;
            }
            std::hint::spin_loop();
        }

        let stripe = self.shared.heap.wait_stripe(id);
        let mut guard = stripe
            .mutex
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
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
                return Err((
                    self.current_program,
                    self.offset,
                    "infinite recursion encountered".into(),
                    false,
                ));
            }
            if let Some(done) = thunk.try_read_finished() {
                self.shared.heap.wait_graph.clear(self.worker_id);
                drop(guard);
                return done;
            }
            guard = stripe
                .cv
                .wait_timeout(guard, Duration::from_millis(2))
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .0;
        }
    }

    // Suspend the consumer if needed. The thunk's result goes above all
    // existing operands, even when the requested slot isn't the top one.
    #[inline]
    fn ready(&mut self, slot: usize, resume: Task) -> Result<bool> {
        let Some(id) = self.stack[slot].as_thunk() else {
            return Ok(true);
        };
        self.force_slot(slot, id, resume)
    }

    fn force_slot(&mut self, slot: usize, id: ArenaId, resume: Task) -> Result<bool> {
        match self.shared.heap.thunks.get(id).try_claim(self.worker_id) {
            ClaimResult::Evaluated(value) => {
                self.stack[slot] = value;
                Ok(true)
            }
            ClaimResult::Failed(program, offset, msg, catchable) => {
                self.current_program = program;
                self.offset = offset;
                Err(EvalError {
                    message: msg.to_string(),
                    catchable,
                })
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
                    Err((program, offset, msg, catchable)) => {
                        self.current_program = program;
                        self.offset = offset;
                        Err(EvalError {
                            message: msg.to_string(),
                            catchable,
                        })
                    }
                }
            }
            ClaimResult::Claimed(expr) => {
                self.owned_thunks.push(id);
                self.work.push(resume);
                self.work.push(Task::Memoize(id, slot));
                match expr {
                    ThunkExpr::SourceHash(id, path) => self.source_hash(id, path)?,
                    ThunkExpr::Suspended(closure) => {
                        self.enter(closure);
                    }
                    ThunkExpr::Apply(f, arg) => {
                        self.stack.extend([f, arg]);
                        self.work.push(Task::Call);
                    }
                    ThunkExpr::Apply2(f, arg1, arg2) => {
                        self.work.push(Task::Apply(arg2));
                        self.stack.extend([f, arg1]);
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
    pub(super) fn eval_value_to_whnf(&mut self, value: Value) -> Result<Value> {
        let Some(id) = value.as_thunk() else {
            return Ok(value);
        };
        if let Some(done) = self.shared.heap.thunks.get(id).try_read_finished() {
            return done.map_err(|(_, _, msg, catchable)| EvalError {
                message: msg.to_string(),
                catchable,
            });
        }

        let locals_base = self.locals.len();
        let fields_base = self.fields.len();
        let sets_base = self.set_marks.len();
        let stack_base = self.stack.len();
        let work_base = self.work.len();
        let renders_base = self.renders.len();
        let deep_seen_base = self.deep_seen.len();
        let comparisons_base = self.comparisons.len();
        let order_comparisons_base = self.order_comparisons.len();
        let state_depth = self.states.len();
        let owned_base = self.owned_thunks.len();
        let saved_coercing = std::mem::take(&mut self.coercing);
        let saved_program = self.current_program;
        let saved_offset = self.offset;

        self.stack.push(value);
        self.work.push(Task::ForceTop);

        let mut err: Option<EvalError> = None;
        while self.work.len() > work_base {
            if self.work.len() > MAX_WORK {
                err = Some(EvalError::fatal("evaluation stack limit exceeded"));
                break;
            }
            let Some(task) = self.work.pop() else {
                unreachable!("missing task")
            };
            if let Err(e) = self.step(task) {
                err = Some(e);
                break;
            }
        }

        let outcome = if let Some(e) = err {
            self.fail_owned_thunks_from(owned_base, &e);
            self.locals.truncate(locals_base);
            self.fields.truncate(fields_base);
            self.set_marks.truncate(sets_base);
            self.stack.truncate(stack_base);
            self.work.truncate(work_base);
            Err(e)
        } else {
            let val = self.pop();
            assert_eq!(self.locals.len(), locals_base);
            assert_eq!(self.states.len(), state_depth);
            assert_eq!(self.set_marks.len(), sets_base);
            assert_eq!(self.fields.len(), fields_base);
            assert_eq!(self.stack.len(), stack_base);
            assert_eq!(self.owned_thunks.len(), owned_base);
            Ok(val)
        };

        self.renders.truncate(renders_base);
        self.deep_seen.truncate(deep_seen_base);
        self.comparisons.truncate(comparisons_base);
        self.order_comparisons.truncate(order_comparisons_base);
        self.states.truncate(state_depth);
        self.coercing = saved_coercing;
        self.current_program = saved_program;
        self.offset = saved_offset;
        outcome
    }

    /// Execute one speculative item from a parallel [Batch]. Errors are cached
    /// inside their respective [AtomicThunk]s so sequential consumers observe
    /// exact deterministic errors in canonical order.
    fn run_batch_item(&mut self, item: Value, kind: BatchKind) {
        match kind {
            BatchKind::Whnf => {
                let _ = self.eval_value_to_whnf(item);
            }
            BatchKind::ListToAttrs => {
                if let Ok(Kind::Set(set_id)) = self
                    .eval_value_to_whnf(item)
                    .map(|v| v.kind(&self.shared.heap))
                {
                    if let Some(&name_val) = self.set_attrs(set_id).get_sym(self.shared.name_key) {
                        let _ = self.eval_value_to_whnf(name_val);
                    }
                }
            }
            BatchKind::DeepRender { json, max_depth } => {
                self.force_deep_for_render(item, json, max_depth);
            }
        }
    }

    /// Locally force an item and shallow descendants (plus derivation `outPath`
    /// in JSON mode) without spawning nested batches.
    fn force_deep_for_render(&mut self, root: Value, json: bool, max_depth: u8) {
        let mut queue: Vec<(Value, u8)> = vec![(root, max_depth)];
        let mut visited: FxHashSet<(bool, ArenaId)> = FxHashSet::default();
        let mut budget: usize = 512;

        while let Some((val, depth)) = queue.pop() {
            if budget == 0 {
                break;
            }
            budget -= 1;
            let Ok(forced) = self.eval_value_to_whnf(val) else {
                continue;
            };
            match forced.kind(&self.shared.heap) {
                Kind::Set(id) => {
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
                Kind::List(id) => {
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

    fn end_builtin_after_tasks(&mut self, id: usize) {
        assert_eq!(self.states.len(), id + 1);
        self.work.push(Task::EndBuiltin {
            id,
            stack_base: self.stack.len(),
            owned_base: self.owned_thunks.len(),
        });
    }

    fn step(&mut self, task: Task) -> Result<()> {
        match task {
            Task::Run(frame) => return self.run(frame),
            Task::EndBuiltin {
                id,
                stack_base,
                owned_base,
            } => {
                assert_eq!(self.states.len(), id + 1);
                assert_eq!(self.stack.len(), stack_base + 1);
                assert_eq!(self.owned_thunks.len(), owned_base);
                self.states.pop();
            }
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
            Task::AddPath(named) => return self.add_path(named),
            Task::Apply(arg) => {
                self.stack.push(arg);
                self.work.push(Task::Call);
            }
            Task::Builtin(b) => return self.builtin(b),
            Task::Compare => return self.compare(),
            Task::CompareOrder => return self.compare_order(),
            Task::Join(count, separator) => return self.join(count, separator),
            Task::JoinSep(count, sep_id) => return self.join_with_sep(count, sep_id),
            Task::JoinPath(count, prog_id) => return self.join_path(count, prog_id),
            Task::Stringify(value, mode) => {
                self.stack.push(value);
                self.work.push(Task::Coerce(mode));
            }
            Task::Throw => {
                let message = self.pop();
                return Err(EvalError::thrown(
                    self.nix_string(message)?.text.to_string(),
                ));
            }
            Task::Abort => {
                let message = self.pop();
                return Err(EvalError::fatal(self.nix_string(message)?.text.to_string()));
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
                let rendered = self.renders.pop().ok_or("missing render frame")?;
                self.push_nix_string(NixString::with_context(rendered.text, rendered.context));
            }
            Task::FinishTrace(is_warn) => {
                let rendered = self.renders.pop().ok_or("missing render frame")?;
                if is_warn {
                    eprintln!("evaluation warning: {}", rendered.text);
                } else {
                    eprintln!("trace: {}", rendered.text);
                }
            }
            Task::Emit(text) => self
                .renders
                .last_mut()
                .ok_or("missing render frame")?
                .text
                .push_str(text),
            Task::Unmark(set, id) => {
                self.renders
                    .last_mut()
                    .ok_or("missing render frame")?
                    .seen
                    .remove(&(set, id));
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
            Task::ImportLoad { scope } => return self.import_load(scope),
            Task::ElemStep(id) => return self.elem_step(id),
            Task::AllAnyStep(id) => return self.all_any_step(id),
            Task::PartitionStep(id) => return self.partition_step(id),
            Task::ConcatMapStep(id) => return self.concat_map_step(id),
            Task::GroupByStep(id) => return self.group_by_step(id),
            Task::CatAttrsStep(id) => return self.cat_attrs_step(id),
            Task::ZipAttrsStep(id) => return self.zip_attrs_step(id),
            Task::ReplaceStringsStep(id) => return self.replace_strings_step(id),
            Task::SortStep(id) => return self.sort_step(id),
            Task::GenericClosureStep(id) => return self.generic_closure_step(id),
            Task::FindFileStep(id) => return self.find_file_step(id),
            Task::ConvertHashStep(id) => return self.convert_hash_step(id),
            Task::ToXmlStep(id) => return self.xml_step(id),
            Task::ToXmlValue(id) => return self.xml_value(id),
            _ if !self.ready(self.stack.len() - 1, task)? => {}
            Task::CompareSetType(a, b, right) => return self.compare_set_type(a, b, right),
            Task::Memoize(id, slot) => {
                // Force through chains of aliases before clearing a blackhole.
                let result = self.pop();
                let popped_owned = self.owned_thunks.pop();
                assert_eq!(popped_owned, Some(id));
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
            Task::Lookup(name_id, parent) => {
                let set = self.pop().set()?;
                let key = self.string_entry(name_id).text.clone();
                if let Some(&value) = self.set_attrs(set).get(&key) {
                    self.stack.push(value);
                } else {
                    self.lookup_in_with(name_id, parent)?;
                }
            }
            Task::Overrides => {
                let overlay = self.pop().set()?;
                let base = self.pop().set()?;
                let merged = self.set_attrs(base).merge(self.set_attrs(overlay));
                self.set_marks.push(self.fields.len());
                self.fields.extend_from_slice(&merged);
                self.push_frozen(merged);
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
        match val.kind(&self.shared.heap) {
            Kind::List(id) => {
                if !self
                    .deep_seen
                    .last_mut()
                    .ok_or("missing deep force frame")?
                    .insert((false, id))
                {
                    return Ok(());
                }
                let items = self.list_items(id).to_vec();
                self.pre_force_parallel_values(&items, 16, BatchKind::Whnf);
                for item in items.into_iter().rev() {
                    self.stack.push(item);
                    self.work.push(Task::DeepForce);
                }
            }
            Kind::Set(id) => {
                if !self
                    .deep_seen
                    .last_mut()
                    .ok_or("missing deep force frame")?
                    .insert((true, id))
                {
                    return Ok(());
                }
                let values: Vec<Value> = self.set_attrs(id).values().copied().collect();
                self.pre_force_parallel_values(&values, 16, BatchKind::Whnf);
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
    fn pre_force_parallel_values(&mut self, values: &[Value], min_thunks: usize, kind: BatchKind) {
        if self.shared.pool.num_workers() <= 1 || values.len() < min_thunks {
            return;
        }
        let mut to_eval = Vec::new();
        for &v in values {
            if let Kind::Thunk(tid) = v.kind(&self.shared.heap) {
                if self.shared.heap.thunks.get(tid).is_unevaluated() {
                    to_eval.push(v);
                }
            }
        }
        if to_eval.len() >= min_thunks {
            self.shared.pool.submit_and_wait(self, to_eval, kind);
        }
    }

    fn lookup(&mut self, key: SymId, scope: Option<ArenaId>, chain: Value) -> Result<()> {
        if let Some(scope_set) = scope {
            if let Some(&value) = self.set_attrs(scope_set).get_sym(key) {
                self.stack.push(value);
                return Ok(());
            }
        }
        if let Some(&value) = self.set_attrs(self.shared.globals).get_sym(key) {
            self.stack.push(value);
            return Ok(());
        }
        self.lookup_in_with(key.string(), chain)
    }

    fn lookup_in_with(&mut self, name_id: ArenaId, chain: Value) -> Result<()> {
        if let Kind::With(id) = chain.kind(&self.shared.heap) {
            let &(scope, parent) = self.shared.heap.namespaces.get(id);
            self.stack.push(scope);
            self.work.push(Task::Lookup(name_id, parent));
            Ok(())
        } else {
            let key = self.string_entry(name_id).text.clone();
            Err(format!("undefined variable '{key}'").into())
        }
    }

    fn run(&mut self, mut frame: Frame) -> Result<()> {
        let prog_id = frame.closure.program;
        let module = self.module(prog_id);
        let program = module.program();
        self.current_program = prog_id;
        loop {
            let op = program.code[frame.pc as usize];
            // Compiler jumps only go forward. Walk the sparse span stream once
            // across resumptions, skipping blocks on longer jumps.
            let spans = &program.spans;
            if spans
                .get(frame.span as usize + 1)
                .is_some_and(|s| s.0 <= frame.pc)
            {
                frame.span += 1;
                if spans
                    .get(frame.span as usize + 1)
                    .is_some_and(|s| s.0 <= frame.pc)
                {
                    frame.span =
                        crate::limits::index32(spans.partition_point(|s| s.0 <= frame.pc) - 1);
                }
            }
            let span_start = spans[frame.span as usize].1;
            self.offset = span_start;
            use OpCode::*;

            if matches!(op.opcode(), LoadLocalSelect) {
                let index = op.arg() as usize;
                let (slot, symbol) = program.local_selects[index];
                let key = module.string_ids[symbol.0 as usize].string();
                let value = self
                    .read_local(frame.locals + slot as usize)
                    .ok_or("uninitialized variable")?;
                self.stack.push(value);
                frame.pc += 1;
                let top = self.stack.len() - 1;
                let resume_at = self.work.len();
                if !self.ready(top, Task::SelectAttr(key))? {
                    self.work.insert(resume_at, Task::Run(frame));
                    return Ok(());
                }
                let set = self.pop().set()?;
                let name = program.string(symbol);
                let value = self
                    .set_attrs(set)
                    .get_sym(module.string_ids[symbol.0 as usize])
                    .copied()
                    .ok_or_else(|| format!("attribute '{name}' missing"))?;
                self.stack.push(value);
                continue;
            }

            let n = self.stack.len();
            let retry = Task::Run(frame);
            match op.opcode() {
                Select | TrySelect | HasAttr | Binary => {
                    if !self.ready(n - 2, retry)? || !self.ready(n - 1, retry)? {
                        return Ok(());
                    }
                }
                InsertDynamic if !self.ready(n - 2, retry)? => return Ok(()),
                SelectConst | TrySelectConst | HasAttrConst | CheckSetJump => {
                    if !self.ready(n - 1, retry)? {
                        return Ok(());
                    }
                }
                Unary | Assert | JumpIfFalse | AndJump | OrJump | ImplyJump | CheckBool => {
                    if !self.ready(n - 1, retry)? {
                        return Ok(());
                    }
                }
                _ => {}
            }
            frame.pc += 1;
            let local = |i: u32| frame.locals + i as usize;
            let heap = &self.shared.heap;
            let capture = |i: u32| *heap.captures.get(frame.closure.captures.offset(i as usize));
            match op.opcode() {
                Return => {
                    assert_eq!(self.stack.len(), frame.stack_base as usize + 1);
                    assert_eq!(self.owned_thunks.len(), frame.owned_base as usize);
                    self.locals.truncate(frame.locals);
                    return Ok(());
                }
                SmallInt => self.stack.push(self.int(op.signed_arg() as i64)),
                Number => {
                    let num = program.numbers[op.arg() as usize];
                    self.stack.push(match num {
                        LiteralNumber::Integer(i) => self.int(i),
                        LiteralNumber::Float(f) => Value::Float(f),
                    });
                }
                Text => {
                    self.stack
                        .push(Value::symbol(module.string_ids[op.arg() as usize]));
                }
                Bool => self.stack.push(Value::Bool(op.arg() != 0)),
                CurrentPosition => {
                    if module.is_file {
                        let (line, col) = module.position(span_start);
                        let file_id =
                            self.alloc_string(NixString::plain(module.source_name.clone()));
                        let mut attrs = AttrBuilder::new();
                        attrs.insert("column".into(), self.int(col as i64));
                        attrs.insert("file".into(), Value::String(file_id));
                        attrs.insert("line".into(), self.int(line as i64));
                        self.push_set(attrs);
                    } else {
                        self.stack.push(Value::Null);
                    }
                }
                SearchPath => {
                    let name = program.strings[op.arg() as usize].to_owned();
                    if let Some(corepkg) = search_path::resolve_corepkg(&name) {
                        self.push_path(corepkg);
                        continue;
                    }
                    if !self.shared.impure && self.shared.nix_path.is_empty() {
                        return Err(format!(
                        "cannot look up '<{name}>' in pure evaluation mode (use '--impure' to override)"
                    )
                    .into());
                    }
                    let found = search_path::find_file(
                        &self.shared.registry,
                        &self.shared.nix_path,
                        &self.shared.root_base_dir,
                        &name,
                    )?;
                    self.push_path(found);
                }
                ToPathPart => {
                    self.work.push(Task::Run(frame));
                    self.work.push(Task::Coerce(CoerceMode::NO_COPY));
                    return Ok(());
                }
                JoinPath => {
                    let count = op.arg() as usize;
                    self.work.push(Task::Run(frame));
                    self.work.push(Task::JoinPath(count, prog_id));
                    return Ok(());
                }
                Local | Upvalue => {
                    let value = if matches!(op.opcode(), Local) {
                        self.read_local(local(op.arg()))
                    } else {
                        heap.cells.get(capture(op.arg())).read()
                    };
                    self.stack.push(value.ok_or("uninitialized variable")?);
                }
                Init | InitDefault => {
                    let value = self.pop();
                    let slot = local(op.arg());
                    if op.opcode() == Init || self.read_local(slot).is_none() {
                        self.write_local(slot, value);
                    }
                }
                Global | ResolveWith => {
                    let chain = if matches!(op.opcode(), ResolveWith) {
                        self.pop()
                    } else {
                        Value::Null
                    };
                    let name_id = module.string_ids[op.arg() as usize];
                    let mark = self.work.len();
                    self.lookup(
                        name_id,
                        frame.closure.scope.map(|id| ArenaId(id.get() - 1)),
                        chain,
                    )?;
                    if self.work.len() > mark {
                        self.work.insert(mark, Task::Run(frame));
                        return Ok(());
                    }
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
                Thunk | Closure => {
                    let chunk_id = op.arg();
                    let cap_specs = {
                        let chunk = &program.chunks[chunk_id as usize];
                        let start = chunk.captures_start as usize;
                        let end = start + chunk.captures_len as usize;
                        &program.captures[start..end]
                    };
                    let mut spec_iter = cap_specs.iter();
                    let captures = heap.captures.push_n(self.worker_id, cap_specs.len(), || {
                        let spec = *spec_iter
                            .next()
                            .unwrap_or_else(|| unreachable!("missing formal parameter"));
                        match spec.local_slot() {
                            Some(slot) => self.capture_local(local(slot)),
                            None => capture(spec.index()),
                        }
                    });
                    let closure = self::Closure {
                        program: prog_id,
                        chunk: chunk_id,
                        captures,
                        scope: frame.closure.scope,
                    };
                    let value = if matches!(op.opcode(), Thunk) {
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
                TailCall => {
                    self.locals.truncate(frame.locals);
                    self.work.push(Task::Call);
                    return Ok(());
                }
                List => {
                    let count = op.arg() as usize;
                    let items = self.stack.split_off(n - count);
                    self.push_list(items);
                }
                NewSet => {
                    self.set_marks.push(self.fields.len());
                    self.stack.push(Value::Null);
                }
                FinishSet => self.finish_set(),
                Dup => self.stack.push(self.stack[n - 1]),
                Insert => {
                    let value = self.pop();
                    self.fields
                        .push((module.string_ids[op.arg() as usize], value));
                }
                InsertDynamic => {
                    let value = self.pop();
                    let key = self.pop();
                    if key != Value::Null {
                        let name = self.string_no_context(key)?;
                        let sym = heap.intern(self.worker_id, name);
                        let start = *self.set_marks.last().ok_or("missing attribute set mark")?;
                        if self.fields[start..].iter().any(|x| x.0 == sym) {
                            return Err(format!("attribute '{name}' already defined").into());
                        }
                        self.fields.push((sym, value));
                    }
                }
                ApplyOverrides => {
                    self.finish_set();
                    let set = self.stack[n - 1].set()?;
                    let overrides = *self
                        .set_attrs(set)
                        .get("__overrides")
                        .ok_or("missing overrides attribute")?;
                    self.stack.push(overrides);
                    self.work.push(Task::Run(frame));
                    self.work.push(Task::Overrides);
                    return Ok(());
                }
                Select | TrySelect | HasAttr => {
                    let key = self.pop();
                    let base = self.pop();
                    let name = self.string_no_context(key)?;
                    let found = match base.kind(&self.shared.heap) {
                        Kind::Set(id) => match key.as_symbol() {
                            Some(k) => self.set_attrs(id).get_sym(k),
                            None => self.set_attrs(id).get(name),
                        }
                        .copied(),
                        _ => None,
                    };
                    match op.opcode() {
                        HasAttr => self.stack.push(Value::Bool(found.is_some())),
                        TrySelect => match found {
                            Some(value) => self.stack.push(value),
                            None => frame.pc = op.arg(),
                        },
                        _ => match found {
                            Some(value) => self.stack.push(value),
                            None => return Err(format!("attribute '{name}' missing").into()),
                        },
                    }
                }
                SelectConst => {
                    let name = &program.strings[op.arg() as usize];
                    let base = self.pop();
                    let found = match base.kind(&self.shared.heap) {
                        Kind::Set(id) => self
                            .set_attrs(id)
                            .get_sym(module.string_ids[op.arg() as usize])
                            .copied(),
                        _ => None,
                    };
                    match found {
                        Some(value) => self.stack.push(value),
                        None => return Err(format!("attribute '{name}' missing").into()),
                    }
                }
                TrySelectConst => {
                    let (symbol, target) = program.try_consts[op.arg() as usize];
                    let name = module.string_ids[symbol.0 as usize];
                    let base = self.pop();
                    let found = match base.kind(&self.shared.heap) {
                        Kind::Set(id) => self.set_attrs(id).get_sym(name).copied(),
                        _ => None,
                    };
                    match found {
                        Some(value) => self.stack.push(value),
                        None => frame.pc = target,
                    }
                }
                HasAttrConst => {
                    let name = module.string_ids[op.arg() as usize];
                    let base = self.pop();
                    let found = matches!(base.kind(&self.shared.heap), Kind::Set(id) if self.set_attrs(id).get_sym(name).is_some()
                    );
                    self.stack.push(Value::Bool(found));
                }
                CheckSetJump => {
                    if !matches!(self.stack[n - 1].kind(&self.shared.heap), Kind::Set(_)) {
                        self.stack.pop();
                        frame.pc = op.arg();
                    }
                }
                SelectThunk => {
                    let key = module.string_ids[op.arg() as usize].string();
                    let source = self.pop();
                    let value = self.thunk(ThunkExpr::Select(source, key));
                    self.stack.push(value);
                }
                ApplyThunk => {
                    let arg = self.pop();
                    let function = self.pop();
                    let value = self.thunk(ThunkExpr::Apply(function, arg));
                    self.stack.push(value);
                }
                PathConst => {
                    let index = op.arg() as usize;
                    match &module.path_constants[index] {
                        Ok(id) => self.stack.push(Value::Path(*id)),
                        Err(message) => return Err(message.to_string().into()),
                    }
                }
                Unary => {
                    let unary = decode_unary(op.arg()).ok_or("invalid unary opcode argument")?;
                    self.unary(unary)?;
                }
                Binary => {
                    let binary = decode_binary(op.arg()).ok_or("invalid binary opcode argument")?;
                    let mark = self.work.len();
                    self.binary(binary)?;
                    if self.work.len() > mark {
                        self.work.insert(mark, Task::Run(frame));
                        return Ok(());
                    }
                }
                Jump => frame.pc = op.arg(),
                CheckBool => {
                    self.stack[n - 1].boolean()?;
                }
                Assert => {
                    if !self.pop().boolean()? {
                        return Err(EvalError::thrown("assertion failed"));
                    }
                }
                JumpIfFalse => {
                    if !self.pop().boolean()? {
                        frame.pc = op.arg();
                    }
                }
                AndJump | OrJump | ImplyJump => {
                    let value = self.pop().boolean()?;
                    let kind = op.opcode();
                    if value == matches!(kind, OrJump) {
                        self.stack.push(Value::Bool(!matches!(kind, AndJump)));
                        frame.pc = op.arg();
                    }
                }
                ToStringWithContext => {
                    self.work.push(Task::Run(frame));
                    self.work.push(Task::Coerce(CoerceMode::INTERPOLATE));
                    return Ok(());
                }
                JoinString => self.join(op.arg() as usize, "")?,
                LoadLocalSelect => unreachable!("handled before dispatch"),
            }
        }
    }
}

#[cfg(test)]
#[forbid(unsafe_code)]
mod tests;

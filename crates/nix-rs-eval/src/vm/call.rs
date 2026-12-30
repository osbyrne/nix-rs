use super::Kind;
use super::{
    builtins_ext::{
        AllAnyState, CatAttrsState, ClosurePhase, ConcatMapState, ConvertHashPhase,
        ConvertHashState, ElemState, FindFilePhase, FindFileState, GenericClosureState,
        GroupByState, PartitionState, ReplacePhase, ReplaceStringsState, SortState, ToXmlState,
        XmlEvent, ZipAttrsState,
    },
    context::{ContextElement, NixString, StringContext},
    heap::{ArenaId, AtomicThunk, SharedHeap, ThunkExpr},
    pool::BatchKind,
    search_path::SearchPathEntry,
    version::{compare_versions, parse_drv_name, split_version},
    AttrBuilder, CoerceMode, RenderState, Result, Task, Value, WorkerVm,
};
use crate::{ast::BinaryOp, bytecode::ChunkKind};
use nix_rs_core::{hash::HashAlgorithm, make_text_path, placeholder, StorePath};
use rustc_hash::FxHashSet;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fs::{self, File};
use std::io;
use std::path::Path;
use std::sync::Arc;

#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Builtin {
    // Core evaluation & lists
    ToString = 0,
    Map,
    GenList,
    Foldl,
    Filter,
    Length,
    Head,
    Tail,
    ElemAt,
    ConcatLists,
    ConcatStringsSep,
    Seq,
    DeepSeq,
    Parallel,
    Throw,
    Abort,
    // Attribute sets
    AttrNames,
    AttrValues,
    ListToAttrs,
    HasAttr,
    GetAttr,
    RemoveAttrs,
    // JSON & TOML
    ToJson,
    FromJson,
    FromToml,
    // Hashing, filesystem & paths
    HashString,
    HashFile,
    ReadFile,
    ReadDir,
    PathExists,
    ReadFileType,
    BaseNameOf,
    DirOf,
    // Contexts & derivations
    Placeholder,
    DerivationStrict,
    Derivation,
    ToFile,
    GetContext,
    HasContext,
    UnsafeDiscardStringContext,
    AppendContext,
    // Type predicates
    TypeOf,
    IsNull,
    IsBool,
    IsInt,
    IsFloat,
    IsString,
    IsPath,
    IsList,
    IsAttrs,
    IsFunction,
    // Imports & search path
    Import,
    ScopedImport,
    FindFile,
    // Strings & regex
    StringLength,
    Substring,
    ReplaceStrings,
    Match,
    Split,
    // Versions & drv names
    ParseDrvName,
    SplitVersion,
    CompareVersions,
    // Error handling & tracing
    TryEval,
    Trace,
    Warn,
    AddErrorContext,
    // Extended list & attrset operations
    Elem,
    ConcatMap,
    All,
    Any,
    Partition,
    Sort,
    MapAttrs,
    IntersectAttrs,
    CatAttrs,
    GroupBy,
    ZipAttrsWith,
    FunctionArgs,
    GenericClosure,
    // Arithmetic, bitwise & math
    Add,
    Sub,
    Mul,
    Div,
    LessThan,
    BitAnd,
    BitOr,
    BitXor,
    Ceil,
    Floor,
    // Misc nixpkgs/lib builtins
    GetEnv,
    UnsafeGetAttrPos,
    ConvertHash,
    StorePath,
    ToXml,
    FlakeSource,
    AddPath,
}

use Builtin::*;

pub(super) const BUILTINS: &[(Builtin, &str, usize, bool)] = &[
    // (variant, name, arity, is_top_level_global) — MUST match #[repr(u8)] order!
    (ToString, "toString", 1, true),
    (Map, "map", 2, true),
    (GenList, "genList", 2, false),
    (Foldl, "foldl'", 3, false),
    (Filter, "filter", 2, false),
    (Length, "length", 1, false),
    (Head, "head", 1, false),
    (Tail, "tail", 1, false),
    (ElemAt, "elemAt", 2, false),
    (ConcatLists, "concatLists", 1, false),
    (ConcatStringsSep, "concatStringsSep", 2, false),
    (Seq, "seq", 2, false),
    (DeepSeq, "deepSeq", 2, false),
    (Parallel, "parallel", 2, false),
    (Throw, "throw", 1, true),
    (Abort, "abort", 1, true),
    (AttrNames, "attrNames", 1, false),
    (AttrValues, "attrValues", 1, false),
    (ListToAttrs, "listToAttrs", 1, false),
    (HasAttr, "hasAttr", 2, false),
    (GetAttr, "getAttr", 2, false),
    (RemoveAttrs, "removeAttrs", 2, true),
    (ToJson, "toJSON", 1, false),
    (FromJson, "fromJSON", 1, false),
    (FromToml, "fromTOML", 1, true),
    (HashString, "hashString", 2, false),
    (HashFile, "hashFile", 2, false),
    (ReadFile, "readFile", 1, false),
    (ReadDir, "readDir", 1, false),
    (PathExists, "pathExists", 1, false),
    (ReadFileType, "readFileType", 1, false),
    (BaseNameOf, "baseNameOf", 1, true),
    (DirOf, "dirOf", 1, true),
    (Placeholder, "placeholder", 1, true),
    (DerivationStrict, "derivationStrict", 1, true),
    (Derivation, "derivation", 1, true),
    (ToFile, "toFile", 2, false),
    (GetContext, "getContext", 1, false),
    (HasContext, "hasContext", 1, false),
    (
        UnsafeDiscardStringContext,
        "unsafeDiscardStringContext",
        1,
        false,
    ),
    (AppendContext, "appendContext", 2, false),
    (TypeOf, "typeOf", 1, false),
    (IsNull, "isNull", 1, true),
    (IsBool, "isBool", 1, false),
    (IsInt, "isInt", 1, false),
    (IsFloat, "isFloat", 1, false),
    (IsString, "isString", 1, false),
    (IsPath, "isPath", 1, false),
    (IsList, "isList", 1, false),
    (IsAttrs, "isAttrs", 1, false),
    (IsFunction, "isFunction", 1, false),
    (Import, "import", 1, true),
    (ScopedImport, "scopedImport", 2, true),
    (FindFile, "findFile", 2, false),
    (StringLength, "stringLength", 1, false),
    (Substring, "substring", 3, false),
    (ReplaceStrings, "replaceStrings", 3, false),
    (Match, "match", 2, false),
    (Split, "split", 2, false),
    (ParseDrvName, "parseDrvName", 1, false),
    (SplitVersion, "splitVersion", 1, false),
    (CompareVersions, "compareVersions", 2, false),
    (TryEval, "tryEval", 1, false),
    (Trace, "trace", 2, false),
    (Warn, "warn", 2, false),
    (AddErrorContext, "addErrorContext", 2, false),
    (Elem, "elem", 2, false),
    (ConcatMap, "concatMap", 2, false),
    (All, "all", 2, false),
    (Any, "any", 2, false),
    (Partition, "partition", 2, false),
    (Sort, "sort", 2, false),
    (MapAttrs, "mapAttrs", 2, false),
    (IntersectAttrs, "intersectAttrs", 2, false),
    (CatAttrs, "catAttrs", 2, false),
    (GroupBy, "groupBy", 2, false),
    (ZipAttrsWith, "zipAttrsWith", 2, false),
    (FunctionArgs, "functionArgs", 1, false),
    (GenericClosure, "genericClosure", 1, false),
    (Add, "add", 2, false),
    (Sub, "sub", 2, false),
    (Mul, "mul", 2, false),
    (Div, "div", 2, false),
    (LessThan, "lessThan", 2, false),
    (BitAnd, "bitAnd", 2, false),
    (BitOr, "bitOr", 2, false),
    (BitXor, "bitXor", 2, false),
    (Ceil, "ceil", 1, false),
    (Floor, "floor", 1, false),
    (GetEnv, "getEnv", 1, false),
    (UnsafeGetAttrPos, "unsafeGetAttrPos", 2, false),
    (ConvertHash, "convertHash", 1, false),
    (StorePath, "storePath", 1, false),
    (ToXml, "toXML", 1, false),
    (FlakeSource, "flakeSource", 1, false),
    (AddPath, "path", 1, false),
];

impl Builtin {
    #[inline]
    pub(super) fn from_u8(code: u8) -> Self {
        BUILTINS[code as usize].0
    }

    #[inline]
    pub(super) fn name(self) -> &'static str {
        BUILTINS[self as usize].1
    }

    #[inline]
    pub(super) fn arity(self) -> usize {
        BUILTINS[self as usize].2
    }
}

pub(super) fn build_globals(
    heap: &SharedHeap,
    nix_path: &[SearchPathEntry],
    current_system: Option<&str>,
    store_dir: &str,
) -> AttrBuilder {
    let store_dir = heap.strings.push(0, NixString::plain(store_dir));
    let nix_version = heap.strings.push(0, NixString::plain("2.36.1"));
    let mut nix_path_items = Vec::with_capacity(nix_path.len());
    for entry in nix_path {
        let p_id = heap.strings.push(0, NixString::plain(entry.path.as_str()));
        let pref_id = heap
            .strings
            .push(0, NixString::plain(entry.prefix.as_str()));
        let mut attrs = AttrBuilder::new();
        attrs.insert("path".into(), Value::String(p_id));
        attrs.insert("prefix".into(), Value::String(pref_id));
        let set_id = heap.sets.push(0, heap.freeze(0, attrs));
        nix_path_items.push(Value::Set(set_id));
    }
    let nix_path_list = Value::List(heap.lists.push(0, nix_path_items.into()));

    let mut builtins = AttrBuilder::from([
        ("true".into(), Value::Bool(true)),
        ("false".into(), Value::Bool(false)),
        ("null".into(), Value::Null),
    ]);
    let mut globals = builtins.clone();
    builtins.insert("storeDir".into(), Value::String(store_dir));
    globals.insert("__storeDir".into(), Value::String(store_dir));
    builtins.insert("nixVersion".into(), Value::String(nix_version));
    globals.insert("__nixVersion".into(), Value::String(nix_version));
    builtins.insert("langVersion".into(), Value::integer(6, heap, 0));
    globals.insert("__langVersion".into(), Value::integer(6, heap, 0));
    builtins.insert("nixPath".into(), nix_path_list);
    globals.insert("__nixPath".into(), nix_path_list);
    if let Some(sys) = current_system {
        let sys_id = heap.strings.push(0, NixString::plain(sys));
        builtins.insert("currentSystem".into(), Value::String(sys_id));
        globals.insert("__currentSystem".into(), Value::String(sys_id));
    }
    for &(builtin, name, _, is_global) in BUILTINS {
        // The driver receives this capability directly. Imported code
        // must never see it in builtins or the global scope.
        if builtin == FlakeSource {
            continue;
        }
        builtins.insert(name.into(), Value::Builtin(builtin));
        let global = if is_global {
            name.to_owned()
        } else {
            format!("__{name}")
        };
        globals.insert(global.into(), Value::Builtin(builtin));
    }
    let set_id = heap.sets.push_cyclic(0, |set_id| {
        let set = Value::Set(set_id);
        builtins.insert("builtins".into(), set);
        globals.insert("builtins".into(), set);
        heap.freeze(0, builtins)
    });
    debug_assert_eq!(globals.get("builtins"), Some(&Value::Set(set_id)));
    globals
}

pub(super) struct FilterState {
    pub(super) pred: Value,
    pub(super) list: ArenaId,
    pub(super) index: usize,
    pub(super) kept: Vec<Value>,
}

pub(super) struct ParallelFilterState {
    pub(super) list: ArenaId,
    pub(super) checks: Vec<Value>,
    pub(super) index: usize,
    pub(super) kept: Vec<Value>,
}

pub(super) struct ListToAttrsState {
    pub(super) list: ArenaId,
    pub(super) index: usize,
    pub(super) attrs: Vec<(super::SymId, Value)>,
}

pub(super) struct ConcatListsState {
    pub(super) list: ArenaId,
    pub(super) index: usize,
    pub(super) items: Vec<Value>,
}

pub(super) struct RemoveAttrsState {
    pub(super) set: ArenaId,
    pub(super) list: ArenaId,
    pub(super) index: usize,
    pub(super) remove: Vec<super::SymId>,
}

pub(super) struct AppendContextState {
    pub(super) base_str: ArenaId,
    pub(super) entries: Vec<(StorePath, Value)>,
    pub(super) current_path: Option<StorePath>,
    pub(super) current_attrs: Option<ArenaId>,
    pub(super) sub_phase: AppendSubPhase,
    pub(super) outputs_list: Option<(ArenaId, usize)>,
    pub(super) context: StringContext,
}

#[derive(Clone, Copy)]
pub(super) enum AppendSubPhase {
    EntrySet,
    CheckPath,
    CheckAllOutputs,
    CheckOutputsList,
    OutputItem,
}

impl WorkerVm<'_, '_> {
    pub(super) fn call(&mut self) -> Result<()> {
        let n = self.stack.len();
        if !self.ready(n - 2, Task::Call)? {
            return Ok(());
        }
        match self.stack[n - 2].kind(&self.shared.heap) {
            Kind::Closure(id) => {
                let (closure, _) = *self.shared.heap.closures.get(id);
                let is_pattern = matches!(
                    self.module(closure.program).program().chunks[closure.chunk as usize].kind,
                    ChunkKind::Pattern { .. }
                );
                if is_pattern && !self.ready(n - 1, Task::Call)? {
                    return Ok(());
                }
                let arg = self.pop();
                self.pop();
                let base = self.enter(closure);
                self.locals[base] = arg;
                let module = self.module(closure.program);
                let chunk = &module.program().chunks[closure.chunk as usize];
                if let ChunkKind::Pattern { ellipsis, .. } = chunk.kind {
                    let formals = chunk.formals(module.program());
                    let attrs = self.set_attrs(arg.set()?);
                    let mut matched = 0;
                    for (i, formal) in formals.iter().enumerate() {
                        let name = module.program().string(formal.name());
                        if let Some(value) =
                            attrs.get_sym(module.string_ids[formal.name().0 as usize])
                        {
                            self.locals[base + 1 + i] = *value;
                            matched += 1;
                        } else if !formal.optional() {
                            return Err(format!("missing required argument '{name}'").into());
                        }
                    }
                    if !ellipsis && matched != attrs.len() {
                        return Err("unexpected argument in function call".into());
                    }
                }
            }
            Kind::Set(id) => {
                let functor = *self
                    .set_attrs(id)
                    .get("__functor")
                    .ok_or("expected a function")?;
                let arg = self.pop();
                let set = self.pop();
                self.work.push(Task::Apply(arg));
                self.stack.extend([functor, set]);
                self.work.push(Task::Call);
            }
            Kind::Builtin(b) => {
                let arg = self.pop();
                self.pop();
                if b.arity() > 1 {
                    let id = self.shared.heap.partials.push(self.worker_id, vec![arg]);
                    self.stack.push(Value::Partial(b, id));
                } else {
                    self.stack.push(arg);
                    self.work.push(Task::Builtin(b));
                }
            }
            Kind::Partial(b, pid) => {
                let arg = self.pop();
                self.pop();
                let prev = self.shared.heap.partials.get(pid);
                if prev.len() + 1 < b.arity() {
                    let mut next = prev.clone();
                    next.push(arg);
                    let id = self.shared.heap.partials.push(self.worker_id, next);
                    self.stack.push(Value::Partial(b, id));
                } else {
                    self.stack.extend_from_slice(prev);
                    self.stack.push(arg);
                    self.work.push(Task::Builtin(b));
                }
            }
            _ => return Err("expected a function".into()),
        }
        Ok(())
    }

    fn is_callable(&self, value: Value) -> bool {
        match value.kind(&self.shared.heap) {
            Kind::Closure(_) | Kind::Builtin(_) | Kind::Partial(..) => true,
            Kind::Set(id) => self.set_attrs(id).contains_key("__functor"),
            _ => false,
        }
    }

    pub(super) fn builtin(&mut self, b: Builtin) -> Result<()> {
        let n = self.stack.len();
        match b {
            FlakeSource => {
                if self.ready(n - 1, Task::Builtin(b))? {
                    let arg = self.pop();
                    let request = self.nix_string(arg)?.text.clone();
                    self.flake_source(&request)?;
                }
            }
            AddPath => {
                if !self.ready(n - 1, Task::Builtin(b))? {
                    return Ok(());
                }
                let set = self.pop().set()?;
                let attrs = self.set_attrs(set);
                for key in attrs.keys() {
                    if !matches!(&**key, "name" | "path" | "recursive") {
                        return Err(format!("unsupported builtins.path argument '{key}'").into());
                    }
                }
                let path = *attrs.get("path").ok_or("missing path in builtins.path")?;
                let name = attrs.get("name");
                if let Some(&v) = name {
                    self.stack.push(v);
                }
                self.stack
                    .push(attrs.get("recursive").copied().unwrap_or(Value::Bool(true)));
                self.stack.push(path);
                self.work.push(Task::AddPath(name.is_some()));
                self.work.push(Task::CoercePath);
            }
            // === Arity 1 ===
            ToString | Throw | Abort => {
                if !self.ready(n - 1, Task::Builtin(b))? {
                    return Ok(());
                }
                if b == Throw {
                    self.work.push(Task::Throw);
                } else if b == Abort {
                    self.work.push(Task::Abort);
                }
                let mode = if b == ToString {
                    CoerceMode::TO_STRING
                } else {
                    CoerceMode::NO_COPY
                };
                self.work.push(Task::Coerce(mode));
            }
            UnsafeDiscardStringContext => {
                if !self.ready(n - 1, Task::Builtin(b))? {
                    return Ok(());
                }
                self.work.push(Task::DiscardContext);
                self.work.push(Task::Coerce(CoerceMode::NO_COPY));
            }
            Length | Head | Tail => {
                if !self.ready(n - 1, Task::Builtin(b))? {
                    return Ok(());
                }
                let Kind::List(id) = self.pop().kind(&self.shared.heap) else {
                    return Err("expected a list".into());
                };
                let list = self.list_items(id);
                match b {
                    Length => self.stack.push(self.int(list.len() as i64)),
                    Head => self.stack.push(*list.first().ok_or("head of empty list")?),
                    Tail => {
                        let lists = &self.shared.heap.lists;
                        let tail = lists.get(id).tail().ok_or("tail of empty list")?;
                        self.stack
                            .push(Value::List(lists.push(self.worker_id, tail)));
                    }
                    _ => unreachable!(),
                }
            }
            AttrNames => {
                if !self.ready(n - 1, Task::Builtin(b))? {
                    return Ok(());
                }
                let set = self.pop().set()?;
                let items = self
                    .set_attrs(set)
                    .lexical()
                    .into_iter()
                    .map(|(k, _)| Value::symbol(*k))
                    .collect();
                self.push_list(items);
            }
            AttrValues => {
                if !self.ready(n - 1, Task::Builtin(b))? {
                    return Ok(());
                }
                let set = self.pop().set()?;
                let vals: Vec<Value> = self.set_attrs(set).values().copied().collect();
                self.push_list(vals);
            }
            ListToAttrs => {
                if !self.ready(n - 1, Task::Builtin(b))? {
                    return Ok(());
                }
                let Kind::List(list) = self.pop().kind(&self.shared.heap) else {
                    return Err("expected a list".into());
                };
                let items = self.list_items(list);
                self.pre_force_parallel_values(items, 64, BatchKind::ListToAttrs);
                let id = self.states.len();
                self.states
                    .push(super::BuiltinFrame::ListToAttrsState(ListToAttrsState {
                        list,
                        index: 0,
                        attrs: Vec::with_capacity(items.len()),
                    }));
                self.end_builtin_after_tasks(id);
                self.work.push(Task::ListToAttrsElem(id));
            }
            ConcatLists => {
                if !self.ready(n - 1, Task::Builtin(b))? {
                    return Ok(());
                }
                let Kind::List(list) = self.pop().kind(&self.shared.heap) else {
                    return Err("expected a list".into());
                };
                let items = self.list_items(list).to_vec();
                self.pre_force_parallel_values(&items, 32, BatchKind::Whnf);
                let id = self.states.len();
                self.states
                    .push(super::BuiltinFrame::ConcatListsState(ConcatListsState {
                        list,
                        index: 0,
                        items: Vec::new(),
                    }));
                self.end_builtin_after_tasks(id);
                self.work.push(Task::ConcatListsStep(id));
            }
            ToJson => {
                let value = self.pop();
                self.start_json_render(value, Task::FinishToJson);
            }
            FromJson => {
                if !self.ready(n - 1, Task::Builtin(b))? {
                    return Ok(());
                }
                let val = self.pop();
                let text = self.string_no_context(val)?.to_string();
                let parsed: serde_json::Value = serde_json::from_str(&text)
                    .map_err(|e| format!("invalid JSON in builtins.fromJSON: {e}"))?;
                let v = self.import_json_value(parsed)?;
                self.stack.push(v);
            }
            FromToml => {
                if !self.ready(n - 1, Task::Builtin(b))? {
                    return Ok(());
                }
                let val = self.pop();
                let text = self.string_no_context(val)?.to_string();
                let v = self.parse_toml_str(&text)?;
                self.stack.push(v);
            }
            ToXml => {
                let value = self.pop();
                let id = self.states.len();
                self.states
                    .push(super::BuiltinFrame::ToXmlState(ToXmlState {
                        out: "<?xml version='1.0' encoding='utf-8'?>\n<expr>\n".to_owned(),
                        context: StringContext::default(),
                        pending: vec![XmlEvent::Value(value)],
                        seen: FxHashSet::default(),
                    }));
                self.end_builtin_after_tasks(id);
                self.work.push(Task::ToXmlStep(id));
            }
            Placeholder => {
                if !self.ready(n - 1, Task::Builtin(b))? {
                    return Ok(());
                }
                let val = self.pop();
                let output = self.string_no_context(val)?;
                if output.is_empty() {
                    return Err("placeholder output name cannot be empty".into());
                }
                let result = placeholder(output);
                self.push_string(result);
            }
            ReadFile | ReadDir | PathExists | ReadFileType => {
                if !self.ready(n - 1, Task::Builtin(b))? {
                    return Ok(());
                }
                match self.stack[n - 1].kind(&self.shared.heap) {
                    Kind::Path(_) | Kind::String(_) => {
                        let arg = self.pop();
                        let path = self.value_to_fs_path(arg)?;
                        match b {
                            ReadFile => {
                                let bytes = self.read_source(&path).map_err(|e| {
                                    format!("cannot read file '{}': {e}", path.display())
                                })?;
                                if bytes.contains(&0) {
                                    return Err(format!(
                                        "file '{}' contains NUL byte",
                                        path.display()
                                    )
                                    .into());
                                }
                                let text = String::from_utf8(bytes).map_err(|e| {
                                    format!("file '{}' is not valid UTF-8: {e}", path.display())
                                })?;
                                let ctx = match arg.kind(&self.shared.heap) {
                                    Kind::String(id) => self.string_entry(id).context.clone(),
                                    _ => StringContext::default(),
                                };
                                self.push_nix_string(NixString::with_context(text, ctx));
                            }
                            ReadDir => {
                                let entries = fs::read_dir(&path).map_err(|e| {
                                    format!("cannot read directory '{}': {e}", path.display())
                                })?;
                                let mut attrs = Vec::new();
                                for entry in entries {
                                    let entry = entry.map_err(|e| {
                                        format!("error reading '{}': {e}", path.display())
                                    })?;
                                    let name = entry.file_name().into_string().map_err(|_| {
                                        format!("non-UTF-8 directory entry in '{}'", path.display())
                                    })?;
                                    let ft = entry
                                        .file_type()
                                        .map_err(|e| format!("cannot stat '{name}': {e}"))?;
                                    let kind = if ft.is_file() {
                                        0
                                    } else if ft.is_dir() {
                                        1
                                    } else if ft.is_symlink() {
                                        2
                                    } else {
                                        3
                                    };
                                    attrs.push((
                                        self.shared.heap.intern(self.worker_id, &name),
                                        self.shared.file_types[kind],
                                    ));
                                }
                                attrs.sort_unstable_by_key(|x| x.0);
                                self.push_frozen(attrs.into_boxed_slice());
                            }
                            PathExists => {
                                self.stack
                                    .push(Value::Bool(fs::symlink_metadata(&path).is_ok()));
                            }
                            ReadFileType => {
                                let meta = fs::symlink_metadata(&path).map_err(|e| {
                                    format!("cannot stat '{}': {e}", path.display())
                                })?;
                                let ft = meta.file_type();
                                let kind = if ft.is_file() {
                                    "regular"
                                } else if ft.is_dir() {
                                    "directory"
                                } else if ft.is_symlink() {
                                    "symlink"
                                } else {
                                    "unknown"
                                };
                                self.push_static(kind);
                            }
                            _ => unreachable!(),
                        }
                    }
                    Kind::Set(_) => {
                        self.work.push(Task::Builtin(b));
                        self.work.push(Task::CoercePath);
                    }
                    _ => return Err("expected a path or string".into()),
                }
            }
            BaseNameOf | DirOf => {
                if !self.ready(n - 1, Task::Builtin(b))? {
                    return Ok(());
                }
                let val = self.pop();
                match val.kind(&self.shared.heap) {
                    Kind::Path(id) => {
                        let p = self.path_entry(id);
                        if b == BaseNameOf {
                            let name = p
                                .file_name()
                                .map(|s| s.to_string_lossy().into_owned())
                                .unwrap_or_default();
                            self.push_string(name);
                        } else {
                            let parent = p.parent().unwrap_or(Path::new("/")).to_path_buf();
                            self.push_path(parent);
                        }
                    }
                    Kind::String(id) => {
                        let text = self.string_entry(id).text.clone();
                        let ctx = self.string_entry(id).context.clone();
                        let out = if b == BaseNameOf {
                            let trimmed = text.trim_end_matches('/');
                            trimmed.rsplit('/').next().unwrap_or("").to_string()
                        } else {
                            match text.rsplit_once('/') {
                                Some(("", _)) => "/".to_string(),
                                Some((dir, _)) => dir.to_string(),
                                None => ".".to_string(),
                            }
                        };
                        self.push_nix_string(NixString::with_context(out, ctx));
                    }
                    Kind::Set(_) => {
                        self.stack.push(val);
                        self.work.push(Task::Builtin(b));
                        self.work.push(Task::CoercePath);
                    }
                    _ => return Err("expected a path or string".into()),
                }
            }
            DerivationStrict => {
                if !self.ready(n - 1, Task::Builtin(b))? {
                    return Ok(());
                }
                let set = self.pop().set()?;
                self.start_derivation_strict(set)?;
            }
            Derivation => {
                if !self.ready(n - 1, Task::Builtin(b))? {
                    return Ok(());
                }
                let set = self.pop().set()?;
                self.start_derivation_wrapper(set)?;
            }
            GetContext => {
                if !self.ready(n - 1, Task::Builtin(b))? {
                    return Ok(());
                }
                let val = self.pop();
                let ctx = self.nix_string(val)?.context.clone();
                let mut grouped: BTreeMap<StorePath, (bool, bool, BTreeSet<String>)> =
                    BTreeMap::new();
                for elem in ctx.iter() {
                    match elem {
                        ContextElement::Plain(p) => {
                            grouped.entry(p.clone()).or_default().0 = true;
                        }
                        ContextElement::DrvDeep(p) => {
                            grouped.entry(p.clone()).or_default().1 = true;
                        }
                        ContextElement::Built { drv_path, output } => {
                            grouped
                                .entry(drv_path.clone())
                                .or_default()
                                .2
                                .insert(output.clone());
                        }
                    }
                }
                let mut outer = AttrBuilder::new();
                for (path, (plain, all_outputs, outputs)) in grouped {
                    let mut inner = AttrBuilder::new();
                    if plain {
                        inner.insert("path".into(), Value::Bool(true));
                    }
                    if all_outputs {
                        inner.insert("allOutputs".into(), Value::Bool(true));
                    }
                    if !outputs.is_empty() {
                        let mut list = Vec::with_capacity(outputs.len());
                        for o in outputs {
                            let sid = self.alloc_string(NixString::plain(o));
                            list.push(Value::String(sid));
                        }
                        let lid = self.alloc_list(list);
                        inner.insert("outputs".into(), Value::List(lid));
                    }
                    let inner_id = self.alloc_set(inner);
                    outer.insert(path.as_str().into(), Value::Set(inner_id));
                }
                self.push_set(outer);
            }
            HasContext => {
                if !self.ready(n - 1, Task::Builtin(b))? {
                    return Ok(());
                }
                let val = self.pop();
                let has = match val.kind(&self.shared.heap) {
                    Kind::String(id) => !self.string_entry(id).context.is_empty(),
                    _ => false,
                };
                self.stack.push(Value::Bool(has));
            }
            TypeOf => {
                if !self.ready(n - 1, Task::Builtin(b))? {
                    return Ok(());
                }
                let name = match self.pop().kind(&self.shared.heap) {
                    Kind::Null => "null",
                    Kind::Bool(_) => "bool",
                    Kind::Int(_) => "int",
                    Kind::Float(_) => "float",
                    Kind::String(_) => "string",
                    Kind::Path(_) => "path",
                    Kind::List(_) => "list",
                    Kind::Set(_) => "set",
                    Kind::Closure(_) | Kind::Builtin(_) | Kind::Partial(..) => "lambda",
                    Kind::Thunk(_) | Kind::With(_) => unreachable!(),
                };
                self.push_static(name);
            }
            IsNull | IsBool | IsInt | IsFloat | IsString | IsPath | IsList | IsAttrs
            | IsFunction => {
                if !self.ready(n - 1, Task::Builtin(b))? {
                    return Ok(());
                }
                let v = self.pop();
                let ok = match b {
                    IsNull => matches!(v.kind(&self.shared.heap), Kind::Null),
                    IsBool => matches!(v.kind(&self.shared.heap), Kind::Bool(_)),
                    IsInt => matches!(v.kind(&self.shared.heap), Kind::Int(_)),
                    IsFloat => matches!(v.kind(&self.shared.heap), Kind::Float(_)),
                    IsString => matches!(v.kind(&self.shared.heap), Kind::String(_)),
                    IsPath => matches!(v.kind(&self.shared.heap), Kind::Path(_)),
                    IsList => matches!(v.kind(&self.shared.heap), Kind::List(_)),
                    IsAttrs => matches!(v.kind(&self.shared.heap), Kind::Set(_)),
                    IsFunction => matches!(
                        v.kind(&self.shared.heap),
                        Kind::Closure(_) | Kind::Builtin(_) | Kind::Partial(..)
                    ),
                    _ => unreachable!(),
                };
                self.stack.push(Value::Bool(ok));
            }
            Import => {
                self.work.push(Task::ImportLoad { scope: None });
                self.work.push(Task::CoercePath);
            }
            StringLength => {
                if !self.ready(n - 1, Task::Builtin(b))? {
                    return Ok(());
                }
                match self.stack[n - 1].kind(&self.shared.heap) {
                    Kind::String(id) => {
                        self.pop();
                        let len = self.string_entry(id).text.len() as i64;
                        self.stack.push(self.int(len));
                    }
                    Kind::Path(id) => {
                        self.pop();
                        let len = self.path_entry(id).to_string_lossy().len() as i64;
                        self.stack.push(self.int(len));
                    }
                    Kind::Set(_) => {
                        self.work.push(Task::Builtin(b));
                        self.work.push(Task::Coerce(CoerceMode::NO_COPY));
                    }
                    _ => return Err("expected a string in builtins.stringLength".into()),
                }
            }
            ParseDrvName => {
                if !self.ready(n - 1, Task::Builtin(b))? {
                    return Ok(());
                }
                let val = self.pop();
                let s = self.string_no_context(val)?.to_owned();
                let (name, version) = parse_drv_name(&s);
                let name_id = self.alloc_string(NixString::plain(name));
                let ver_id = self.alloc_string(NixString::plain(version));
                let mut attrs = AttrBuilder::new();
                attrs.insert("name".into(), Value::String(name_id));
                attrs.insert("version".into(), Value::String(ver_id));
                self.push_set(attrs);
            }
            SplitVersion => {
                if !self.ready(n - 1, Task::Builtin(b))? {
                    return Ok(());
                }
                let val = self.pop();
                let s = self.string_no_context(val)?.to_owned();
                let parts = split_version(&s);
                let mut items = Vec::new();
                for p in parts {
                    items.push(Value::String(self.alloc_string(NixString::plain(p))));
                }
                self.push_list(items);
            }
            TryEval => {
                let arg = self.pop();
                let mut attrs = AttrBuilder::new();
                match self.eval_value_to_whnf(arg) {
                    Ok(val) => {
                        attrs.insert("success".into(), Value::Bool(true));
                        attrs.insert("value".into(), val);
                    }
                    Err(e) if e.catchable => {
                        attrs.insert("success".into(), Value::Bool(false));
                        attrs.insert("value".into(), Value::Bool(false));
                    }
                    Err(e) => return Err(e),
                }
                self.push_set(attrs);
            }
            FunctionArgs => {
                if !self.ready(n - 1, Task::Builtin(b))? {
                    return Ok(());
                }
                let val = self.pop();
                match val.kind(&self.shared.heap) {
                    Kind::Closure(cid) => {
                        let (closure, _) = *self.shared.heap.closures.get(cid);
                        let module = self.module(closure.program);
                        let mut attrs = AttrBuilder::new();
                        let chunk = &module.program().chunks[closure.chunk as usize];
                        if matches!(chunk.kind, ChunkKind::Pattern { .. }) {
                            for f in chunk.formals(module.program()) {
                                let name: Arc<str> = module.program().string(f.name()).into();
                                attrs.insert(name, Value::Bool(f.optional()));
                            }
                        }
                        self.push_set(attrs);
                    }
                    Kind::Builtin(_) | Kind::Partial(..) => {
                        self.push_set(AttrBuilder::new());
                    }
                    _ => return Err("'functionArgs' requires a function".into()),
                }
            }
            GenericClosure => {
                if !self.ready(n - 1, Task::Builtin(b))? {
                    return Ok(());
                }
                let set = self.pop().set()?;
                let attrs = self.set_attrs(set);
                let start_set = *attrs
                    .get("startSet")
                    .ok_or("attribute 'startSet' missing in builtins.genericClosure")?;
                let operator = *attrs
                    .get("operator")
                    .ok_or("attribute 'operator' missing in builtins.genericClosure")?;
                let id = self.states.len();
                self.states.push(super::BuiltinFrame::GenericClosureState(
                    GenericClosureState {
                        operator,
                        queue: VecDeque::new(),
                        seen_ints: FxHashSet::default(),
                        seen_strings: FxHashSet::default(),
                        seen_other: Vec::new(),
                        out: Vec::new(),
                        phase: ClosurePhase::GotStartSet,
                        current_item: Value::Null,
                        current_key: Value::Null,
                    },
                ));
                self.end_builtin_after_tasks(id);
                self.stack.push(start_set);
                self.work.push(Task::GenericClosureStep(id));
            }
            Ceil | Floor => {
                if !self.ready(n - 1, Task::Builtin(b))? {
                    return Ok(());
                }
                let res = match self.pop().kind(&self.shared.heap) {
                    Kind::Int(i) => i,
                    Kind::Float(f) => {
                        if !f.is_finite() {
                            return Err("cannot convert non-finite float to integer".into());
                        }
                        let r = if b == Ceil { f.ceil() } else { f.floor() };
                        if !(-9223372036854775808.0..9223372036854775808.0).contains(&r) {
                            return Err("integer overflow in ceil/floor".into());
                        }
                        r as i64
                    }
                    _ => return Err("expected a number".into()),
                };
                self.stack.push(self.int(res));
            }
            GetEnv => {
                if !self.ready(n - 1, Task::Builtin(b))? {
                    return Ok(());
                }
                let val = self.pop();
                let name = self.string_no_context(val)?;
                let out = if self.shared.impure {
                    std::env::var(name).unwrap_or_default()
                } else {
                    String::new()
                };
                self.push_string(out);
            }
            ConvertHash => {
                if !self.ready(n - 1, Task::Builtin(b))? {
                    return Ok(());
                }
                let set = self.pop().set()?;
                let hash_val = *self
                    .set_attrs(set)
                    .get("hash")
                    .ok_or("attribute 'hash' missing in builtins.convertHash")?;
                let id = self.states.len();
                self.states
                    .push(super::BuiltinFrame::ConvertHashState(ConvertHashState {
                        attrs: set,
                        phase: ConvertHashPhase::Hash,
                        hash_str: String::new(),
                        algo: None,
                    }));
                self.end_builtin_after_tasks(id);
                self.stack.push(hash_val);
                self.work.push(Task::ConvertHashStep(id));
            }
            StorePath => {
                if !self.ready(n - 1, Task::Builtin(b))? {
                    return Ok(());
                }
                if matches!(self.stack[n - 1].kind(&self.shared.heap), Kind::Set(_)) {
                    self.work.push(Task::Builtin(b));
                    self.work.push(Task::CoercePath);
                    return Ok(());
                }
                let arg = self.pop();
                let p = self.value_to_path(arg)?;
                let s = p.to_string_lossy().into_owned();
                let sp = StorePath::parse_in(&self.shared.store_dir, &s)
                    .map_err(|e| format!("invalid store path '{s}' in builtins.storePath: {e}"))?;
                let ctx = StringContext::from_single(ContextElement::Plain(sp));
                self.push_nix_string(NixString::with_context(s, ctx));
            }

            // === Arity 2 ===
            ScopedImport => {
                if !self.ready(n - 2, Task::Builtin(b))? {
                    return Ok(());
                }
                let path_arg = self.pop();
                let extra_set = self.pop().set()?;
                self.start_scoped_import(extra_set, path_arg);
            }
            FindFile => {
                if !self.ready(n - 2, Task::Builtin(b))? || !self.ready(n - 1, Task::Builtin(b))? {
                    return Ok(());
                }
                let lookup_val = self.pop();
                let list_val = self.pop();
                let lookup = self.string_no_context(lookup_val)?.to_owned();
                let Kind::List(list) = list_val.kind(&self.shared.heap) else {
                    return Err("expected a list as first argument to builtins.findFile".into());
                };
                if self.list_items(list).is_empty() {
                    return Err(format!(
                        "file '{lookup}' was not found in the Nix search path (add it using $NIX_PATH or -I)"
                    )
                    .into());
                }
                let first = self.list_items(list)[0];
                let id = self.states.len();
                self.states
                    .push(super::BuiltinFrame::FindFileState(FindFileState {
                        list,
                        index: 0,
                        lookup,
                        phase: FindFilePhase::EntrySet,
                        current_set: ArenaId::from_shard0(0),
                        current_prefix: String::new(),
                    }));
                self.end_builtin_after_tasks(id);
                self.stack.push(first);
                self.work.push(Task::FindFileStep(id));
            }
            Match | Split => {
                if !self.ready(n - 2, Task::Builtin(b))? || !self.ready(n - 1, Task::Builtin(b))? {
                    return Ok(());
                }
                let str_val = self.pop();
                let pat_val = self.pop();
                let pat = self.string_no_context(pat_val)?;
                let text = self.nix_string(str_val)?.text.clone();
                let regex = self.compile_regex(pat, b == Match)?;
                if b == Match {
                    match regex.nix_match(&text) {
                        None => self.stack.push(Value::Null),
                        Some(groups) => {
                            let mut items = Vec::with_capacity(groups.len());
                            for g in groups {
                                match g {
                                    Some(s) => items.push(Value::String(
                                        self.alloc_string(NixString::plain(s)),
                                    )),
                                    None => items.push(Value::Null),
                                }
                            }
                            self.push_list(items);
                        }
                    }
                } else {
                    let parts = regex.nix_split(&text);
                    let list_val = self.alloc_split_parts(parts);
                    self.stack.push(list_val);
                }
            }
            CompareVersions => {
                if !self.ready(n - 2, Task::Builtin(b))? || !self.ready(n - 1, Task::Builtin(b))? {
                    return Ok(());
                }
                let v2_val = self.pop();
                let v1_val = self.pop();
                let v1 = self.string_no_context(v1_val)?;
                let v2 = self.string_no_context(v2_val)?;
                self.stack.push(self.int(compare_versions(v1, v2)));
            }
            Trace | Warn => {
                if !self.ready(n - 2, Task::Builtin(b))? {
                    return Ok(());
                }
                let ret = self.pop();
                let msg = self.pop();
                self.stack.push(ret);
                let is_warn = b == Warn;
                match msg.kind(&self.shared.heap) {
                    Kind::String(sid) => {
                        let text = &self.string_entry(sid).text;
                        if is_warn {
                            eprintln!("evaluation warning: {text}");
                        } else {
                            eprintln!("trace: {text}");
                        }
                    }
                    _ => {
                        self.renders.push(RenderState::new(super::Output::Nix));
                        self.work.push(Task::FinishTrace(is_warn));
                        self.stack.push(msg);
                        self.work.push(Task::Render);
                    }
                }
            }
            AddErrorContext => {
                let val = self.pop();
                let _msg = self.pop();
                self.stack.push(val);
            }
            Elem => {
                if !self.ready(n - 1, Task::Builtin(b))? {
                    return Ok(());
                }
                let list_val = self.pop();
                let target = self.pop();
                let Kind::List(list) = list_val.kind(&self.shared.heap) else {
                    return Err("expected a list in builtins.elem".into());
                };
                if self.list_items(list).is_empty() {
                    self.stack.push(Value::Bool(false));
                    return Ok(());
                }
                let id = self.states.len();
                self.states.push(super::BuiltinFrame::ElemState(ElemState {
                    target,
                    list,
                    index: 0,
                    comparing: false,
                }));
                self.end_builtin_after_tasks(id);
                self.work.push(Task::ElemStep(id));
            }
            ConcatMap => {
                if !self.ready(n - 1, Task::Builtin(b))? {
                    return Ok(());
                }
                let list_val = self.pop();
                let f = self.pop();
                let Kind::List(list) = list_val.kind(&self.shared.heap) else {
                    return Err("expected a list in builtins.concatMap".into());
                };
                if self.list_items(list).is_empty() {
                    self.push_list(Vec::new());
                    return Ok(());
                }
                let id = self.states.len();
                self.states
                    .push(super::BuiltinFrame::ConcatMapState(ConcatMapState {
                        f,
                        list,
                        index: 0,
                        out: Vec::new(),
                        awaiting_list: false,
                    }));
                self.end_builtin_after_tasks(id);
                self.work.push(Task::ConcatMapStep(id));
            }
            All | Any => {
                if !self.ready(n - 1, Task::Builtin(b))? {
                    return Ok(());
                }
                let list_val = self.pop();
                let pred = self.pop();
                let Kind::List(list) = list_val.kind(&self.shared.heap) else {
                    return Err("expected a list in builtins.all/any".into());
                };
                let is_all = b == All;
                if self.list_items(list).is_empty() {
                    self.stack.push(Value::Bool(is_all));
                    return Ok(());
                }
                let id = self.states.len();
                self.states
                    .push(super::BuiltinFrame::AllAnyState(AllAnyState {
                        pred,
                        list,
                        index: 0,
                        is_all,
                        checking: false,
                    }));
                self.end_builtin_after_tasks(id);
                self.work.push(Task::AllAnyStep(id));
            }
            Partition => {
                if !self.ready(n - 1, Task::Builtin(b))? {
                    return Ok(());
                }
                let list_val = self.pop();
                let pred = self.pop();
                let Kind::List(list) = list_val.kind(&self.shared.heap) else {
                    return Err("expected a list in builtins.partition".into());
                };
                let id = self.states.len();
                self.states
                    .push(super::BuiltinFrame::PartitionState(PartitionState {
                        pred,
                        list,
                        index: 0,
                        right: Vec::new(),
                        wrong: Vec::new(),
                        checking: false,
                    }));
                self.end_builtin_after_tasks(id);
                self.work.push(Task::PartitionStep(id));
            }
            Sort => {
                if !self.ready(n - 1, Task::Builtin(b))? {
                    return Ok(());
                }
                let list_val = self.pop();
                let cmp = self.pop();
                let Kind::List(list) = list_val.kind(&self.shared.heap) else {
                    return Err("expected a list in builtins.sort".into());
                };
                let items = self.list_items(list).to_vec();
                if items.len() <= 1 {
                    self.push_list(items);
                    return Ok(());
                }
                let len = items.len();
                let id = self.states.len();
                self.states.push(super::BuiltinFrame::SortState(SortState {
                    cmp,
                    items,
                    buf: Vec::with_capacity(len),
                    width: 1,
                    left: 0,
                    mid: 1.min(len),
                    right: 2.min(len),
                    i: 0,
                    j: 1.min(len),
                    awaiting_cmp: false,
                }));
                self.end_builtin_after_tasks(id);
                self.work.push(Task::SortStep(id));
            }
            MapAttrs => {
                if !self.ready(n - 1, Task::Builtin(b))? {
                    return Ok(());
                }
                let set_val = self.pop();
                let f = self.pop();
                let set = set_val.set()?;
                let entries = self.set_attrs(set).entries;
                let mut src = entries.iter();
                let base = self
                    .shared
                    .heap
                    .thunks
                    .push_n(self.worker_id, entries.len(), || {
                        let &(k, v) = src
                            .next()
                            .unwrap_or_else(|| unreachable!("attribute count mismatch"));
                        AtomicThunk::new(ThunkExpr::Apply2(f, Value::symbol(k), v))
                    });
                let out = entries
                    .iter()
                    .enumerate()
                    .map(|(i, &(k, _))| (k, Value::Thunk(base.offset(i))))
                    .collect();
                self.push_frozen(out);
            }
            IntersectAttrs => {
                if !self.ready(n - 2, Task::Builtin(b))? || !self.ready(n - 1, Task::Builtin(b))? {
                    return Ok(());
                }
                let s2 = self.pop().set()?;
                let s1 = self.pop().set()?;
                let a1 = self.set_attrs(s1);
                let a2 = self.set_attrs(s2);
                let out = if a1.len() <= a2.len() {
                    a1.entries
                        .iter()
                        .filter_map(|&(k, _)| a2.get_sym(k).map(|&v| (k, v)))
                        .collect()
                } else {
                    a2.entries
                        .iter()
                        .copied()
                        .filter(|x| a1.get_sym(x.0).is_some())
                        .collect()
                };
                self.push_frozen(out);
            }
            CatAttrs => {
                if !self.ready(n - 2, Task::Builtin(b))? || !self.ready(n - 1, Task::Builtin(b))? {
                    return Ok(());
                }
                let list_val = self.pop();
                let key_val = self.pop();
                let key: Arc<str> = self.string_no_context(key_val)?.into();
                let Kind::List(list) = list_val.kind(&self.shared.heap) else {
                    return Err("expected a list in builtins.catAttrs".into());
                };
                let id = self.states.len();
                self.states
                    .push(super::BuiltinFrame::CatAttrsState(CatAttrsState {
                        key,
                        list,
                        index: 0,
                        out: Vec::new(),
                        awaiting_set: false,
                    }));
                self.end_builtin_after_tasks(id);
                self.work.push(Task::CatAttrsStep(id));
            }
            GroupBy => {
                if !self.ready(n - 1, Task::Builtin(b))? {
                    return Ok(());
                }
                let list_val = self.pop();
                let f = self.pop();
                let Kind::List(list) = list_val.kind(&self.shared.heap) else {
                    return Err("expected a list in builtins.groupBy".into());
                };
                let id = self.states.len();
                self.states
                    .push(super::BuiltinFrame::GroupByState(GroupByState {
                        f,
                        list,
                        index: 0,
                        groups: BTreeMap::new(),
                        awaiting_key: false,
                    }));
                self.end_builtin_after_tasks(id);
                self.work.push(Task::GroupByStep(id));
            }
            ZipAttrsWith => {
                if !self.ready(n - 1, Task::Builtin(b))? {
                    return Ok(());
                }
                let list_val = self.pop();
                let f = self.pop();
                let Kind::List(list) = list_val.kind(&self.shared.heap) else {
                    return Err("expected a list in builtins.zipAttrsWith".into());
                };
                let id = self.states.len();
                self.states
                    .push(super::BuiltinFrame::ZipAttrsState(ZipAttrsState {
                        f,
                        list,
                        index: 0,
                        grouped: BTreeMap::new(),
                        awaiting_set: false,
                    }));
                self.end_builtin_after_tasks(id);
                self.work.push(Task::ZipAttrsStep(id));
            }
            Add | Sub | Mul | Div => {
                if !self.ready(n - 2, Task::Builtin(b))? || !self.ready(n - 1, Task::Builtin(b))? {
                    return Ok(());
                }
                let right = self.pop();
                let left = self.pop();
                match (left.kind(&self.shared.heap), right.kind(&self.shared.heap)) {
                    (Kind::Int(a), Kind::Int(c)) => {
                        if b == Div && c == 0 {
                            return Err("division by zero".into());
                        }
                        let res = match b {
                            Add => a.checked_add(c),
                            Sub => a.checked_sub(c),
                            Mul => a.checked_mul(c),
                            Div => a.checked_div(c),
                            _ => unreachable!(),
                        };
                        self.stack.push(self.int(res.ok_or("integer overflow")?));
                    }
                    (Kind::Int(_) | Kind::Float(_), Kind::Int(_) | Kind::Float(_)) => {
                        let a = match left.kind(&self.shared.heap) {
                            Kind::Int(i) => i as f64,
                            Kind::Float(f) => f,
                            _ => unreachable!(),
                        };
                        let c = match right.kind(&self.shared.heap) {
                            Kind::Int(i) => i as f64,
                            Kind::Float(f) => f,
                            _ => unreachable!(),
                        };
                        if b == Div && c == 0.0 {
                            return Err("division by zero".into());
                        }
                        let res = match b {
                            Add => a + c,
                            Sub => a - c,
                            Mul => a * c,
                            Div => a / c,
                            _ => unreachable!(),
                        };
                        self.stack.push(Value::Float(res));
                    }
                    _ => return Err("expected a number".into()),
                }
            }
            LessThan => {
                if !self.ready(n - 2, Task::Builtin(b))? || !self.ready(n - 1, Task::Builtin(b))? {
                    return Ok(());
                }
                return self.binary(BinaryOp::Less);
            }
            BitAnd | BitOr | BitXor => {
                if !self.ready(n - 2, Task::Builtin(b))? || !self.ready(n - 1, Task::Builtin(b))? {
                    return Ok(());
                }
                let right = self.pop();
                let left = self.pop();
                match (left.kind(&self.shared.heap), right.kind(&self.shared.heap)) {
                    (Kind::Int(a), Kind::Int(c)) => {
                        let res = match b {
                            BitAnd => a & c,
                            BitOr => a | c,
                            BitXor => a ^ c,
                            _ => unreachable!(),
                        };
                        self.stack.push(self.int(res));
                    }
                    _ => return Err("expected an integer for bitwise operation".into()),
                }
            }
            UnsafeGetAttrPos => {
                if !self.ready(n - 2, Task::Builtin(b))? || !self.ready(n - 1, Task::Builtin(b))? {
                    return Ok(());
                }
                let set_val = self.pop();
                let key_val = self.pop();
                let _ = self.string_no_context(key_val)?;
                let _ = set_val.set()?;
                self.stack.push(Value::Null);
            }
            Seq => {
                if !self.ready(n - 2, Task::Builtin(b))? {
                    return Ok(());
                }
                let second = self.pop();
                self.pop();
                self.stack.push(second);
            }
            DeepSeq => {
                let second = self.pop();
                let first = self.pop();
                self.stack.push(second);
                self.deep_seen.push(FxHashSet::default());
                self.work.push(Task::EndDeepForce);
                self.stack.push(first);
                self.work.push(Task::DeepForce);
            }
            Parallel => {
                if !self.ready(n - 2, Task::Builtin(b))? {
                    return Ok(());
                }
                let result = self.pop();
                let list_val = self.pop();
                let Kind::List(list_id) = list_val.kind(&self.shared.heap) else {
                    return Err("expected a list in builtins.parallel".into());
                };
                let mut work_items = Vec::new();
                for &item in self.list_items(list_id) {
                    if let Kind::Thunk(tid) = item.kind(&self.shared.heap) {
                        if self.shared.heap.thunks.get(tid).is_unevaluated() {
                            work_items.push(item);
                        }
                    }
                }
                if let Kind::Thunk(tid) = result.kind(&self.shared.heap) {
                    if self.shared.heap.thunks.get(tid).is_unevaluated()
                        && !work_items.contains(&result)
                    {
                        work_items.push(result);
                    }
                }
                if !work_items.is_empty() {
                    self.shared
                        .pool
                        .submit_and_wait(self, work_items, BatchKind::Whnf);
                }
                self.stack.push(result);
            }
            ElemAt => {
                if !self.ready(n - 1, Task::Builtin(b))? || !self.ready(n - 2, Task::Builtin(b))? {
                    return Ok(());
                }
                let idx = self.pop();
                let list = self.pop();
                match (list.kind(&self.shared.heap), idx.kind(&self.shared.heap)) {
                    (Kind::List(id), Kind::Int(i)) if i >= 0 => {
                        let item = *self
                            .list_items(id)
                            .get(i as usize)
                            .ok_or("list index out of bounds")?;
                        self.stack.push(item);
                    }
                    _ => return Err("invalid arguments to builtins.elemAt".into()),
                }
            }
            Map => {
                if !self.ready(n - 1, Task::Builtin(b))? {
                    return Ok(());
                }
                let empty = matches!(self.stack[n - 1].kind(&self.shared.heap), Kind::List(i) if self.list_items(i).is_empty());
                if !empty && !self.ready(n - 2, Task::Builtin(b))? {
                    return Ok(());
                }
                let arg = self.pop();
                let f = self.pop();
                let Kind::List(id) = arg.kind(&self.shared.heap) else {
                    return Err("invalid arguments to builtins.map".into());
                };
                if !empty && !self.is_callable(f) {
                    return Err("expected a function".into());
                }
                let src = self.list_items(id);
                let mut values = src.iter();
                let base = self
                    .shared
                    .heap
                    .thunks
                    .push_n(self.worker_id, src.len(), || {
                        AtomicThunk::new(ThunkExpr::Apply(
                            f,
                            *values
                                .next()
                                .unwrap_or_else(|| unreachable!("list length mismatch")),
                        ))
                    });
                let items = (0..src.len())
                    .map(|i| Value::Thunk(base.offset(i)))
                    .collect();
                self.push_list(items);
            }
            GenList => {
                if !self.ready(n - 1, Task::Builtin(b))? || !self.ready(n - 2, Task::Builtin(b))? {
                    return Ok(());
                }
                let arg = self.pop();
                let f = self.pop();
                if !self.is_callable(f) {
                    return Err("expected a function".into());
                }
                let Kind::Int(count) = arg.kind(&self.shared.heap) else {
                    return Err("invalid arguments to builtins.genList".into());
                };
                let count = usize::try_from(count).map_err(|_| "negative list length")?;
                if count > 16_000_000 {
                    return Err("generated list too large".into());
                }
                let mut items = Vec::new();
                items.try_reserve(count).map_err(|_| "list too large")?;
                for i in 0..count {
                    items.push(self.thunk(ThunkExpr::Apply(f, self.int(i as i64))));
                }
                self.push_list(items);
            }
            Filter => {
                if !self.ready(n - 1, Task::Builtin(b))? {
                    return Ok(());
                }
                let arg = self.pop();
                let pred = self.pop();
                let Kind::List(list) = arg.kind(&self.shared.heap) else {
                    return Err("expected a list in builtins.filter".into());
                };
                let len = self.list_items(list).len();
                if len == 0 {
                    self.push_list(Vec::new());
                    return Ok(());
                }
                if len >= 64 && self.shared.pool.num_workers() > 1 {
                    let checks: Vec<Value> = self
                        .list_items(list)
                        .iter()
                        .map(|&elem| self.thunk(ThunkExpr::Apply(pred, elem)))
                        .collect();
                    self.shared
                        .pool
                        .submit_and_wait(self, checks.clone(), BatchKind::Whnf);
                    let id = self.states.len();
                    self.states.push(super::BuiltinFrame::ParallelFilterState(
                        ParallelFilterState {
                            list,
                            checks,
                            index: 0,
                            kept: Vec::new(),
                        },
                    ));
                    self.end_builtin_after_tasks(id);
                    self.work.push(Task::ParallelFilterCollect(id));
                    return Ok(());
                }
                let id = self.states.len();
                self.states
                    .push(super::BuiltinFrame::FilterState(FilterState {
                        pred,
                        list,
                        index: 0,
                        kept: Vec::new(),
                    }));
                self.end_builtin_after_tasks(id);
                self.work.push(Task::FilterNext(id));
            }
            HashString => {
                if !self.ready(n - 2, Task::Builtin(b))? || !self.ready(n - 1, Task::Builtin(b))? {
                    return Ok(());
                }
                let data = self.pop();
                let algo_val = self.pop();
                let algo = HashAlgorithm::parse(self.string_no_context(algo_val)?)?;
                let text = self.nix_string(data)?.text.clone();
                let digest = algo.hash_bytes(text.as_bytes()).to_hex();
                self.push_string(digest);
            }
            HashFile => {
                if !self.ready(n - 2, Task::Builtin(b))? || !self.ready(n - 1, Task::Builtin(b))? {
                    return Ok(());
                }
                if matches!(self.stack[n - 1].kind(&self.shared.heap), Kind::Set(_)) {
                    self.work.push(Task::Builtin(b));
                    self.work.push(Task::CoercePath);
                    return Ok(());
                }
                let path_val = self.pop();
                let algo_val = self.pop();
                let algo = HashAlgorithm::parse(self.string_no_context(algo_val)?)?;
                let path = self.value_to_fs_path(path_val)?;
                let meta = fs::metadata(&path)
                    .map_err(|e| format!("cannot stat '{}': {e}", path.display()))?;
                if !meta.is_file() {
                    return Err(format!("file '{}' is not a regular file", path.display()).into());
                }
                let mut file = File::open(&path)
                    .map_err(|e| format!("cannot open '{}': {e}", path.display()))?;
                let digest = algo
                    .hash_with(|sink| io::copy(&mut file, sink).map(|_| ()))
                    .map_err(|e| format!("error hashing '{}': {e}", path.display()))?
                    .to_hex();
                self.push_string(digest);
            }
            HasAttr | GetAttr => {
                if !self.ready(n - 2, Task::Builtin(b))? || !self.ready(n - 1, Task::Builtin(b))? {
                    return Ok(());
                }
                let set_val = self.pop();
                let key_val = self.pop();
                let key = self.string_no_context(key_val)?;
                let attrs = self.set_attrs(set_val.set()?);
                let found = match key_val.as_symbol() {
                    Some(sym) => attrs.get_sym(sym),
                    None => attrs.get(key),
                };
                if b == HasAttr {
                    self.stack.push(Value::Bool(found.is_some()));
                } else {
                    self.stack
                        .push(*found.ok_or_else(|| format!("attribute '{key}' missing"))?);
                }
            }
            RemoveAttrs => {
                if !self.ready(n - 2, Task::Builtin(b))? || !self.ready(n - 1, Task::Builtin(b))? {
                    return Ok(());
                }
                let list_val = self.pop();
                let set_val = self.pop();
                let set = set_val.set()?;
                let Kind::List(list) = list_val.kind(&self.shared.heap) else {
                    return Err("expected a list in builtins.removeAttrs".into());
                };
                let id = self.states.len();
                self.states
                    .push(super::BuiltinFrame::RemoveAttrsState(RemoveAttrsState {
                        set,
                        list,
                        index: 0,
                        remove: Vec::new(),
                    }));
                self.end_builtin_after_tasks(id);
                self.work.push(Task::RemoveAttrsStep(id));
            }
            ConcatStringsSep => {
                if !self.ready(n - 2, Task::Builtin(b))? || !self.ready(n - 1, Task::Builtin(b))? {
                    return Ok(());
                }
                let list_val = self.pop();
                let sep_val = self.pop();
                let Kind::String(sep_id) = sep_val.kind(&self.shared.heap) else {
                    return Err("expected a string separator in builtins.concatStringsSep".into());
                };
                let Kind::List(list_id) = list_val.kind(&self.shared.heap) else {
                    return Err("expected a list in builtins.concatStringsSep".into());
                };
                let items = self.list_items(list_id).to_vec();
                if items.is_empty() {
                    self.push_string(String::new());
                    return Ok(());
                }
                self.pre_force_parallel_values(&items, 32, BatchKind::Whnf);
                self.work.push(Task::JoinSep(items.len(), sep_id));
                self.work.extend(
                    items
                        .into_iter()
                        .rev()
                        .map(|v| Task::Stringify(v, CoerceMode::INTERPOLATE)),
                );
            }
            ToFile => {
                if !self.ready(n - 2, Task::Builtin(b))? || !self.ready(n - 1, Task::Builtin(b))? {
                    return Ok(());
                }
                let content_val = self.pop();
                let name_val = self.pop();
                let name = self.string_no_context(name_val)?.to_string();
                let content = self.nix_string(content_val)?.clone();
                let mut refs = Vec::new();
                for elem in content.context.iter() {
                    match elem {
                        ContextElement::Plain(p) => refs.push(p.clone()),
                        ContextElement::Built { .. } | ContextElement::DrvDeep(_) => {
                            return Err(format!(
                                "files created by builtins.toFile may not reference derivations (in '{name}')"
                            )
                            .into());
                        }
                    }
                }
                let path = make_text_path(&self.shared.store_dir, &name, content.text.as_bytes(), &refs)
                    .map_err(|e| format!("invalid toFile name '{name}': {e}"))?;
                self.shared
                    .heap
                    .text_files
                    .write()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .entry(path.clone())
                    .or_insert_with(|| content.text.as_bytes().to_vec());
                let ctx = StringContext::from_single(ContextElement::Plain(path.clone()));
                self.push_nix_string(NixString::with_context(path.as_str(), ctx));
            }
            AppendContext => {
                if !self.ready(n - 2, Task::Builtin(b))? || !self.ready(n - 1, Task::Builtin(b))? {
                    return Ok(());
                }
                let ctx_val = self.pop();
                let str_val = self.pop();
                let Kind::String(base_str) = str_val.kind(&self.shared.heap) else {
                    return Err("expected a string in builtins.appendContext".into());
                };
                let ctx_set = ctx_val.set()?;
                let attrs = self.set_attrs(ctx_set);
                let mut entries = Vec::with_capacity(attrs.len());
                for (k, &v) in attrs.iter() {
                    let path = StorePath::parse_in(&self.shared.store_dir, k)
                        .map_err(|e| format!("invalid store path '{k}' in appendContext: {e}"))?;
                    entries.push((path, v));
                }
                entries.reverse();
                let existing = self.string_entry(base_str).context.clone();
                let id = self.states.len();
                self.states.push(super::BuiltinFrame::AppendContextState(
                    AppendContextState {
                        base_str,
                        entries,
                        current_path: None,
                        current_attrs: None,
                        sub_phase: AppendSubPhase::EntrySet,
                        outputs_list: None,
                        context: existing,
                    },
                ));
                self.end_builtin_after_tasks(id);
                self.append_context_next_entry(id);
            }

            // === Arity 3 ===
            Substring => {
                if !self.ready(n - 3, Task::Builtin(b))?
                    || !self.ready(n - 2, Task::Builtin(b))?
                    || !self.ready(n - 1, Task::Builtin(b))?
                {
                    return Ok(());
                }
                if matches!(self.stack[n - 1].kind(&self.shared.heap), Kind::Set(_)) {
                    self.work.push(Task::Builtin(b));
                    self.work.push(Task::Coerce(CoerceMode::NO_COPY));
                    return Ok(());
                }
                let str_val = self.pop();
                let len_val = self.pop();
                let start_val = self.pop();
                let Kind::Int(start) = start_val.kind(&self.shared.heap) else {
                    return Err("expected an integer start in builtins.substring".into());
                };
                let Kind::Int(len) = len_val.kind(&self.shared.heap) else {
                    return Err("expected an integer length in builtins.substring".into());
                };
                if start < 0 {
                    return Err("negative start position in builtins.substring".into());
                }
                let (text, ctx) = match str_val.kind(&self.shared.heap) {
                    Kind::String(id) => {
                        let ns = self.string_entry(id);
                        (ns.text.to_string(), ns.context.clone())
                    }
                    Kind::Path(id) => (
                        self.path_entry(id).to_string_lossy().into_owned(),
                        StringContext::default(),
                    ),
                    _ => return Err("expected a string in builtins.substring".into()),
                };
                let bytes = text.as_bytes();
                let start_u = start as usize;
                let slice = if start_u >= bytes.len() || len == 0 {
                    ""
                } else {
                    let end_u = if len < 0 {
                        bytes.len()
                    } else {
                        start_u.saturating_add(len as usize).min(bytes.len())
                    };
                    std::str::from_utf8(&bytes[start_u..end_u]).map_err(|_| {
                        "builtins.substring sliced inside a multi-byte UTF-8 sequence"
                    })?
                };
                self.push_nix_string(NixString::with_context(slice, ctx));
            }
            ReplaceStrings => {
                if !self.ready(n - 3, Task::Builtin(b))? || !self.ready(n - 2, Task::Builtin(b))? {
                    return Ok(());
                }
                let target = self.pop();
                let to_val = self.pop();
                let from_val = self.pop();
                let Kind::List(from_list) = from_val.kind(&self.shared.heap) else {
                    return Err(
                        "expected a list as first argument to builtins.replaceStrings".into(),
                    );
                };
                let Kind::List(to_list) = to_val.kind(&self.shared.heap) else {
                    return Err(
                        "expected a list as second argument to builtins.replaceStrings".into(),
                    );
                };
                let from_len = self.list_items(from_list).len();
                let to_len = self.list_items(to_list).len();
                if from_len != to_len {
                    return Err(
                        "'from' and 'to' arguments to 'replaceStrings' have different lengths"
                            .into(),
                    );
                }
                let id = self.states.len();
                let (phase, first_val) = if from_len > 0 {
                    (ReplacePhase::From, self.list_items(from_list)[0])
                } else {
                    (ReplacePhase::Target, target)
                };
                self.states.push(super::BuiltinFrame::ReplaceStringsState(
                    ReplaceStringsState {
                        from_list,
                        to_list,
                        target,
                        phase,
                        index: 0,
                        from: Vec::with_capacity(from_len),
                        to: Vec::with_capacity(to_len),
                    },
                ));
                self.end_builtin_after_tasks(id);
                self.stack.push(first_val);
                self.work.push(Task::ReplaceStringsStep(id));
                self.work.push(Task::Coerce(CoerceMode::NO_COPY));
            }
            Foldl => {
                if !self.ready(n - 1, Task::Builtin(b))? {
                    return Ok(());
                }
                let list_val = self.pop();
                let nul = self.pop();
                let op = self.pop();
                let Kind::List(list) = list_val.kind(&self.shared.heap) else {
                    return Err("expected a list in builtins.foldl'".into());
                };
                self.stack.push(nul);
                if !self.list_items(list).is_empty() {
                    self.work.push(Task::FoldlStep { op, list, index: 0 });
                }
            }
        }
        Ok(())
    }

    // Use the same recursive NAR ingestion and artifact tracking as path
    // interpolation, with the caller's store name when supplied.
    pub(super) fn add_path(&mut self, named: bool) -> Result<()> {
        let n = self.stack.len();
        if !self.ready(n - 2, Task::AddPath(named))?
            || (named && !self.ready(n - 3, Task::AddPath(named))?)
        {
            return Ok(());
        }
        let path = self.pop();
        let source = self.value_to_fs_path(path)?;
        if !self.pop().boolean()? {
            return Err("builtins.path with recursive = false is unsupported".into());
        }
        let ns = if named {
            let name = self.pop();
            super::context::named_store_string(&self.shared.store_dir, &source, self.string_no_context(name)?)?
        } else {
            super::context::path_to_store_string(&self.shared.store_dir, &source)?
        };
        if let Some(ContextElement::Plain(sp)) = ns.context.iter().next() {
            self.shared
                .heap
                .copied_paths
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .entry(sp.clone())
                .or_insert(source);
        }
        self.push_nix_string(ns);
        Ok(())
    }

    pub(super) fn foldl_step(&mut self, op: Value, list: ArenaId, index: usize) -> Result<()> {
        let n = self.stack.len();
        if !self.ready(n - 1, Task::FoldlStep { op, list, index })? {
            return Ok(());
        }
        if index >= self.list_items(list).len() {
            return Ok(());
        }
        let acc = self.pop();
        let elem = self.list_items(list)[index];
        self.work.push(Task::FoldlStep {
            op,
            list,
            index: index + 1,
        });
        self.work.push(Task::Apply(elem));
        self.stack.extend([op, acc]);
        self.work.push(Task::Call);
        Ok(())
    }

    pub(super) fn filter_next(&mut self, id: usize) -> Result<()> {
        let list = self.states[id].filters().list;
        let index = self.states[id].filters().index;
        if index >= self.list_items(list).len() {
            let kept = std::mem::take(&mut self.states[id].filters().kept);
            self.push_list(kept);
            return Ok(());
        }
        let elem = self.list_items(list)[index];
        let pred = self.states[id].filters().pred;
        self.work.push(Task::FilterCheck(id));
        self.stack.extend([pred, elem]);
        self.work.push(Task::Call);
        Ok(())
    }

    pub(super) fn filter_check(&mut self, id: usize) -> Result<()> {
        if !self.ready(self.stack.len() - 1, Task::FilterCheck(id))? {
            return Ok(());
        }
        let keep = self.pop().boolean()?;
        let list = self.states[id].filters().list;
        let index = self.states[id].filters().index;
        if keep {
            let elem = self.list_items(list)[index];
            self.states[id].filters().kept.push(elem);
        }
        self.states[id].filters().index += 1;
        self.work.push(Task::FilterNext(id));
        Ok(())
    }

    pub(super) fn parallel_filter_collect(&mut self, id: usize) -> Result<()> {
        let idx = self.states[id].parallel_filters().index;
        if idx > 0 {
            if !self.ready(self.stack.len() - 1, Task::ParallelFilterCollect(id))? {
                return Ok(());
            }
            let keep = self.pop().boolean()?;
            if keep {
                let list = self.states[id].parallel_filters().list;
                let elem = self.list_items(list)[idx - 1];
                self.states[id].parallel_filters().kept.push(elem);
            }
        }
        loop {
            let cur = self.states[id].parallel_filters().index;
            if cur >= self.states[id].parallel_filters().checks.len() {
                let kept = std::mem::take(&mut self.states[id].parallel_filters().kept);
                self.push_list(kept);
                return Ok(());
            }
            let check = self.states[id].parallel_filters().checks[cur];
            self.states[id].parallel_filters().index = cur + 1;
            // Fast path: check is already evaluated on the parallel pool.
            if let Kind::Thunk(tid) = check.kind(&self.shared.heap) {
                if let Some(done) = self.shared.heap.thunks.get(tid).try_read_finished() {
                    match done {
                        Ok(val) => {
                            if val.boolean()? {
                                let list = self.states[id].parallel_filters().list;
                                let elem = self.list_items(list)[cur];
                                self.states[id].parallel_filters().kept.push(elem);
                            }
                            continue;
                        }
                        Err((prog, offset, msg, catchable)) => {
                            self.current_program = prog;
                            self.offset = offset;
                            return Err(super::EvalError {
                                message: msg.to_string(),
                                catchable,
                            });
                        }
                    }
                }
            }
            self.stack.push(check);
            self.work.push(Task::ParallelFilterCollect(id));
            return Ok(());
        }
    }

    pub(super) fn list_to_attrs_elem(&mut self, id: usize) -> Result<()> {
        let list = self.states[id].list_to_attrs().list;
        let index = self.states[id].list_to_attrs().index;
        if index >= self.list_items(list).len() {
            let mut attrs = std::mem::take(&mut self.states[id].list_to_attrs().attrs);
            // Stable ordering retains the first occurrence of duplicate names.
            attrs.sort_by_key(|x| x.0);
            attrs.dedup_by_key(|x| x.0);
            self.push_frozen(attrs.into_boxed_slice());
            return Ok(());
        }
        let elem = self.list_items(list)[index];
        self.states[id].list_to_attrs().index += 1;
        self.stack.push(elem);
        self.work.push(Task::ListToAttrsName(id));
        Ok(())
    }

    pub(super) fn list_to_attrs_name(&mut self, id: usize) -> Result<()> {
        if !self.ready(self.stack.len() - 1, Task::ListToAttrsName(id))? {
            return Ok(());
        }
        let set = self.pop().set()?;
        let attrs = self.set_attrs(set);
        let name = *attrs
            .get_sym(self.shared.name_key)
            .ok_or("attribute 'name' missing in builtins.listToAttrs")?;
        let value = *attrs
            .get_sym(self.shared.value_key)
            .ok_or("attribute 'value' missing in builtins.listToAttrs")?;
        self.stack.push(name);
        self.work.push(Task::ListToAttrsInsert(id, value));
        Ok(())
    }

    pub(super) fn list_to_attrs_insert(&mut self, id: usize, value: Value) -> Result<()> {
        if !self.ready(self.stack.len() - 1, Task::ListToAttrsInsert(id, value))? {
            return Ok(());
        }
        let key_val = self.pop();
        let key = match key_val.as_symbol() {
            Some(key) => key,
            None => self
                .shared
                .heap
                .intern(self.worker_id, self.string_no_context(key_val)?),
        };
        self.states[id].list_to_attrs().attrs.push((key, value));
        self.work.push(Task::ListToAttrsElem(id));
        Ok(())
    }

    pub(super) fn concat_lists_step(&mut self, id: usize) -> Result<()> {
        let list = self.states[id].concat_lists().list;
        let index = self.states[id].concat_lists().index;
        if index == 0 && self.list_items(list).is_empty() {
            self.push_list(Vec::new());
            return Ok(());
        }
        if index > 0 {
            if !self.ready(self.stack.len() - 1, Task::ConcatListsStep(id))? {
                return Ok(());
            }
            let Kind::List(sub) = self.pop().kind(&self.shared.heap) else {
                return Err("expected a list element in builtins.concatLists".into());
            };
            let elems = self.list_items(sub).to_vec();
            self.states[id].concat_lists().items.extend(elems);
        }
        let index = self.states[id].concat_lists().index;
        if index >= self.list_items(list).len() {
            let items = std::mem::take(&mut self.states[id].concat_lists().items);
            self.push_list(items);
            return Ok(());
        }
        let next = self.list_items(list)[index];
        self.states[id].concat_lists().index += 1;
        self.stack.push(next);
        self.work.push(Task::ConcatListsStep(id));
        Ok(())
    }

    pub(super) fn remove_attrs_step(&mut self, id: usize) -> Result<()> {
        let list = self.states[id].remove_attrs().list;
        let index = self.states[id].remove_attrs().index;
        if index > 0 {
            if !self.ready(self.stack.len() - 1, Task::RemoveAttrsStep(id))? {
                return Ok(());
            }
            let val = self.pop();
            if let Some(key) = self.shared.heap.find(self.string_no_context(val)?) {
                self.states[id].remove_attrs().remove.push(key);
            }
        }
        let index = self.states[id].remove_attrs().index;
        if index >= self.list_items(list).len() {
            let set = self.states[id].remove_attrs().set;
            let mut remove = std::mem::take(&mut self.states[id].remove_attrs().remove);
            remove.sort_unstable();
            let kept = self
                .set_attrs(set)
                .entries
                .iter()
                .copied()
                .filter(|x| remove.binary_search(&x.0).is_err())
                .collect();
            self.push_frozen(kept);
            return Ok(());
        }
        let next = self.list_items(list)[index];
        self.states[id].remove_attrs().index += 1;
        self.stack.push(next);
        self.work.push(Task::RemoveAttrsStep(id));
        Ok(())
    }

    fn append_context_next_entry(&mut self, id: usize) {
        if let Some((path, val)) = self.states[id].append_contexts().entries.pop() {
            self.states[id].append_contexts().current_path = Some(path);
            self.states[id].append_contexts().sub_phase = AppendSubPhase::EntrySet;
            self.stack.push(val);
            self.work.push(Task::AppendContextStep(id));
        } else {
            let base = self.states[id].append_contexts().base_str;
            let text = self.string_entry(base).text.clone();
            let ctx = std::mem::take(&mut self.states[id].append_contexts().context);
            self.push_nix_string(NixString::with_context(text, ctx));
        }
    }

    pub(super) fn append_context_step(&mut self, id: usize) -> Result<()> {
        if !self.ready(self.stack.len() - 1, Task::AppendContextStep(id))? {
            return Ok(());
        }
        let phase = self.states[id].append_contexts().sub_phase;
        let val = self.pop();
        match phase {
            AppendSubPhase::EntrySet => {
                let set = val.set()?;
                self.states[id].append_contexts().current_attrs = Some(set);
                if let Some(&v) = self.set_attrs(set).get("path") {
                    self.states[id].append_contexts().sub_phase = AppendSubPhase::CheckPath;
                    self.stack.push(v);
                    self.work.push(Task::AppendContextStep(id));
                } else {
                    self.append_context_check_all_outputs(id);
                }
            }
            AppendSubPhase::CheckPath => {
                if val.boolean()? {
                    let p = self.states[id]
                        .append_contexts()
                        .current_path
                        .clone()
                        .ok_or("missing context path")?;
                    self.states[id]
                        .append_contexts()
                        .context
                        .insert(ContextElement::Plain(p));
                }
                self.append_context_check_all_outputs(id);
            }
            AppendSubPhase::CheckAllOutputs => {
                if val.boolean()? {
                    let p = self.states[id]
                        .append_contexts()
                        .current_path
                        .clone()
                        .ok_or("missing context path")?;
                    self.states[id]
                        .append_contexts()
                        .context
                        .insert(ContextElement::DrvDeep(p));
                }
                self.append_context_check_outputs(id);
            }
            AppendSubPhase::CheckOutputsList => {
                let Kind::List(list_id) = val.kind(&self.shared.heap) else {
                    return Err("expected a list for 'outputs' in builtins.appendContext".into());
                };
                self.states[id].append_contexts().outputs_list = Some((list_id, 0));
                self.append_context_next_output(id);
            }
            AppendSubPhase::OutputItem => {
                let out = self.string_no_context(val)?.to_string();
                let p = self.states[id]
                    .append_contexts()
                    .current_path
                    .clone()
                    .ok_or("missing context path")?;
                self.states[id]
                    .append_contexts()
                    .context
                    .insert(ContextElement::Built {
                        drv_path: p,
                        output: out,
                    });
                self.append_context_next_output(id);
            }
        }
        Ok(())
    }

    fn append_context_check_all_outputs(&mut self, id: usize) {
        let set = self.states[id]
            .append_contexts()
            .current_attrs
            .unwrap_or_else(|| unreachable!("missing context attributes"));
        if let Some(&v) = self.set_attrs(set).get("allOutputs") {
            self.states[id].append_contexts().sub_phase = AppendSubPhase::CheckAllOutputs;
            self.stack.push(v);
            self.work.push(Task::AppendContextStep(id));
        } else {
            self.append_context_check_outputs(id);
        }
    }

    fn append_context_check_outputs(&mut self, id: usize) {
        let set = self.states[id]
            .append_contexts()
            .current_attrs
            .unwrap_or_else(|| unreachable!("missing context attributes"));
        if let Some(&v) = self.set_attrs(set).get("outputs") {
            self.states[id].append_contexts().sub_phase = AppendSubPhase::CheckOutputsList;
            self.stack.push(v);
            self.work.push(Task::AppendContextStep(id));
        } else {
            self.append_context_next_entry(id);
        }
    }

    fn append_context_next_output(&mut self, id: usize) {
        let (list_id, idx) = self.states[id]
            .append_contexts()
            .outputs_list
            .unwrap_or_else(|| unreachable!("missing context output list"));
        if idx < self.list_items(list_id).len() {
            let item = self.list_items(list_id)[idx];
            self.states[id].append_contexts().outputs_list = Some((list_id, idx + 1));
            self.states[id].append_contexts().sub_phase = AppendSubPhase::OutputItem;
            self.stack.push(item);
            self.work.push(Task::AppendContextStep(id));
        } else {
            self.states[id].append_contexts().outputs_list = None;
            self.append_context_next_entry(id);
        }
    }

    pub(super) fn import_json_value(&mut self, value: serde_json::Value) -> Result<Value> {
        // Explicit stack conversion to keep deep JSON on the heap.
        enum Frame {
            Array(Vec<serde_json::Value>, Vec<Value>),
            Object(String, Vec<(String, serde_json::Value)>, AttrBuilder),
        }
        let mut stack: Vec<Frame> = Vec::new();
        let mut current = Some(value);
        while let Some(node) = current.take() {
            let converted = match node {
                serde_json::Value::Null => Some(Value::Null),
                serde_json::Value::Bool(b) => Some(Value::Bool(b)),
                serde_json::Value::Number(n) => {
                    if let Some(i) = n.as_i64() {
                        Some(self.int(i))
                    } else if let Some(u) = n.as_u64() {
                        if let Ok(i) = i64::try_from(u) {
                            Some(self.int(i))
                        } else {
                            Some(Value::Float(u as f64))
                        }
                    } else if let Some(f) = n.as_f64() {
                        Some(Value::Float(f))
                    } else {
                        return Err("unsupported JSON number".into());
                    }
                }
                serde_json::Value::String(s) => {
                    if s.contains('\0') {
                        return Err("JSON string contains NUL byte".into());
                    }
                    let id = self.alloc_string(NixString::plain(s));
                    Some(Value::String(id))
                }
                serde_json::Value::Array(mut elems) => {
                    if elems.is_empty() {
                        let id = self.alloc_list(Vec::new());
                        Some(Value::List(id))
                    } else {
                        elems.reverse();
                        let next = elems.pop().ok_or("missing list element")?;
                        stack.push(Frame::Array(elems, Vec::new()));
                        current = Some(next);
                        None
                    }
                }
                serde_json::Value::Object(map) => {
                    if map.is_empty() {
                        let id = self.alloc_set(AttrBuilder::new());
                        Some(Value::Set(id))
                    } else {
                        let mut pairs: Vec<_> = map.into_iter().collect();
                        pairs.reverse();
                        let (k, v) = pairs.pop().ok_or("missing attribute pair")?;
                        if k.contains('\0') {
                            return Err("JSON object key contains NUL byte".into());
                        }
                        stack.push(Frame::Object(k, pairs, AttrBuilder::new()));
                        current = Some(v);
                        None
                    }
                }
            };
            let mut val = match converted {
                Some(v) => v,
                None => continue,
            };
            loop {
                match stack.pop() {
                    None => return Ok(val),
                    Some(Frame::Array(mut rem, mut out)) => {
                        out.push(val);
                        if let Some(next) = rem.pop() {
                            stack.push(Frame::Array(rem, out));
                            current = Some(next);
                            break;
                        } else {
                            let id = self.alloc_list(out);
                            val = Value::List(id);
                        }
                    }
                    Some(Frame::Object(key, mut rem, mut out)) => {
                        out.insert(key.into(), val);
                        if let Some((next_k, next_v)) = rem.pop() {
                            if next_k.contains('\0') {
                                return Err("JSON object key contains NUL byte".into());
                            }
                            stack.push(Frame::Object(next_k, rem, out));
                            current = Some(next_v);
                            break;
                        } else {
                            let id = self.alloc_set(out);
                            val = Value::Set(id);
                        }
                    }
                }
            }
        }
        unreachable!()
    }
}

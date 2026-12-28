use super::{
    context::{ContextElement, NixString, StringContext},
    Attrs, CoerceMode, Result, Task, Thunk, Value, Vm,
};
use crate::bytecode::ChunkKind;
use nix_rs_core::{hash::HashAlgorithm, make_text_path, placeholder, StorePath, DEFAULT_STORE_DIR};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io;
use std::path::Path;
use std::sync::Arc;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Builtin {
    // Core evaluation & lists
    ToString,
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
    Throw,
    Abort,
    // Attribute sets
    AttrNames,
    AttrValues,
    ListToAttrs,
    HasAttr,
    GetAttr,
    RemoveAttrs,
    // JSON
    ToJson,
    FromJson,
    // Hashing, filesystem & paths
    HashString,
    HashFile,
    ReadFile,
    ReadDir,
    PathExists,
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
}

use Builtin::*;

const BUILTINS: &[(Builtin, &str, usize, bool)] = &[
    // (variant, name, arity, is_top_level_global)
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
    (HashString, "hashString", 2, false),
    (HashFile, "hashFile", 2, false),
    (ReadFile, "readFile", 1, false),
    (ReadDir, "readDir", 1, false),
    (PathExists, "pathExists", 1, false),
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
];

impl Builtin {
    pub(super) fn name(self) -> &'static str {
        BUILTINS.iter().find(|(b, _, _, _)| *b == self).unwrap().1
    }

    pub(super) fn arity(self) -> usize {
        BUILTINS.iter().find(|(b, _, _, _)| *b == self).unwrap().2
    }
}

pub(super) struct FilterState {
    pub(super) pred: Value,
    pub(super) list: usize,
    pub(super) index: usize,
    pub(super) kept: Vec<Value>,
}

pub(super) struct ListToAttrsState {
    pub(super) list: usize,
    pub(super) index: usize,
    pub(super) attrs: Attrs,
}

pub(super) struct ConcatListsState {
    pub(super) list: usize,
    pub(super) index: usize,
    pub(super) items: Vec<Value>,
}

pub(super) struct RemoveAttrsState {
    pub(super) set: usize,
    pub(super) list: usize,
    pub(super) index: usize,
    pub(super) remove: Vec<Arc<str>>,
}

pub(super) struct AppendContextState {
    pub(super) base_str: usize,
    pub(super) entries: Vec<(StorePath, Value)>,
    pub(super) current_path: Option<StorePath>,
    pub(super) current_attrs: Option<usize>,
    pub(super) sub_phase: AppendSubPhase,
    pub(super) outputs_list: Option<(usize, usize)>,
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

impl Vm<'_> {
    pub(super) fn install_builtins(&mut self) {
        let store_dir = self.alloc_string(NixString::plain(DEFAULT_STORE_DIR));
        let mut builtins = Attrs::from([
            ("true".into(), Value::Bool(true)),
            ("false".into(), Value::Bool(false)),
            ("null".into(), Value::Null),
        ]);
        self.globals = builtins.clone();
        builtins.insert("storeDir".into(), Value::String(store_dir));
        self.globals
            .insert("__storeDir".into(), Value::String(store_dir));
        for &(builtin, name, _, is_global) in BUILTINS {
            builtins.insert(name.into(), Value::Builtin(builtin));
            let global = if is_global {
                name.to_owned()
            } else {
                format!("__{name}")
            };
            self.globals.insert(global.into(), Value::Builtin(builtin));
        }
        let set = Value::Set(self.sets.len());
        builtins.insert("builtins".into(), set);
        self.globals.insert("builtins".into(), set);
        self.sets.push(builtins);
    }

    pub(super) fn call(&mut self) -> Result<()> {
        let n = self.stack.len();
        if !self.ready(n - 2, Task::Call)? {
            return Ok(());
        }
        match self.stack[n - 2] {
            Value::Closure(id) => {
                let (closure, _) = self.closures[id];
                let kind = &self.program.chunks[closure.chunk].kind;
                if matches!(kind, ChunkKind::Pattern { .. }) && !self.ready(n - 1, Task::Call)? {
                    return Ok(());
                }
                let arg = self.pop();
                self.pop();
                let base = self.enter(closure);
                self.cells[base] = Some(arg);
                if let ChunkKind::Pattern {
                    formals, ellipsis, ..
                } = kind
                {
                    let attrs = &self.sets[arg.set()?];
                    let mut matched = 0;
                    for (i, formal) in formals.iter().enumerate() {
                        let name = self.program.string(formal.name);
                        if let Some(value) = attrs.get(name) {
                            self.cells[base + 1 + i] = Some(*value);
                            matched += 1;
                        } else if !formal.optional {
                            return Err(format!("missing required argument '{name}'"));
                        }
                    }
                    if !ellipsis && matched != attrs.len() {
                        return Err("unexpected argument in function call".into());
                    }
                }
            }
            Value::Set(id) => {
                let functor = *self.sets[id]
                    .get("__functor")
                    .ok_or("expected a function")?;
                let arg = self.pop();
                let set = self.pop();
                self.work.push(Task::Apply(arg));
                self.stack.extend([functor, set]);
                self.work.push(Task::Call);
            }
            Value::Builtin(b) => {
                let arg = self.pop();
                self.pop();
                if b.arity() > 1 {
                    let id = self.partials.len();
                    self.partials.push(vec![arg]);
                    self.stack.push(Value::Partial(b, id));
                } else {
                    self.stack.push(arg);
                    self.work.push(Task::Builtin(b));
                }
            }
            Value::Partial(b, pid) => {
                let arg = self.pop();
                self.pop();
                let collected = self.partials[pid].len();
                if collected + 1 < b.arity() {
                    let mut next = self.partials[pid].clone();
                    next.push(arg);
                    let id = self.partials.len();
                    self.partials.push(next);
                    self.stack.push(Value::Partial(b, id));
                } else {
                    self.stack.extend_from_slice(&self.partials[pid]);
                    self.stack.push(arg);
                    self.work.push(Task::Builtin(b));
                }
            }
            _ => return Err("expected a function".into()),
        }
        Ok(())
    }

    fn is_callable(&self, value: Value) -> bool {
        match value {
            Value::Closure(_) | Value::Builtin(_) | Value::Partial(..) => true,
            Value::Set(id) => self.sets[id].contains_key("__functor"),
            _ => false,
        }
    }

    pub(super) fn builtin(&mut self, b: Builtin) -> Result<()> {
        let n = self.stack.len();
        match b {
            // === Arity 1 ===
            ToString | Throw | Abort => {
                if !self.ready(n - 1, Task::Builtin(b))? {
                    return Ok(());
                }
                if matches!(b, Throw | Abort) {
                    self.work.push(Task::Throw);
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
                let Value::List(id) = self.pop() else {
                    return Err("expected a list".into());
                };
                let list = &self.lists[id];
                match b {
                    Length => self.stack.push(Value::Int(list.len() as i64)),
                    Head => self.stack.push(*list.first().ok_or("head of empty list")?),
                    Tail => self.push_list(list.get(1..).ok_or("tail of empty list")?.to_vec()),
                    _ => unreachable!(),
                }
            }
            AttrNames => {
                if !self.ready(n - 1, Task::Builtin(b))? {
                    return Ok(());
                }
                let set = self.pop().set()?;
                let keys: Vec<Arc<str>> = self.sets[set].keys().cloned().collect();
                let mut items = Vec::with_capacity(keys.len());
                for k in keys {
                    let sid = self.alloc_string(NixString::plain(k));
                    items.push(Value::String(sid));
                }
                self.push_list(items);
            }
            AttrValues => {
                if !self.ready(n - 1, Task::Builtin(b))? {
                    return Ok(());
                }
                let set = self.pop().set()?;
                let vals: Vec<Value> = self.sets[set].values().copied().collect();
                self.push_list(vals);
            }
            ListToAttrs => {
                if !self.ready(n - 1, Task::Builtin(b))? {
                    return Ok(());
                }
                let Value::List(list) = self.pop() else {
                    return Err("expected a list".into());
                };
                let id = self.list_to_attrs.len();
                self.list_to_attrs.push(ListToAttrsState {
                    list,
                    index: 0,
                    attrs: Attrs::new(),
                });
                self.work.push(Task::ListToAttrsElem(id));
            }
            ConcatLists => {
                if !self.ready(n - 1, Task::Builtin(b))? {
                    return Ok(());
                }
                let Value::List(list) = self.pop() else {
                    return Err("expected a list".into());
                };
                let id = self.concat_lists.len();
                self.concat_lists.push(ConcatListsState {
                    list,
                    index: 0,
                    items: Vec::new(),
                });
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
                let v = self.from_json_value(parsed)?;
                self.stack.push(v);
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
            ReadFile | ReadDir | PathExists => {
                if !self.ready(n - 1, Task::Builtin(b))? {
                    return Ok(());
                }
                match self.stack[n - 1] {
                    Value::Path(_) | Value::String(_) => {
                        let arg = self.pop();
                        let path = self.value_to_fs_path(arg)?;
                        match b {
                            ReadFile => {
                                let bytes = fs::read(&path).map_err(|e| {
                                    format!("cannot read file '{}': {e}", path.display())
                                })?;
                                if bytes.contains(&0) {
                                    return Err(format!(
                                        "file '{}' contains NUL byte",
                                        path.display()
                                    ));
                                }
                                let text = String::from_utf8(bytes).map_err(|e| {
                                    format!("file '{}' is not valid UTF-8: {e}", path.display())
                                })?;
                                let ctx = match arg {
                                    Value::String(id) => self.strings[id].context.clone(),
                                    _ => StringContext::default(),
                                };
                                self.push_nix_string(NixString::with_context(text, ctx));
                            }
                            ReadDir => {
                                let entries = fs::read_dir(&path).map_err(|e| {
                                    format!("cannot read directory '{}': {e}", path.display())
                                })?;
                                let mut attrs = Attrs::new();
                                for entry in entries {
                                    let entry = entry.map_err(|e| {
                                        format!("error reading '{}': {e}", path.display())
                                    })?;
                                    let name = entry.file_name().into_string().map_err(|_| {
                                        format!(
                                            "non-UTF-8 directory entry in '{}'",
                                            path.display()
                                        )
                                    })?;
                                    let ft = entry.file_type().map_err(|e| {
                                        format!("cannot stat '{name}': {e}")
                                    })?;
                                    let kind = if ft.is_file() {
                                        "regular"
                                    } else if ft.is_dir() {
                                        "directory"
                                    } else if ft.is_symlink() {
                                        "symlink"
                                    } else {
                                        "unknown"
                                    };
                                    let kind_id = self.alloc_string(NixString::plain(kind));
                                    attrs.insert(name.into(), Value::String(kind_id));
                                }
                                self.push_set(attrs);
                            }
                            PathExists => {
                                self.stack
                                    .push(Value::Bool(fs::symlink_metadata(&path).is_ok()));
                            }
                            _ => unreachable!(),
                        }
                    }
                    Value::Set(_) => {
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
                match val {
                    Value::Path(id) => {
                        let p = &self.paths[id];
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
                    Value::String(id) => {
                        let text = self.strings[id].text.clone();
                        let ctx = self.strings[id].context.clone();
                        let trimmed = text.trim_end_matches('/');
                        let out = if b == BaseNameOf {
                            trimmed.rsplit('/').next().unwrap_or("").to_string()
                        } else {
                            match trimmed.rsplit_once('/') {
                                Some(("", _)) => "/".to_string(),
                                Some((dir, _)) => dir.to_string(),
                                None => ".".to_string(),
                            }
                        };
                        self.push_nix_string(NixString::with_context(out, ctx));
                    }
                    Value::Set(_) => {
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
                for elem in &ctx.0 {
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
                let mut outer = Attrs::new();
                for (path, (plain, all_outputs, outputs)) in grouped {
                    let mut inner = Attrs::new();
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
                        let lid = self.lists.len();
                        self.lists.push(list);
                        inner.insert("outputs".into(), Value::List(lid));
                    }
                    let inner_id = self.sets.len();
                    self.sets.push(inner);
                    outer.insert(path.as_str().into(), Value::Set(inner_id));
                }
                self.push_set(outer);
            }
            HasContext => {
                if !self.ready(n - 1, Task::Builtin(b))? {
                    return Ok(());
                }
                let val = self.pop();
                let has = match val {
                    Value::String(id) => !self.strings[id].context.is_empty(),
                    _ => false,
                };
                self.stack.push(Value::Bool(has));
            }
            TypeOf => {
                if !self.ready(n - 1, Task::Builtin(b))? {
                    return Ok(());
                }
                let name = match self.pop() {
                    Value::Null => "null",
                    Value::Bool(_) => "bool",
                    Value::Int(_) => "int",
                    Value::Float(_) => "float",
                    Value::String(_) => "string",
                    Value::Path(_) => "path",
                    Value::List(_) => "list",
                    Value::Set(_) => "set",
                    Value::Closure(_) | Value::Builtin(_) | Value::Partial(..) => "lambda",
                    Value::Thunk(_) | Value::With(_) => unreachable!(),
                };
                self.push_string(name.into());
            }
            IsNull | IsBool | IsInt | IsFloat | IsString | IsPath | IsList | IsAttrs
            | IsFunction => {
                if !self.ready(n - 1, Task::Builtin(b))? {
                    return Ok(());
                }
                let v = self.pop();
                let ok = match b {
                    IsNull => matches!(v, Value::Null),
                    IsBool => matches!(v, Value::Bool(_)),
                    IsInt => matches!(v, Value::Int(_)),
                    IsFloat => matches!(v, Value::Float(_)),
                    IsString => matches!(v, Value::String(_)),
                    IsPath => matches!(v, Value::Path(_)),
                    IsList => matches!(v, Value::List(_)),
                    IsAttrs => matches!(v, Value::Set(_)),
                    IsFunction => self.is_callable(v),
                    _ => unreachable!(),
                };
                self.stack.push(Value::Bool(ok));
            }

            // === Arity 2 ===
            Seq => {
                if !self.ready(n - 2, Task::Builtin(b))? {
                    return Ok(());
                }
                let second = self.pop();
                self.pop();
                self.stack.push(second);
            }
            ElemAt => {
                if !self.ready(n - 1, Task::Builtin(b))? || !self.ready(n - 2, Task::Builtin(b))? {
                    return Ok(());
                }
                let idx = self.pop();
                let list = self.pop();
                match (list, idx) {
                    (Value::List(id), Value::Int(i)) if i >= 0 => {
                        self.stack.push(
                            *self.lists[id]
                                .get(i as usize)
                                .ok_or("list index out of bounds")?,
                        );
                    }
                    _ => return Err("invalid arguments to builtins.elemAt".into()),
                }
            }
            Map => {
                if !self.ready(n - 1, Task::Builtin(b))? {
                    return Ok(());
                }
                let empty = matches!(self.stack[n - 1], Value::List(i) if self.lists[i].is_empty());
                if !empty && !self.ready(n - 2, Task::Builtin(b))? {
                    return Ok(());
                }
                let arg = self.pop();
                let f = self.pop();
                let Value::List(id) = arg else {
                    return Err("invalid arguments to builtins.map".into());
                };
                if !empty && !self.is_callable(f) {
                    return Err("expected a function".into());
                }
                let mut items = Vec::with_capacity(self.lists[id].len());
                for i in 0..self.lists[id].len() {
                    let value = self.lists[id][i];
                    items.push(self.thunk(Thunk::Apply(f, value)));
                }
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
                let Value::Int(count) = arg else {
                    return Err("invalid arguments to builtins.genList".into());
                };
                let count = usize::try_from(count).map_err(|_| "negative list length")?;
                if count > super::MAX_WORK {
                    return Err("generated list too large".into());
                }
                let mut items = Vec::new();
                items.try_reserve(count).map_err(|_| "list too large")?;
                self.thunks
                    .try_reserve(count)
                    .map_err(|_| "list too large")?;
                for i in 0..count {
                    items.push(self.thunk(Thunk::Apply(f, Value::Int(i as i64))));
                }
                self.push_list(items);
            }
            Filter => {
                if !self.ready(n - 1, Task::Builtin(b))? {
                    return Ok(());
                }
                let arg = self.pop();
                let pred = self.pop();
                let Value::List(list) = arg else {
                    return Err("expected a list in builtins.filter".into());
                };
                if self.lists[list].is_empty() {
                    self.push_list(Vec::new());
                    return Ok(());
                }
                let id = self.filters.len();
                self.filters.push(FilterState {
                    pred,
                    list,
                    index: 0,
                    kept: Vec::new(),
                });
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
                if matches!(self.stack[n - 1], Value::Set(_)) {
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
                    return Err(format!("file '{}' is not a regular file", path.display()));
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
                let key = self.string_no_context(key_val)?.to_string();
                let set = set_val.set()?;
                if b == HasAttr {
                    self.stack
                        .push(Value::Bool(self.sets[set].contains_key(key.as_str())));
                } else {
                    let val = *self.sets[set]
                        .get(key.as_str())
                        .ok_or_else(|| format!("attribute '{key}' missing"))?;
                    self.stack.push(val);
                }
            }
            RemoveAttrs => {
                if !self.ready(n - 2, Task::Builtin(b))? || !self.ready(n - 1, Task::Builtin(b))? {
                    return Ok(());
                }
                let list_val = self.pop();
                let set_val = self.pop();
                let set = set_val.set()?;
                let Value::List(list) = list_val else {
                    return Err("expected a list in builtins.removeAttrs".into());
                };
                let id = self.remove_attrs.len();
                self.remove_attrs.push(RemoveAttrsState {
                    set,
                    list,
                    index: 0,
                    remove: Vec::new(),
                });
                self.work.push(Task::RemoveAttrsStep(id));
            }
            ConcatStringsSep => {
                if !self.ready(n - 2, Task::Builtin(b))? || !self.ready(n - 1, Task::Builtin(b))? {
                    return Ok(());
                }
                let list_val = self.pop();
                let sep_val = self.pop();
                let Value::String(sep_id) = sep_val else {
                    return Err("expected a string separator in builtins.concatStringsSep".into());
                };
                let Value::List(list_id) = list_val else {
                    return Err("expected a list in builtins.concatStringsSep".into());
                };
                let items = self.lists[list_id].clone();
                if items.is_empty() {
                    self.push_string(String::new());
                    return Ok(());
                }
                self.work.push(Task::JoinSep(items.len(), sep_id));
                self.work
                    .extend(items.into_iter().rev().map(|v| Task::Stringify(v, CoerceMode::INTERPOLATE)));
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
                for elem in &content.context.0 {
                    match elem {
                        ContextElement::Plain(p) => refs.push(p.clone()),
                        ContextElement::Built { .. } | ContextElement::DrvDeep(_) => {
                            return Err(format!(
                                "files created by builtins.toFile may not reference derivations (in '{name}')"
                            ));
                        }
                    }
                }
                let path = make_text_path(DEFAULT_STORE_DIR, &name, content.text.as_bytes(), &refs)
                    .map_err(|e| format!("invalid toFile name '{name}': {e}"))?;
                let ctx = StringContext::from_single(ContextElement::Plain(path.clone()));
                self.push_nix_string(NixString::with_context(path.as_str(), ctx));
            }
            AppendContext => {
                if !self.ready(n - 2, Task::Builtin(b))? || !self.ready(n - 1, Task::Builtin(b))? {
                    return Ok(());
                }
                let ctx_val = self.pop();
                let str_val = self.pop();
                let Value::String(base_str) = str_val else {
                    return Err("expected a string in builtins.appendContext".into());
                };
                let ctx_set = ctx_val.set()?;
                let mut entries = Vec::with_capacity(self.sets[ctx_set].len());
                for (k, &v) in &self.sets[ctx_set] {
                    let path = StorePath::parse(k)
                        .map_err(|e| format!("invalid store path '{k}' in appendContext: {e}"))?;
                    entries.push((path, v));
                }
                entries.reverse();
                let existing = self.strings[base_str].context.clone();
                let id = self.append_contexts.len();
                self.append_contexts.push(AppendContextState {
                    base_str,
                    entries,
                    current_path: None,
                    current_attrs: None,
                    sub_phase: AppendSubPhase::EntrySet,
                    outputs_list: None,
                    context: existing,
                });
                self.append_context_next_entry(id);
            }

            // === Arity 3 ===
            Foldl => {
                if !self.ready(n - 1, Task::Builtin(b))? || !self.ready(n - 2, Task::Builtin(b))? {
                    return Ok(());
                }
                let list_val = self.pop();
                let nul = self.pop();
                let op = self.pop();
                let Value::List(list) = list_val else {
                    return Err("expected a list in builtins.foldl'".into());
                };
                self.stack.push(nul);
                if !self.lists[list].is_empty() {
                    self.work.push(Task::FoldlStep {
                        op,
                        list,
                        index: 0,
                    });
                }
            }
        }
        Ok(())
    }

    pub(super) fn foldl_step(&mut self, op: Value, list: usize, index: usize) -> Result<()> {
        let n = self.stack.len();
        if !self.ready(n - 1, Task::FoldlStep { op, list, index })? {
            return Ok(());
        }
        if index >= self.lists[list].len() {
            return Ok(());
        }
        let acc = self.pop();
        let elem = self.lists[list][index];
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
        let st = &self.filters[id];
        if st.index >= self.lists[st.list].len() {
            let kept = std::mem::take(&mut self.filters[id].kept);
            self.push_list(kept);
            return Ok(());
        }
        let elem = self.lists[st.list][st.index];
        let pred = st.pred;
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
        let st = &mut self.filters[id];
        if keep {
            st.kept.push(self.lists[st.list][st.index]);
        }
        st.index += 1;
        self.work.push(Task::FilterNext(id));
        Ok(())
    }

    pub(super) fn list_to_attrs_elem(&mut self, id: usize) -> Result<()> {
        let st = &self.list_to_attrs[id];
        if st.index >= self.lists[st.list].len() {
            let attrs = std::mem::take(&mut self.list_to_attrs[id].attrs);
            self.push_set(attrs);
            return Ok(());
        }
        let elem = self.lists[st.list][st.index];
        self.list_to_attrs[id].index += 1;
        self.stack.push(elem);
        self.work.push(Task::ListToAttrsName(id));
        Ok(())
    }

    pub(super) fn list_to_attrs_name(&mut self, id: usize) -> Result<()> {
        if !self.ready(self.stack.len() - 1, Task::ListToAttrsName(id))? {
            return Ok(());
        }
        let set = self.pop().set()?;
        let name = *self.sets[set]
            .get("name")
            .ok_or("attribute 'name' missing in builtins.listToAttrs")?;
        let value = *self.sets[set]
            .get("value")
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
        let key: Arc<str> = self.string_no_context(key_val)?.into();
        self.list_to_attrs[id].attrs.entry(key).or_insert(value);
        self.work.push(Task::ListToAttrsElem(id));
        Ok(())
    }

    pub(super) fn concat_lists_step(&mut self, id: usize) -> Result<()> {
        let st = &self.concat_lists[id];
        if st.index == 0 && self.lists[st.list].is_empty() {
            self.push_list(Vec::new());
            return Ok(());
        }
        if st.index > 0 {
            if !self.ready(self.stack.len() - 1, Task::ConcatListsStep(id))? {
                return Ok(());
            }
            let Value::List(sub) = self.pop() else {
                return Err("expected a list element in builtins.concatLists".into());
            };
            let elems = self.lists[sub].clone();
            self.concat_lists[id].items.extend(elems);
        }
        let st = &self.concat_lists[id];
        if st.index >= self.lists[st.list].len() {
            let items = std::mem::take(&mut self.concat_lists[id].items);
            self.push_list(items);
            return Ok(());
        }
        let next = self.lists[st.list][st.index];
        self.concat_lists[id].index += 1;
        self.stack.push(next);
        self.work.push(Task::ConcatListsStep(id));
        Ok(())
    }

    pub(super) fn remove_attrs_step(&mut self, id: usize) -> Result<()> {
        let st = &self.remove_attrs[id];
        if st.index > 0 {
            if !self.ready(self.stack.len() - 1, Task::RemoveAttrsStep(id))? {
                return Ok(());
            }
            let val = self.pop();
            let key: Arc<str> = self.string_no_context(val)?.into();
            self.remove_attrs[id].remove.push(key);
        }
        let st = &self.remove_attrs[id];
        if st.index >= self.lists[st.list].len() {
            let mut attrs = self.sets[st.set].clone();
            for key in &self.remove_attrs[id].remove {
                attrs.remove(key);
            }
            self.push_set(attrs);
            return Ok(());
        }
        let next = self.lists[st.list][st.index];
        self.remove_attrs[id].index += 1;
        self.stack.push(next);
        self.work.push(Task::RemoveAttrsStep(id));
        Ok(())
    }

    fn append_context_next_entry(&mut self, id: usize) {
        if let Some((path, val)) = self.append_contexts[id].entries.pop() {
            self.append_contexts[id].current_path = Some(path);
            self.append_contexts[id].sub_phase = AppendSubPhase::EntrySet;
            self.stack.push(val);
            self.work.push(Task::AppendContextStep(id));
        } else {
            let base = self.append_contexts[id].base_str;
            let text = self.strings[base].text.clone();
            let ctx = std::mem::take(&mut self.append_contexts[id].context);
            self.push_nix_string(NixString::with_context(text, ctx));
        }
    }

    pub(super) fn append_context_step(&mut self, id: usize) -> Result<()> {
        if !self.ready(self.stack.len() - 1, Task::AppendContextStep(id))? {
            return Ok(());
        }
        let phase = self.append_contexts[id].sub_phase;
        let val = self.pop();
        match phase {
            AppendSubPhase::EntrySet => {
                let set = val.set()?;
                self.append_contexts[id].current_attrs = Some(set);
                if let Some(&v) = self.sets[set].get("path") {
                    self.append_contexts[id].sub_phase = AppendSubPhase::CheckPath;
                    self.stack.push(v);
                    self.work.push(Task::AppendContextStep(id));
                } else {
                    self.append_context_check_all_outputs(id);
                }
            }
            AppendSubPhase::CheckPath => {
                if val.boolean()? {
                    let p = self.append_contexts[id].current_path.clone().unwrap();
                    self.append_contexts[id]
                        .context
                        .insert(ContextElement::Plain(p));
                }
                self.append_context_check_all_outputs(id);
            }
            AppendSubPhase::CheckAllOutputs => {
                if val.boolean()? {
                    let p = self.append_contexts[id].current_path.clone().unwrap();
                    self.append_contexts[id]
                        .context
                        .insert(ContextElement::DrvDeep(p));
                }
                self.append_context_check_outputs(id);
            }
            AppendSubPhase::CheckOutputsList => {
                let Value::List(list_id) = val else {
                    return Err("expected a list for 'outputs' in builtins.appendContext".into());
                };
                self.append_contexts[id].outputs_list = Some((list_id, 0));
                self.append_context_next_output(id);
            }
            AppendSubPhase::OutputItem => {
                let out = self.string_no_context(val)?.to_string();
                let p = self.append_contexts[id].current_path.clone().unwrap();
                self.append_contexts[id]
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
        let set = self.append_contexts[id].current_attrs.unwrap();
        if let Some(&v) = self.sets[set].get("allOutputs") {
            self.append_contexts[id].sub_phase = AppendSubPhase::CheckAllOutputs;
            self.stack.push(v);
            self.work.push(Task::AppendContextStep(id));
        } else {
            self.append_context_check_outputs(id);
        }
    }

    fn append_context_check_outputs(&mut self, id: usize) {
        let set = self.append_contexts[id].current_attrs.unwrap();
        if let Some(&v) = self.sets[set].get("outputs") {
            self.append_contexts[id].sub_phase = AppendSubPhase::CheckOutputsList;
            self.stack.push(v);
            self.work.push(Task::AppendContextStep(id));
        } else {
            self.append_context_next_entry(id);
        }
    }

    fn append_context_next_output(&mut self, id: usize) {
        let (list_id, idx) = self.append_contexts[id].outputs_list.unwrap();
        if idx < self.lists[list_id].len() {
            let item = self.lists[list_id][idx];
            self.append_contexts[id].outputs_list = Some((list_id, idx + 1));
            self.append_contexts[id].sub_phase = AppendSubPhase::OutputItem;
            self.stack.push(item);
            self.work.push(Task::AppendContextStep(id));
        } else {
            self.append_contexts[id].outputs_list = None;
            self.append_context_next_entry(id);
        }
    }

    fn from_json_value(&mut self, value: serde_json::Value) -> Result<Value> {
        // Explicit stack conversion to keep deep JSON on the heap.
        enum Frame {
            Array(Vec<serde_json::Value>, Vec<Value>),
            Object(String, Vec<(String, serde_json::Value)>, Attrs),
        }
        let mut stack: Vec<Frame> = Vec::new();
        let mut current = Some(value);
        while let Some(node) = current.take() {
            let converted = match node {
                serde_json::Value::Null => Some(Value::Null),
                serde_json::Value::Bool(b) => Some(Value::Bool(b)),
                serde_json::Value::Number(n) => {
                    if let Some(i) = n.as_i64() {
                        Some(Value::Int(i))
                    } else if let Some(u) = n.as_u64() {
                        if let Ok(i) = i64::try_from(u) {
                            Some(Value::Int(i))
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
                        let id = self.lists.len();
                        self.lists.push(Vec::new());
                        Some(Value::List(id))
                    } else {
                        elems.reverse();
                        let next = elems.pop().unwrap();
                        stack.push(Frame::Array(elems, Vec::new()));
                        current = Some(next);
                        None
                    }
                }
                serde_json::Value::Object(map) => {
                    if map.is_empty() {
                        let id = self.sets.len();
                        self.sets.push(Attrs::new());
                        Some(Value::Set(id))
                    } else {
                        let mut pairs: Vec<_> = map.into_iter().collect();
                        pairs.reverse();
                        let (k, v) = pairs.pop().unwrap();
                        if k.contains('\0') {
                            return Err("JSON object key contains NUL byte".into());
                        }
                        stack.push(Frame::Object(k, pairs, Attrs::new()));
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
                            let id = self.lists.len();
                            self.lists.push(out);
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
                            let id = self.sets.len();
                            self.sets.push(out);
                            val = Value::Set(id);
                        }
                    }
                }
            }
        }
        unreachable!()
    }
}

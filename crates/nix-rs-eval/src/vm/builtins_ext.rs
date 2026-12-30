//! Extended builtins for `nixpkgs/lib` compatibility:
//! `import`, `scopedImport`, `findFile`, `match`, `split`, `replaceStrings`,
//! `stringLength`, `substring`, `fromTOML`, `parseDrvName`, `compareVersions`,
//! `splitVersion`, `tryEval`, `trace`, `warn`, `elem`, `concatMap`, `all`,
//! `any`, `partition`, `sort`, `groupBy`, `catAttrs`, `zipAttrsWith`,
//! `genericClosure`, `convertHash`, `toXML`, etc.

use super::Kind;
use super::{
    call::Builtin,
    context::{clean_path, NixString, StringContext},
    heap::{ArenaId, ThunkExpr},
    regex::{CompiledRegex, SplitPart},
    resolve_path_constants,
    search_path::{find_file, SearchPathEntry},
    toml::{parse_toml, TomlValue},
    AttrBuilder, Closure, CoerceMode, EvalError, Module, ProgramStorage, Result, Task, Value,
    WorkerVm,
};
use crate::{compile, parser::parse_file};
use nix_rs_core::{hash::HashAlgorithm, Hash};
use rustc_hash::FxHashSet;
use std::collections::{BTreeMap, VecDeque};
use std::fs;
use std::path::PathBuf;
use std::sync::Arc;

pub(super) struct ElemState {
    pub(super) target: Value,
    pub(super) list: ArenaId,
    pub(super) index: usize,
    pub(super) comparing: bool,
}

pub(super) struct AllAnyState {
    pub(super) pred: Value,
    pub(super) list: ArenaId,
    pub(super) index: usize,
    pub(super) is_all: bool,
    pub(super) checking: bool,
}

pub(super) struct PartitionState {
    pub(super) pred: Value,
    pub(super) list: ArenaId,
    pub(super) index: usize,
    pub(super) right: Vec<Value>,
    pub(super) wrong: Vec<Value>,
    pub(super) checking: bool,
}

pub(super) struct ConcatMapState {
    pub(super) f: Value,
    pub(super) list: ArenaId,
    pub(super) index: usize,
    pub(super) out: Vec<Value>,
    pub(super) awaiting_list: bool,
}

pub(super) struct GroupByState {
    pub(super) f: Value,
    pub(super) list: ArenaId,
    pub(super) index: usize,
    pub(super) groups: BTreeMap<Arc<str>, Vec<Value>>,
    pub(super) awaiting_key: bool,
}

pub(super) struct CatAttrsState {
    pub(super) key: Arc<str>,
    pub(super) list: ArenaId,
    pub(super) index: usize,
    pub(super) out: Vec<Value>,
    pub(super) awaiting_set: bool,
}

pub(super) struct ZipAttrsState {
    pub(super) f: Value,
    pub(super) list: ArenaId,
    pub(super) index: usize,
    pub(super) grouped: BTreeMap<Arc<str>, Vec<Value>>,
    pub(super) awaiting_set: bool,
}

#[derive(Clone, Copy)]
pub(super) enum ReplacePhase {
    From,
    To,
    Target,
}

pub(super) struct ReplaceStringsState {
    pub(super) from_list: ArenaId,
    pub(super) to_list: ArenaId,
    pub(super) target: Value,
    pub(super) phase: ReplacePhase,
    pub(super) index: usize,
    pub(super) from: Vec<Arc<str>>,
    pub(super) to: Vec<NixString>,
}

pub(super) struct SortState {
    pub(super) cmp: Value,
    pub(super) items: Vec<Value>,
    pub(super) buf: Vec<Value>,
    pub(super) width: usize,
    pub(super) left: usize,
    pub(super) mid: usize,
    pub(super) right: usize,
    pub(super) i: usize,
    pub(super) j: usize,
    pub(super) awaiting_cmp: bool,
}

#[derive(Clone, Copy)]
pub(super) enum ClosurePhase {
    GotStartSet,
    PopItem,
    GotItem,
    GotKey,
    CompareSeen(usize),
    GotOpList,
}

pub(super) struct GenericClosureState {
    pub(super) operator: Value,
    pub(super) queue: VecDeque<Value>,
    pub(super) seen_ints: FxHashSet<i64>,
    pub(super) seen_strings: FxHashSet<Arc<str>>,
    pub(super) seen_other: Vec<Value>,
    pub(super) out: Vec<Value>,
    pub(super) phase: ClosurePhase,
    pub(super) current_item: Value,
    pub(super) current_key: Value,
}

#[derive(Clone, Copy)]
pub(super) enum FindFilePhase {
    EntrySet,
    GotPrefix,
    GotPath,
}

pub(super) struct FindFileState {
    pub(super) list: ArenaId,
    pub(super) index: usize,
    pub(super) lookup: String,
    pub(super) phase: FindFilePhase,
    pub(super) current_set: ArenaId,
    pub(super) current_prefix: String,
}

#[derive(Clone, Copy)]
pub(super) enum ConvertHashPhase {
    Hash,
    Algo,
    Format,
}

pub(super) struct ConvertHashState {
    pub(super) attrs: ArenaId,
    pub(super) phase: ConvertHashPhase,
    pub(super) hash_str: String,
    pub(super) algo: Option<HashAlgorithm>,
}

#[derive(Clone, Copy)]
pub(super) enum XmlEvent {
    Value(Value),
    Raw(&'static str),
    AttrOpen(ArenaId),
    AttrClose,
    Unmark(bool, ArenaId),
}

pub(super) struct ToXmlState {
    pub(super) out: String,
    pub(super) context: StringContext,
    pub(super) pending: Vec<XmlEvent>,
    pub(super) seen: FxHashSet<(bool, ArenaId)>,
}

impl WorkerVm<'_, '_> {
    // Per-worker capture buffers require no synchronization and are reused
    // for every subsequent invocation of the same pattern and mode.
    pub(super) fn compile_regex(
        &mut self,
        pattern: &str,
        anchored: bool,
    ) -> Result<&mut CompiledRegex> {
        if pattern.len() > crate::limits::REGEX_BYTES {
            return Err("regular expression too large".into());
        }
        let cache = self.regex_cache[anchored as usize]
            .get_or_insert_with(|| super::cache(crate::limits::REGEXES));
        cache
            .try_get_or_insert_mut_ref(pattern, || CompiledRegex::compile(pattern, anchored))
            .map_err(Into::into)
    }

    pub(super) fn import_load(&mut self, scope: Option<ArenaId>) -> Result<()> {
        if !self.ready(self.stack.len() - 1, Task::ImportLoad { scope })? {
            return Ok(());
        }
        let arg = self.pop();
        let mut path = self.value_to_fs_path(arg)?;
        if path.is_dir() {
            path = self.resolve_source_path(&path.join("default.nix"))?;
        }
        let canon = match fs::canonicalize(&path) {
            Ok(p) => p,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => clean_path(&path),
            Err(e) => return Err(format!("resolving import '{}': {e}", path.display()).into()),
        };

        // Fast path: check cached compiled module & default-scope entry thunk.
        let (program_id, cached_thunk) = {
            let mut cache = self
                .shared
                .import_cache
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let pid = cache.modules_by_path.get(&canon).copied();
            let thunk = if scope.is_none() {
                cache.values_by_path.get(&canon).copied()
            } else {
                None
            };
            (pid, thunk)
        };

        if let Some(thunk_val) = cached_thunk {
            self.stack.push(thunk_val);
            self.work.push(Task::ForceTop);
            return Ok(());
        }

        let program_id = match program_id {
            Some(id) => id,
            None => {
                let source = self
                    .read_source(&canon)
                    .and_then(|b| String::from_utf8(b).map_err(std::io::Error::other))
                    .map_err(|e| {
                        EvalError::fatal(format!(
                            "cannot read imported file '{}': {e}",
                            canon.display()
                        ))
                    })?;
                let ast = parse_file(&source).map_err(|e| {
                    EvalError::fatal(format!("syntax error in '{}': {e}", canon.display()))
                })?;
                let program = compile(&ast);
                let base_dir = canon
                    .parent()
                    .map(PathBuf::from)
                    .unwrap_or_else(|| PathBuf::from("/"));
                let source_name: Arc<str> = canon.to_string_lossy().into_owned().into();
                let string_ids = program
                    .strings
                    .iter()
                    .map(|s| {
                        self.shared
                            .heap
                            .intern_with(self.worker_id, s, || s.clone())
                    })
                    .collect();
                let path_constants =
                    resolve_path_constants(&self.shared.heap, self.worker_id, &base_dir, &program);
                let module = Module {
                    program: ProgramStorage::Owned(Box::new(program)),
                    base_dir,
                    source_name,
                    is_file: true,
                    string_ids,
                    path_constants,
                };

                let mut cache = self
                    .shared
                    .import_cache
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if let Some(&existing) = cache.modules_by_path.get(&canon) {
                    existing
                } else {
                    // The import cache mutex serializes all writers of shard 0.
                    if cache.module_count >= crate::limits::MODULES {
                        return Err(EvalError::fatal("import module limit exceeded".to_owned()));
                    }
                    let slot = self.shared.modules.push(0, module);
                    cache.module_count += 1;
                    assert_eq!(slot.index() + 1, cache.module_count);
                    let id = u32::try_from(cache.module_count).map_err(|_| "module ID overflow")?;
                    cache.modules_by_path.put(canon.clone(), id);
                    id
                }
            }
        };

        if let Some(scope_set) = scope {
            let closure = Closure {
                program: program_id,
                chunk: 0,
                captures: ArenaId::from_shard0(0),
                scope: std::num::NonZeroU64::new(scope_set.0 + 1),
            };
            self.enter(closure);
        } else {
            let closure = Closure {
                program: program_id,
                chunk: 0,
                captures: ArenaId::from_shard0(0),
                scope: None,
            };
            let thunk_val = {
                let mut cache = self
                    .shared
                    .import_cache
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if let Some(&existing) = cache.values_by_path.get(&canon) {
                    existing
                } else {
                    let t = self.thunk(ThunkExpr::Suspended(closure));
                    cache.values_by_path.put(canon, t);
                    t
                }
            };
            self.stack.push(thunk_val);
            self.work.push(Task::ForceTop);
        }
        Ok(())
    }

    pub(super) fn elem_step(&mut self, id: usize) -> Result<()> {
        if self.states[id].elems().comparing {
            let matched = self.pop().boolean()?;
            if matched {
                self.stack.push(Value::Bool(true));
                return Ok(());
            }
            self.states[id].elems().comparing = false;
            self.states[id].elems().index += 1;
        }
        let list = self.states[id].elems().list;
        let idx = self.states[id].elems().index;
        let items = self.list_items(list);
        if idx >= items.len() {
            self.stack.push(Value::Bool(false));
            return Ok(());
        }
        let target = self.states[id].elems().target;
        let item = items[idx];
        self.states[id].elems().comparing = true;
        self.work.push(Task::ElemStep(id));
        self.comparisons.push(Default::default());
        self.stack.extend([target, item]);
        self.work.push(Task::Compare);
        Ok(())
    }

    pub(super) fn all_any_step(&mut self, id: usize) -> Result<()> {
        if self.states[id].all_anys().checking {
            if !self.ready(self.stack.len() - 1, Task::AllAnyStep(id))? {
                return Ok(());
            }
            let res = self.pop().boolean()?;
            let is_all = self.states[id].all_anys().is_all;
            if is_all && !res {
                self.stack.push(Value::Bool(false));
                return Ok(());
            }
            if !is_all && res {
                self.stack.push(Value::Bool(true));
                return Ok(());
            }
            self.states[id].all_anys().checking = false;
            self.states[id].all_anys().index += 1;
        }
        let list = self.states[id].all_anys().list;
        let idx = self.states[id].all_anys().index;
        let items = self.list_items(list);
        if idx >= items.len() {
            let is_all = self.states[id].all_anys().is_all;
            self.stack.push(Value::Bool(is_all));
            return Ok(());
        }
        let pred = self.states[id].all_anys().pred;
        let elem = items[idx];
        self.states[id].all_anys().checking = true;
        self.work.push(Task::AllAnyStep(id));
        self.stack.extend([pred, elem]);
        self.work.push(Task::Call);
        Ok(())
    }

    pub(super) fn partition_step(&mut self, id: usize) -> Result<()> {
        if self.states[id].partitions().checking {
            if !self.ready(self.stack.len() - 1, Task::PartitionStep(id))? {
                return Ok(());
            }
            let keep = self.pop().boolean()?;
            let list = self.states[id].partitions().list;
            let idx = self.states[id].partitions().index;
            let elem = self.list_items(list)[idx];
            if keep {
                self.states[id].partitions().right.push(elem);
            } else {
                self.states[id].partitions().wrong.push(elem);
            }
            self.states[id].partitions().checking = false;
            self.states[id].partitions().index += 1;
        }
        let list = self.states[id].partitions().list;
        let idx = self.states[id].partitions().index;
        let items = self.list_items(list);
        if idx >= items.len() {
            let right = std::mem::take(&mut self.states[id].partitions().right);
            let wrong = std::mem::take(&mut self.states[id].partitions().wrong);
            let right_id = self.alloc_list(right);
            let wrong_id = self.alloc_list(wrong);
            let mut attrs = AttrBuilder::new();
            attrs.insert("right".into(), Value::List(right_id));
            attrs.insert("wrong".into(), Value::List(wrong_id));
            self.push_set(attrs);
            return Ok(());
        }
        let pred = self.states[id].partitions().pred;
        let elem = items[idx];
        self.states[id].partitions().checking = true;
        self.work.push(Task::PartitionStep(id));
        self.stack.extend([pred, elem]);
        self.work.push(Task::Call);
        Ok(())
    }

    pub(super) fn concat_map_step(&mut self, id: usize) -> Result<()> {
        if self.states[id].concat_maps().awaiting_list {
            if !self.ready(self.stack.len() - 1, Task::ConcatMapStep(id))? {
                return Ok(());
            }
            let Kind::List(sub) = self.pop().kind(&self.shared.heap) else {
                return Err("expected a list from function in builtins.concatMap".into());
            };
            let elems = self.list_items(sub).to_vec();
            self.states[id].concat_maps().out.extend(elems);
            self.states[id].concat_maps().awaiting_list = false;
            self.states[id].concat_maps().index += 1;
        }
        let list = self.states[id].concat_maps().list;
        let idx = self.states[id].concat_maps().index;
        let items = self.list_items(list);
        if idx >= items.len() {
            let out = std::mem::take(&mut self.states[id].concat_maps().out);
            self.push_list(out);
            return Ok(());
        }
        let f = self.states[id].concat_maps().f;
        let elem = items[idx];
        self.states[id].concat_maps().awaiting_list = true;
        self.work.push(Task::ConcatMapStep(id));
        self.stack.extend([f, elem]);
        self.work.push(Task::Call);
        Ok(())
    }

    pub(super) fn group_by_step(&mut self, id: usize) -> Result<()> {
        if self.states[id].group_bys().awaiting_key {
            if !self.ready(self.stack.len() - 1, Task::GroupByStep(id))? {
                return Ok(());
            }
            let key_val = self.pop();
            let key: Arc<str> = self.string_no_context(key_val)?.into();
            let list = self.states[id].group_bys().list;
            let idx = self.states[id].group_bys().index;
            let elem = self.list_items(list)[idx];
            self.states[id]
                .group_bys()
                .groups
                .entry(key)
                .or_default()
                .push(elem);
            self.states[id].group_bys().awaiting_key = false;
            self.states[id].group_bys().index += 1;
        }
        let list = self.states[id].group_bys().list;
        let idx = self.states[id].group_bys().index;
        let items = self.list_items(list);
        if idx >= items.len() {
            let groups = std::mem::take(&mut self.states[id].group_bys().groups);
            let mut attrs = AttrBuilder::new();
            for (k, v) in groups {
                let lid = self.alloc_list(v);
                attrs.insert(k, Value::List(lid));
            }
            self.push_set(attrs);
            return Ok(());
        }
        let f = self.states[id].group_bys().f;
        let elem = items[idx];
        self.states[id].group_bys().awaiting_key = true;
        self.work.push(Task::GroupByStep(id));
        self.stack.extend([f, elem]);
        self.work.push(Task::Call);
        Ok(())
    }

    pub(super) fn cat_attrs_step(&mut self, id: usize) -> Result<()> {
        if self.states[id].cat_attrs().awaiting_set {
            if !self.ready(self.stack.len() - 1, Task::CatAttrsStep(id))? {
                return Ok(());
            }
            let set = self.pop().set()?;
            let key = self.states[id].cat_attrs().key.clone();
            if let Some(&val) = self.set_attrs(set).get(&key) {
                self.states[id].cat_attrs().out.push(val);
            }
            self.states[id].cat_attrs().awaiting_set = false;
            self.states[id].cat_attrs().index += 1;
        }
        let list = self.states[id].cat_attrs().list;
        let idx = self.states[id].cat_attrs().index;
        let items = self.list_items(list);
        if idx >= items.len() {
            let out = std::mem::take(&mut self.states[id].cat_attrs().out);
            self.push_list(out);
            return Ok(());
        }
        let elem = items[idx];
        self.states[id].cat_attrs().awaiting_set = true;
        self.stack.push(elem);
        self.work.push(Task::CatAttrsStep(id));
        Ok(())
    }

    pub(super) fn zip_attrs_step(&mut self, id: usize) -> Result<()> {
        if self.states[id].zip_attrs().awaiting_set {
            if !self.ready(self.stack.len() - 1, Task::ZipAttrsStep(id))? {
                return Ok(());
            }
            let set = self.pop().set()?;
            let entries: Vec<(Arc<str>, Value)> = self
                .set_attrs(set)
                .iter()
                .map(|(k, &v)| (k.clone(), v))
                .collect();
            for (k, v) in entries {
                self.states[id]
                    .zip_attrs()
                    .grouped
                    .entry(k)
                    .or_default()
                    .push(v);
            }
            self.states[id].zip_attrs().awaiting_set = false;
            self.states[id].zip_attrs().index += 1;
        }
        let list = self.states[id].zip_attrs().list;
        let idx = self.states[id].zip_attrs().index;
        let items = self.list_items(list);
        if idx >= items.len() {
            let f = self.states[id].zip_attrs().f;
            let grouped = std::mem::take(&mut self.states[id].zip_attrs().grouped);
            let mut attrs = AttrBuilder::new();
            for (k, vals) in grouped {
                let k_str = Value::String(self.alloc_string(NixString::plain(k.clone())));
                let v_list = Value::List(self.alloc_list(vals));
                let thunk = self.thunk(ThunkExpr::Apply2(f, k_str, v_list));
                attrs.insert(k, thunk);
            }
            self.push_set(attrs);
            return Ok(());
        }
        let elem = items[idx];
        self.states[id].zip_attrs().awaiting_set = true;
        self.stack.push(elem);
        self.work.push(Task::ZipAttrsStep(id));
        Ok(())
    }

    pub(super) fn replace_strings_step(&mut self, id: usize) -> Result<()> {
        if !self.ready(self.stack.len() - 1, Task::ReplaceStringsStep(id))? {
            return Ok(());
        }
        let phase = self.states[id].replace_strings().phase;
        let val = self.pop();
        match phase {
            ReplacePhase::From => {
                let s = self.nix_string(val)?.text.clone();
                self.states[id].replace_strings().from.push(s);
                self.states[id].replace_strings().index += 1;
                let idx = self.states[id].replace_strings().index;
                let from_list = self.states[id].replace_strings().from_list;
                if idx < self.list_items(from_list).len() {
                    let next = self.list_items(from_list)[idx];
                    self.stack.push(next);
                    self.work.push(Task::ReplaceStringsStep(id));
                    self.work.push(Task::Coerce(CoerceMode::NO_COPY));
                } else {
                    self.states[id].replace_strings().phase = ReplacePhase::To;
                    self.states[id].replace_strings().index = 0;
                    let to_list = self.states[id].replace_strings().to_list;
                    if !self.list_items(to_list).is_empty() {
                        let next = self.list_items(to_list)[0];
                        self.stack.push(next);
                        self.work.push(Task::ReplaceStringsStep(id));
                        self.work.push(Task::Coerce(CoerceMode::NO_COPY));
                    } else {
                        self.states[id].replace_strings().phase = ReplacePhase::Target;
                        let target = self.states[id].replace_strings().target;
                        self.stack.push(target);
                        self.work.push(Task::ReplaceStringsStep(id));
                        self.work.push(Task::Coerce(CoerceMode::NO_COPY));
                    }
                }
            }
            ReplacePhase::To => {
                let ns = self.nix_string(val)?.clone();
                self.states[id].replace_strings().to.push(ns);
                self.states[id].replace_strings().index += 1;
                let idx = self.states[id].replace_strings().index;
                let to_list = self.states[id].replace_strings().to_list;
                if idx < self.list_items(to_list).len() {
                    let next = self.list_items(to_list)[idx];
                    self.stack.push(next);
                    self.work.push(Task::ReplaceStringsStep(id));
                    self.work.push(Task::Coerce(CoerceMode::NO_COPY));
                } else {
                    self.states[id].replace_strings().phase = ReplacePhase::Target;
                    let target = self.states[id].replace_strings().target;
                    self.stack.push(target);
                    self.work.push(Task::ReplaceStringsStep(id));
                    self.work.push(Task::Coerce(CoerceMode::NO_COPY));
                }
            }
            ReplacePhase::Target => {
                let target = self.nix_string(val)?.clone();
                let from = std::mem::take(&mut self.states[id].replace_strings().from);
                let to = std::mem::take(&mut self.states[id].replace_strings().to);
                let mut out = String::with_capacity(target.text.len());
                let mut ctx = target.context.clone();
                let s = target.text.as_ref();
                let bytes = s.as_bytes();
                // Preserve first-pattern priority. Empty patterns consume a
                // Unicode scalar after the replacement, including an end match.
                if from.len() >= 8 && s.len() >= 256 && from.iter().all(|p| !p.is_empty()) {
                    if let Ok(ac) = aho_corasick::AhoCorasick::builder()
                        .match_kind(aho_corasick::MatchKind::LeftmostFirst)
                        .build(from.iter().map(|p| p.as_bytes()))
                    {
                        let mut start = 0;
                        for m in ac.find_iter(bytes) {
                            out.push_str(&s[start..m.start()]);
                            let replacement = &to[m.pattern().as_usize()];
                            out.push_str(&replacement.text);
                            ctx.extend_from(&replacement.context);
                            start = m.end();
                        }
                        out.push_str(&s[start..]);
                        self.push_nix_string(NixString::with_context(out, ctx));
                        return Ok(());
                    }
                }
                let mut starts = [false; 256];
                let mut empty = false;
                for pat in &from {
                    if let Some(&b) = pat.as_bytes().first() {
                        starts[b as usize] = true;
                    } else {
                        empty = true;
                    }
                }
                let mut p = 0usize;
                while p <= bytes.len() {
                    if !empty {
                        let first = p;
                        while p < bytes.len() && !starts[bytes[p] as usize] {
                            p += 1;
                        }
                        out.push_str(&s[first..p]);
                        if p == bytes.len() {
                            break;
                        }
                    }
                    let matched = from.iter().position(|pat| s[p..].starts_with(pat.as_ref()));
                    if let Some(idx) = matched {
                        out.push_str(&to[idx].text);
                        ctx.extend_from(&to[idx].context);
                        if from[idx].is_empty() {
                            if p == bytes.len() {
                                break;
                            }
                            let ch = s[p..].chars().next().ok_or("invalid string position")?;
                            out.push(ch);
                            p += ch.len_utf8();
                        } else {
                            p += from[idx].len();
                        }
                    } else {
                        if p == bytes.len() {
                            break;
                        }
                        let ch = s[p..].chars().next().ok_or("invalid string position")?;
                        out.push(ch);
                        p += ch.len_utf8();
                    }
                }
                self.push_nix_string(NixString::with_context(out, ctx));
            }
        }
        Ok(())
    }

    pub(super) fn sort_step(&mut self, id: usize) -> Result<()> {
        if self.states[id].sorts().awaiting_cmp {
            if !self.ready(self.stack.len() - 1, Task::SortStep(id))? {
                return Ok(());
            }
            let right_less = self.pop().boolean()?;
            let st = self.states[id].sorts();
            st.awaiting_cmp = false;
            if right_less {
                let v = st.items[st.j];
                st.buf.push(v);
                st.j += 1;
            } else {
                let v = st.items[st.i];
                st.buf.push(v);
                st.i += 1;
            }
        }

        loop {
            let st = self.states[id].sorts();
            // Finish any active merge run if one half is exhausted.
            if st.i < st.mid && st.j < st.right {
                let cmp = st.cmp;
                let a = st.items[st.j];
                let b = st.items[st.i];
                st.awaiting_cmp = true;
                self.work.push(Task::SortStep(id));
                self.work.push(Task::Apply(b));
                self.stack.extend([cmp, a]);
                self.work.push(Task::Call);
                return Ok(());
            }
            while st.i < st.mid {
                let v = st.items[st.i];
                st.buf.push(v);
                st.i += 1;
            }
            while st.j < st.right {
                let v = st.items[st.j];
                st.buf.push(v);
                st.j += 1;
            }

            let len = st.items.len();
            st.left = st.right;
            if st.left >= len {
                std::mem::swap(&mut st.items, &mut st.buf);
                st.buf.clear();
                st.width *= 2;
                if st.width >= len {
                    let sorted = std::mem::take(&mut st.items);
                    self.push_list(sorted);
                    return Ok(());
                }
                st.left = 0;
            }
            st.mid = (st.left + st.width).min(len);
            st.right = (st.left + 2 * st.width).min(len);
            st.i = st.left;
            st.j = st.mid;
        }
    }

    pub(super) fn generic_closure_step(&mut self, id: usize) -> Result<()> {
        loop {
            let phase = self.states[id].generic_closures().phase;
            match phase {
                ClosurePhase::GotStartSet => {
                    if !self.ready(self.stack.len() - 1, Task::GenericClosureStep(id))? {
                        return Ok(());
                    }
                    let Kind::List(list_id) = self.pop().kind(&self.shared.heap) else {
                        return Err(
                            "attribute 'startSet' of builtins.genericClosure must be a list".into(),
                        );
                    };
                    let items = self.list_items(list_id);
                    if items.len() > crate::limits::MAX_WORK {
                        return Err("genericClosure start set too large".into());
                    }
                    self.states[id]
                        .generic_closures()
                        .queue
                        .extend(items.iter().copied());
                    self.states[id].generic_closures().phase = ClosurePhase::PopItem;
                }
                ClosurePhase::PopItem => {
                    let Some(item) = self.states[id].generic_closures().queue.pop_front() else {
                        let out = std::mem::take(&mut self.states[id].generic_closures().out);
                        self.push_list(out);
                        return Ok(());
                    };
                    self.states[id].generic_closures().phase = ClosurePhase::GotItem;
                    self.stack.push(item);
                    self.work.push(Task::GenericClosureStep(id));
                    return Ok(());
                }
                ClosurePhase::GotItem => {
                    if !self.ready(self.stack.len() - 1, Task::GenericClosureStep(id))? {
                        return Ok(());
                    }
                    let item = self.pop();
                    let set_id = item.set()?;
                    let key_val = *self
                        .set_attrs(set_id)
                        .get("key")
                        .ok_or("element of builtins.genericClosure missing 'key' attribute")?;
                    self.states[id].generic_closures().current_item = item;
                    self.states[id].generic_closures().phase = ClosurePhase::GotKey;
                    self.stack.push(key_val);
                    self.work.push(Task::GenericClosureStep(id));
                    return Ok(());
                }
                ClosurePhase::GotKey => {
                    if !self.ready(self.stack.len() - 1, Task::GenericClosureStep(id))? {
                        return Ok(());
                    }
                    let key = self.pop();
                    let already_seen = match key.kind(&self.shared.heap) {
                        Kind::Int(i) => !self.states[id].generic_closures().seen_ints.insert(i),
                        Kind::String(sid) => {
                            let s = self.string_entry(sid).text.clone();
                            !self.states[id].generic_closures().seen_strings.insert(s)
                        }
                        _ => {
                            self.states[id].generic_closures().current_key = key;
                            if self.states[id].generic_closures().seen_other.is_empty() {
                                self.states[id].generic_closures().seen_other.push(key);
                                false
                            } else {
                                let other = self.states[id].generic_closures().seen_other[0];
                                self.states[id].generic_closures().phase =
                                    ClosurePhase::CompareSeen(0);
                                self.work.push(Task::GenericClosureStep(id));
                                self.comparisons.push(Default::default());
                                self.stack.extend([key, other]);
                                self.work.push(Task::Compare);
                                return Ok(());
                            }
                        }
                    };
                    if already_seen {
                        self.states[id].generic_closures().phase = ClosurePhase::PopItem;
                        continue;
                    }
                    let item = self.states[id].generic_closures().current_item;
                    let op = self.states[id].generic_closures().operator;
                    self.states[id].generic_closures().out.push(item);
                    self.states[id].generic_closures().phase = ClosurePhase::GotOpList;
                    self.work.push(Task::GenericClosureStep(id));
                    self.stack.extend([op, item]);
                    self.work.push(Task::Call);
                    return Ok(());
                }
                ClosurePhase::CompareSeen(seen_idx) => {
                    let eq = self.pop().boolean()?;
                    if eq {
                        self.states[id].generic_closures().phase = ClosurePhase::PopItem;
                        continue;
                    }
                    let next_idx = seen_idx + 1;
                    if next_idx < self.states[id].generic_closures().seen_other.len() {
                        let key = self.states[id].generic_closures().current_key;
                        let other = self.states[id].generic_closures().seen_other[next_idx];
                        self.states[id].generic_closures().phase =
                            ClosurePhase::CompareSeen(next_idx);
                        self.work.push(Task::GenericClosureStep(id));
                        self.comparisons.push(Default::default());
                        self.stack.extend([key, other]);
                        self.work.push(Task::Compare);
                        return Ok(());
                    }
                    let key = self.states[id].generic_closures().current_key;
                    self.states[id].generic_closures().seen_other.push(key);
                    let item = self.states[id].generic_closures().current_item;
                    let op = self.states[id].generic_closures().operator;
                    self.states[id].generic_closures().out.push(item);
                    self.states[id].generic_closures().phase = ClosurePhase::GotOpList;
                    self.work.push(Task::GenericClosureStep(id));
                    self.stack.extend([op, item]);
                    self.work.push(Task::Call);
                    return Ok(());
                }
                ClosurePhase::GotOpList => {
                    if !self.ready(self.stack.len() - 1, Task::GenericClosureStep(id))? {
                        return Ok(());
                    }
                    let Kind::List(list_id) = self.pop().kind(&self.shared.heap) else {
                        return Err("operator of builtins.genericClosure must return a list".into());
                    };
                    let items = self.list_items(list_id);
                    let state = self.states[id].generic_closures();
                    if state.queue.len() + state.out.len() + items.len() > crate::limits::MAX_WORK {
                        return Err("genericClosure work limit exceeded".into());
                    }
                    state.queue.extend(items.iter().copied());
                    self.states[id].generic_closures().phase = ClosurePhase::PopItem;
                }
            }
        }
    }

    pub(super) fn find_file_step(&mut self, id: usize) -> Result<()> {
        if !self.ready(self.stack.len() - 1, Task::FindFileStep(id))? {
            return Ok(());
        }
        let phase = self.states[id].find_files().phase;
        let val = self.pop();
        match phase {
            FindFilePhase::EntrySet => {
                let set = val.set()?;
                self.states[id].find_files().current_set = set;
                let attrs = self.set_attrs(set);
                let prefix_val = *attrs
                    .get("prefix")
                    .ok_or("attribute 'prefix' missing in builtins.findFile")?;
                self.states[id].find_files().phase = FindFilePhase::GotPrefix;
                self.stack.push(prefix_val);
                self.work.push(Task::FindFileStep(id));
            }
            FindFilePhase::GotPrefix => {
                let prefix = self.string_no_context(val)?.to_owned();
                self.states[id].find_files().current_prefix = prefix;
                let set = self.states[id].find_files().current_set;
                let path_val = *self
                    .set_attrs(set)
                    .get("path")
                    .ok_or("attribute 'path' missing in builtins.findFile")?;
                self.states[id].find_files().phase = FindFilePhase::GotPath;
                self.stack.push(path_val);
                self.work.push(Task::FindFileStep(id));
            }
            FindFilePhase::GotPath => {
                let path_str = match val.kind(&self.shared.heap) {
                    Kind::String(sid) => self.string_entry(sid).text.to_string(),
                    Kind::Path(pid) => self.path_entry(pid).to_string_lossy().into_owned(),
                    _ => {
                        return Err(
                            "attribute 'path' in builtins.findFile must be a string or path".into(),
                        )
                    }
                };
                let entry = SearchPathEntry {
                    prefix: std::mem::take(&mut self.states[id].find_files().current_prefix),
                    path: path_str,
                };
                let lookup = self.states[id].find_files().lookup.clone();
                if let Ok(found) = find_file(
                    &self.shared.registry,
                    &[entry],
                    &self.shared.root_base_dir,
                    &lookup,
                ) {
                    self.push_path(found);
                    return Ok(());
                }
                self.states[id].find_files().index += 1;
                let idx = self.states[id].find_files().index;
                let list = self.states[id].find_files().list;
                if idx >= self.list_items(list).len() {
                    return Err(format!(
                        "file '{lookup}' was not found in the Nix search path (add it using $NIX_PATH or -I)"
                    )
                    .into());
                }
                let next = self.list_items(list)[idx];
                self.states[id].find_files().phase = FindFilePhase::EntrySet;
                self.stack.push(next);
                self.work.push(Task::FindFileStep(id));
            }
        }
        Ok(())
    }

    pub(super) fn convert_hash_step(&mut self, id: usize) -> Result<()> {
        if !self.ready(self.stack.len() - 1, Task::ConvertHashStep(id))? {
            return Ok(());
        }
        let phase = self.states[id].convert_hashes().phase;
        let val = self.pop();
        match phase {
            ConvertHashPhase::Hash => {
                let h = self.string_no_context(val)?.to_owned();
                self.states[id].convert_hashes().hash_str = h;
                let set = self.states[id].convert_hashes().attrs;
                let attrs = self.set_attrs(set);
                if let Some(&algo_val) = attrs.get("hashAlgo") {
                    self.states[id].convert_hashes().phase = ConvertHashPhase::Algo;
                    self.stack.push(algo_val);
                    self.work.push(Task::ConvertHashStep(id));
                } else {
                    let fmt_val = *attrs
                        .get("toHashFormat")
                        .ok_or("attribute 'toHashFormat' missing in builtins.convertHash")?;
                    self.states[id].convert_hashes().phase = ConvertHashPhase::Format;
                    self.stack.push(fmt_val);
                    self.work.push(Task::ConvertHashStep(id));
                }
            }
            ConvertHashPhase::Algo => {
                if val != Value::Null {
                    let algo = HashAlgorithm::parse(self.string_no_context(val)?)?;
                    self.states[id].convert_hashes().algo = Some(algo);
                }
                let set = self.states[id].convert_hashes().attrs;
                let attrs = self.set_attrs(set);
                let fmt_val = *attrs
                    .get("toHashFormat")
                    .ok_or("attribute 'toHashFormat' missing in builtins.convertHash")?;
                self.states[id].convert_hashes().phase = ConvertHashPhase::Format;
                self.stack.push(fmt_val);
                self.work.push(Task::ConvertHashStep(id));
            }
            ConvertHashPhase::Format => {
                let fmt = self.string_no_context(val)?;
                let hash_str = self.states[id].convert_hashes().hash_str.clone();
                let algo = self.states[id].convert_hashes().algo;
                let parsed = Hash::parse_nix(algo, &hash_str)?;
                let rendered = match fmt {
                    "sri" => parsed.to_sri(),
                    "base16" => parsed.to_hex(),
                    "nix32" | "base32" => parsed.to_base32(),
                    "base64" => parsed.to_base64(),
                    other => {
                        return Err(format!(
                            "unsupported hash format '{other}' in builtins.convertHash"
                        )
                        .into())
                    }
                };
                self.push_string(rendered);
            }
        }
        Ok(())
    }

    pub(super) fn xml_step(&mut self, id: usize) -> Result<()> {
        while let Some(ev) = self.states[id].xml_states().pending.pop() {
            match ev {
                XmlEvent::Raw(s) => self.states[id].xml_states().out.push_str(s),
                XmlEvent::AttrOpen(key_id) => {
                    let k = self.string_entry(key_id).text.clone();
                    let out = &mut self.states[id].xml_states().out;
                    out.push_str("<attr name=\"");
                    xml_escape(out, &k);
                    out.push_str("\">");
                }
                XmlEvent::AttrClose => self.states[id].xml_states().out.push_str("</attr>"),
                XmlEvent::Unmark(is_set, aid) => {
                    self.states[id].xml_states().seen.remove(&(is_set, aid));
                }
                XmlEvent::Value(v) => {
                    self.stack.push(v);
                    self.work.push(Task::ToXmlValue(id));
                    return Ok(());
                }
            }
        }
        let mut out = std::mem::take(&mut self.states[id].xml_states().out);
        out.push_str("</expr>\n");
        let ctx = std::mem::take(&mut self.states[id].xml_states().context);
        self.push_nix_string(NixString::with_context(out, ctx));
        Ok(())
    }

    pub(super) fn xml_value(&mut self, id: usize) -> Result<()> {
        if !self.ready(self.stack.len() - 1, Task::ToXmlValue(id))? {
            return Ok(());
        }
        let val = self.pop();
        match val.kind(&self.shared.heap) {
            Kind::Null => self.states[id].xml_states().out.push_str("<null />"),
            Kind::Bool(b) => {
                self.states[id].xml_states().out.push_str(if b {
                    "<bool value=\"true\" />"
                } else {
                    "<bool value=\"false\" />"
                });
            }
            Kind::Int(i) => {
                use std::fmt::Write;
                write!(self.states[id].xml_states().out, "<int value=\"{i}\" />")
                    .map_err(|_| "XML formatting failed")?;
            }
            Kind::Float(f) => {
                use std::fmt::Write;
                write!(self.states[id].xml_states().out, "<float value=\"{f}\" />")
                    .map_err(|_| "XML formatting failed")?;
            }
            Kind::String(sid) => {
                let s = self.string_entry(sid).clone();
                self.states[id].xml_states().context.extend_from(&s.context);
                let out = &mut self.states[id].xml_states().out;
                out.push_str("<string value=\"");
                xml_escape(out, &s.text);
                out.push_str("\" />");
            }
            Kind::Path(pid) => {
                let p = self.path_entry(pid).to_string_lossy().into_owned();
                let out = &mut self.states[id].xml_states().out;
                out.push_str("<path value=\"");
                xml_escape(out, &p);
                out.push_str("\" />");
            }
            Kind::List(lid) => {
                if !self.states[id].xml_states().seen.insert((false, lid)) {
                    self.states[id].xml_states().out.push_str("<repeated />");
                } else {
                    self.states[id].xml_states().out.push_str("<list>");
                    let items = self.list_items(lid).to_vec();
                    let pending = &mut self.states[id].xml_states().pending;
                    pending.push(XmlEvent::Unmark(false, lid));
                    pending.push(XmlEvent::Raw("</list>"));
                    for item in items.into_iter().rev() {
                        pending.push(XmlEvent::Value(item));
                    }
                }
            }
            Kind::Set(sid) => {
                if !self.states[id].xml_states().seen.insert((true, sid)) {
                    self.states[id].xml_states().out.push_str("<repeated />");
                } else {
                    self.states[id].xml_states().out.push_str("<attrs>");
                    let entries: Vec<(Arc<str>, Value)> = self
                        .set_attrs(sid)
                        .iter()
                        .map(|(k, &v)| (k.clone(), v))
                        .collect();
                    let mut keyed = Vec::with_capacity(entries.len());
                    for (k, v) in entries {
                        let kid = self.alloc_string(NixString::plain(k));
                        keyed.push((kid, v));
                    }
                    let pending = &mut self.states[id].xml_states().pending;
                    pending.push(XmlEvent::Unmark(true, sid));
                    pending.push(XmlEvent::Raw("</attrs>"));
                    for (kid, v) in keyed.into_iter().rev() {
                        pending.push(XmlEvent::AttrClose);
                        pending.push(XmlEvent::Value(v));
                        pending.push(XmlEvent::AttrOpen(kid));
                    }
                }
            }
            Kind::Closure(_) | Kind::Builtin(_) | Kind::Partial(..) => {
                self.states[id].xml_states().out.push_str("<function />");
            }
            Kind::Thunk(_) | Kind::With(_) => unreachable!(),
        }
        self.work.push(Task::ToXmlStep(id));
        Ok(())
    }

    pub(super) fn parse_toml_str(&mut self, text: &str) -> Result<Value> {
        let root = parse_toml(text)?;
        self.toml_to_nix(TomlValue::Table(root))
    }

    fn toml_to_nix(&mut self, value: TomlValue) -> Result<Value> {
        enum Frame {
            Array(Vec<TomlValue>, Vec<Value>),
            Table(String, Vec<(String, TomlValue)>, AttrBuilder),
        }
        let mut stack: Vec<Frame> = Vec::new();
        let mut current = Some(value);
        while let Some(node) = current.take() {
            let converted = match node {
                TomlValue::Bool(b) => Some(Value::Bool(b)),
                TomlValue::Int(i) => Some(self.int(i)),
                TomlValue::Float(f) => Some(Value::Float(f)),
                TomlValue::String(s) => {
                    if s.contains('\0') {
                        return Err("TOML string contains NUL byte".into());
                    }
                    Some(Value::String(self.alloc_string(NixString::plain(s))))
                }
                TomlValue::Array(mut elems) => {
                    if elems.is_empty() {
                        Some(Value::List(self.alloc_list(Vec::new())))
                    } else {
                        elems.reverse();
                        let next = elems.pop().ok_or("missing list element")?;
                        stack.push(Frame::Array(elems, Vec::new()));
                        current = Some(next);
                        None
                    }
                }
                TomlValue::Table(map) => {
                    if map.is_empty() {
                        Some(Value::Set(self.alloc_set(AttrBuilder::new())))
                    } else {
                        let mut pairs: Vec<_> = map.into_iter().collect();
                        pairs.reverse();
                        let (k, v) = pairs.pop().ok_or("missing attribute pair")?;
                        if k.contains('\0') {
                            return Err("TOML key contains NUL byte".into());
                        }
                        stack.push(Frame::Table(k, pairs, AttrBuilder::new()));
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
                            val = Value::List(self.alloc_list(out));
                        }
                    }
                    Some(Frame::Table(key, mut rem, mut out)) => {
                        out.insert(key.into(), val);
                        if let Some((next_k, next_v)) = rem.pop() {
                            if next_k.contains('\0') {
                                return Err("TOML key contains NUL byte".into());
                            }
                            stack.push(Frame::Table(next_k, rem, out));
                            current = Some(next_v);
                            break;
                        } else {
                            val = Value::Set(self.alloc_set(out));
                        }
                    }
                }
            }
        }
        unreachable!()
    }

    pub(super) fn alloc_split_parts(&mut self, parts: Vec<SplitPart>) -> Value {
        let mut items = Vec::with_capacity(parts.len());
        for part in parts {
            match part {
                SplitPart::Text(s) => {
                    items.push(Value::String(self.alloc_string(NixString::plain(s))));
                }
                SplitPart::Match(groups) => {
                    let mut gvals = Vec::with_capacity(groups.len());
                    for g in groups {
                        match g {
                            Some(s) => {
                                gvals.push(Value::String(self.alloc_string(NixString::plain(s))))
                            }
                            None => gvals.push(Value::Null),
                        }
                    }
                    items.push(Value::List(self.alloc_list(gvals)));
                }
            }
        }
        Value::List(self.alloc_list(items))
    }

    pub(super) fn start_scoped_import(&mut self, extra_set: ArenaId, path_arg: Value) {
        let mut merged = self.set_attrs(extra_set).to_builder();
        if !merged.contains_key("import") {
            let pid = self
                .shared
                .heap
                .partials
                .push(self.worker_id, vec![Value::Set(extra_set)]);
            merged.insert("import".into(), Value::Partial(Builtin::ScopedImport, pid));
        }
        let scope_id = self.alloc_set(merged);
        self.stack.push(path_arg);
        self.work.push(Task::ImportLoad {
            scope: Some(scope_id),
        });
        self.work.push(Task::CoercePath);
    }
}

fn xml_escape(out: &mut String, text: &str) {
    for ch in text.chars() {
        match ch {
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            '&' => out.push_str("&amp;"),
            '\n' => out.push_str("&#xA;"),
            '\r' => out.push_str("&#xD;"),
            '\t' => out.push_str("&#x9;"),
            c => out.push(c),
        }
    }
}

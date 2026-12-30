//! Native `derivationStrict` and `derivation` instantiation producing
//! bit-for-bit identical `.drv` ATerms, `.drv` paths, and output store paths.

use super::Kind;
use super::{
    call::Builtin,
    context::{ContextElement, NixString, StringContext},
    heap::{ArenaId, ThunkExpr},
    AttrBuilder, CoerceMode, Result, Task, Value, WorkerVm,
};
use nix_rs_core::{
    derivation::{
        ContentAlgorithm, ContentIngestionMethod, Derivation, HashModulo, Input,
        Output as DrvOutput,
    },
    hash::HashAlgorithm,
    make_fixed_output_path, make_store_path, make_text_path, FileIngestionMethod, Hash, StorePath,
};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

pub(super) struct DrvBuild {
    attrs: ArenaId,
    phase: DrvPhase,
    name: String,
    system: String,
    builder: String,
    ignore_nulls: bool,
    structured_attrs: bool,
    outputs: Vec<String>,
    args: Vec<String>,
    output_hash: Option<String>,
    output_hash_algo: Option<String>,
    output_hash_mode: Option<String>,
    env: BTreeMap<Vec<u8>, Vec<u8>>,
    context: StringContext,
    pending_list: Option<(ArenaId, usize)>,
    pending_env: Vec<(Arc<str>, Value)>,
    pending_key: Option<Arc<str>>,
    structured_filtered: AttrBuilder,
}

#[derive(Clone, Copy)]
enum DrvPhase {
    GotName,
    GotSystem,
    GotBuilder,
    GotIgnoreNulls,
    GotStructuredAttrs,
    GotOutputsList,
    OutputsItem,
    GotArgsList,
    ArgsItem,
    GotOutputHash,
    GotOutputHashAlgo,
    GotOutputHashMode,
    StructuredFilterCheck,
    GotStructuredJson,
    EnvCheckNull,
    EnvGotValue,
}

pub(super) struct DrvWrapperState {
    drv_attrs: ArenaId,
    list: Option<(ArenaId, usize)>,
    outputs: Vec<String>,
}

impl WorkerVm<'_, '_> {
    pub(super) fn start_derivation_strict(&mut self, attrs: ArenaId) -> Result<()> {
        let name_val = *self
            .set_attrs(attrs)
            .get("name")
            .ok_or("required attribute 'name' missing")?;
        let id = self.states.len();
        self.states.push(super::BuiltinFrame::DrvBuild(DrvBuild {
            attrs,
            phase: DrvPhase::GotName,
            name: String::new(),
            system: String::new(),
            builder: String::new(),
            ignore_nulls: false,
            structured_attrs: false,
            outputs: Vec::new(),
            args: Vec::new(),
            output_hash: None,
            output_hash_algo: None,
            output_hash_mode: None,
            env: BTreeMap::new(),
            context: StringContext::default(),
            pending_list: None,
            pending_env: Vec::new(),
            pending_key: None,
            structured_filtered: AttrBuilder::new(),
        }));
        self.end_builtin_after_tasks(id);
        self.stack.push(name_val);
        self.work.push(Task::DrvStrictStep(id));
        Ok(())
    }

    pub(super) fn drv_strict_step(&mut self, id: usize) -> Result<()> {
        let phase = self.states[id].drv_builds().phase;
        let needs_ready = matches!(
            phase,
            DrvPhase::GotName
                | DrvPhase::GotSystem
                | DrvPhase::GotIgnoreNulls
                | DrvPhase::GotStructuredAttrs
                | DrvPhase::GotOutputsList
                | DrvPhase::OutputsItem
                | DrvPhase::GotArgsList
                | DrvPhase::GotOutputHash
                | DrvPhase::GotOutputHashAlgo
                | DrvPhase::GotOutputHashMode
                | DrvPhase::StructuredFilterCheck
                | DrvPhase::EnvCheckNull
        );
        if needs_ready && !self.ready(self.stack.len() - 1, Task::DrvStrictStep(id))? {
            return Ok(());
        }

        match phase {
            DrvPhase::GotName => {
                let val = self.pop();
                let name = self.string_no_context(val)?.to_string();
                if name.is_empty() {
                    return Err("derivation name cannot be empty".into());
                }
                self.states[id].drv_builds().name = name;
                let attrs = self.states[id].drv_builds().attrs;
                let system_val = *self
                    .set_attrs(attrs)
                    .get("system")
                    .ok_or("required attribute 'system' missing")?;
                self.states[id].drv_builds().phase = DrvPhase::GotSystem;
                self.stack.push(system_val);
                self.work.push(Task::DrvStrictStep(id));
            }
            DrvPhase::GotSystem => {
                let val = self.pop();
                let system = self.string_no_context(val)?.to_string();
                self.states[id].drv_builds().system = system;
                let attrs = self.states[id].drv_builds().attrs;
                let builder_val = *self
                    .set_attrs(attrs)
                    .get("builder")
                    .ok_or("required attribute 'builder' missing")?;
                self.states[id].drv_builds().phase = DrvPhase::GotBuilder;
                self.stack.push(builder_val);
                self.work.push(Task::DrvStrictStep(id));
                self.work.push(Task::Coerce(CoerceMode::INTERPOLATE));
            }
            DrvPhase::GotBuilder => {
                let val = self.pop();
                let s = self.nix_string(val)?.clone();
                self.states[id].drv_builds().builder = s.text.to_string();
                self.states[id].drv_builds().context.extend_from(&s.context);
                let attrs = self.states[id].drv_builds().attrs;
                if let Some(&v) = self.set_attrs(attrs).get("__ignoreNulls") {
                    self.states[id].drv_builds().phase = DrvPhase::GotIgnoreNulls;
                    self.stack.push(v);
                    self.work.push(Task::DrvStrictStep(id));
                } else {
                    self.drv_check_structured(id)?;
                }
            }
            DrvPhase::GotIgnoreNulls => {
                let val = self.pop();
                self.states[id].drv_builds().ignore_nulls = val.boolean()?;
                self.drv_check_structured(id)?;
            }
            DrvPhase::GotStructuredAttrs => {
                let val = self.pop();
                self.states[id].drv_builds().structured_attrs = val.boolean()?;
                self.drv_check_outputs(id)?;
            }
            DrvPhase::GotOutputsList => {
                let val = self.pop();
                if val == Value::Null && self.states[id].drv_builds().ignore_nulls {
                    self.states[id].drv_builds().outputs.push("out".into());
                    self.drv_check_args(id)?;
                    return Ok(());
                }
                let Kind::List(list_id) = val.kind(&self.shared.heap) else {
                    return Err("attribute 'outputs' must be a list".into());
                };
                self.states[id].drv_builds().pending_list = Some((list_id, 0));
                self.drv_next_output(id)?;
            }
            DrvPhase::OutputsItem => {
                let val = self.pop();
                let out = self.string_no_context(val)?.to_string();
                if out.is_empty() || out == "drvPath" {
                    return Err(format!("invalid derivation output name '{out}'").into());
                }
                if self.states[id].drv_builds().outputs.contains(&out) {
                    return Err(format!("duplicate derivation output '{out}'").into());
                }
                self.states[id].drv_builds().outputs.push(out);
                self.drv_next_output(id)?;
            }
            DrvPhase::GotArgsList => {
                let val = self.pop();
                if val == Value::Null && self.states[id].drv_builds().ignore_nulls {
                    self.drv_check_output_hash(id)?;
                    return Ok(());
                }
                let Kind::List(list_id) = val.kind(&self.shared.heap) else {
                    return Err("attribute 'args' must be a list".into());
                };
                self.states[id].drv_builds().pending_list = Some((list_id, 0));
                self.drv_next_arg(id)?;
            }
            DrvPhase::ArgsItem => {
                let val = self.pop();
                let s = self.nix_string(val)?.clone();
                self.states[id].drv_builds().args.push(s.text.to_string());
                self.states[id].drv_builds().context.extend_from(&s.context);
                self.drv_next_arg(id)?;
            }
            DrvPhase::GotOutputHash => {
                let val = self.pop();
                if val != Value::Null {
                    let s = self.string_no_context(val)?.to_string();
                    if !s.is_empty() {
                        self.states[id].drv_builds().output_hash = Some(s);
                    }
                }
                if self.states[id].drv_builds().output_hash.is_some() {
                    let attrs = self.states[id].drv_builds().attrs;
                    if let Some(&v) = self.set_attrs(attrs).get("outputHashAlgo") {
                        self.states[id].drv_builds().phase = DrvPhase::GotOutputHashAlgo;
                        self.stack.push(v);
                        self.work.push(Task::DrvStrictStep(id));
                        return Ok(());
                    }
                    self.drv_check_output_hash_mode(id)?;
                } else {
                    self.drv_start_env(id)?;
                }
            }
            DrvPhase::GotOutputHashAlgo => {
                let val = self.pop();
                if val != Value::Null {
                    let s = self.string_no_context(val)?.to_string();
                    if !s.is_empty() {
                        self.states[id].drv_builds().output_hash_algo = Some(s);
                    }
                }
                self.drv_check_output_hash_mode(id)?;
            }
            DrvPhase::GotOutputHashMode => {
                let val = self.pop();
                if val != Value::Null {
                    let s = self.string_no_context(val)?.to_string();
                    if !s.is_empty() {
                        self.states[id].drv_builds().output_hash_mode = Some(s);
                    }
                }
                self.drv_start_env(id)?;
            }
            DrvPhase::StructuredFilterCheck => {
                let val = self.pop();
                let key = self.states[id]
                    .drv_builds()
                    .pending_key
                    .take()
                    .ok_or("missing pending derivation key")?;
                if val != Value::Null {
                    self.states[id]
                        .drv_builds()
                        .structured_filtered
                        .insert(key, val);
                }
                self.drv_next_structured_filter(id);
            }
            DrvPhase::GotStructuredJson => {
                let rendered = self.renders.pop().ok_or("missing render frame")?;
                self.states[id]
                    .drv_builds()
                    .env
                    .insert(b"__json".to_vec(), rendered.text.into_bytes());
                self.states[id]
                    .drv_builds()
                    .context
                    .extend_from(&rendered.context);
                self.drv_finalize(id)?;
            }
            DrvPhase::EnvCheckNull => {
                let val = *self.stack.last().ok_or("missing operand")?;
                if val == Value::Null {
                    self.pop();
                    self.states[id].drv_builds().pending_key = None;
                    self.drv_next_env(id)?;
                } else {
                    self.states[id].drv_builds().phase = DrvPhase::EnvGotValue;
                    self.work.push(Task::DrvStrictStep(id));
                    self.work.push(Task::Coerce(CoerceMode::DERIVATION));
                }
            }
            DrvPhase::EnvGotValue => {
                let val = self.pop();
                let s = self.nix_string(val)?.clone();
                let key = self.states[id]
                    .drv_builds()
                    .pending_key
                    .take()
                    .ok_or("missing pending derivation key")?;
                self.states[id]
                    .drv_builds()
                    .env
                    .insert(key.as_bytes().to_vec(), s.text.as_bytes().to_vec());
                self.states[id].drv_builds().context.extend_from(&s.context);
                self.drv_next_env(id)?;
            }
        }
        Ok(())
    }

    fn drv_check_structured(&mut self, id: usize) -> Result<()> {
        let attrs = self.states[id].drv_builds().attrs;
        if let Some(&v) = self.set_attrs(attrs).get("__structuredAttrs") {
            self.states[id].drv_builds().phase = DrvPhase::GotStructuredAttrs;
            self.stack.push(v);
            self.work.push(Task::DrvStrictStep(id));
            Ok(())
        } else {
            self.drv_check_outputs(id)
        }
    }

    fn drv_check_outputs(&mut self, id: usize) -> Result<()> {
        let attrs = self.states[id].drv_builds().attrs;
        if let Some(&v) = self.set_attrs(attrs).get("outputs") {
            self.states[id].drv_builds().phase = DrvPhase::GotOutputsList;
            self.stack.push(v);
            self.work.push(Task::DrvStrictStep(id));
        } else {
            self.states[id].drv_builds().outputs.push("out".into());
            self.drv_check_args(id)?;
        }
        Ok(())
    }

    fn drv_next_output(&mut self, id: usize) -> Result<()> {
        let (list_id, idx) = self.states[id]
            .drv_builds()
            .pending_list
            .ok_or("missing pending derivation list")?;
        if idx < self.list_items(list_id).len() {
            let item = self.list_items(list_id)[idx];
            self.states[id].drv_builds().pending_list = Some((list_id, idx + 1));
            self.states[id].drv_builds().phase = DrvPhase::OutputsItem;
            self.stack.push(item);
            self.work.push(Task::DrvStrictStep(id));
        } else {
            if self.states[id].drv_builds().outputs.is_empty() {
                return Err("derivation must have at least one output".into());
            }
            self.states[id].drv_builds().pending_list = None;
            self.drv_check_args(id)?;
        }
        Ok(())
    }

    fn drv_check_args(&mut self, id: usize) -> Result<()> {
        let attrs = self.states[id].drv_builds().attrs;
        if let Some(&v) = self.set_attrs(attrs).get("args") {
            self.states[id].drv_builds().phase = DrvPhase::GotArgsList;
            self.stack.push(v);
            self.work.push(Task::DrvStrictStep(id));
        } else {
            self.drv_check_output_hash(id)?;
        }
        Ok(())
    }

    fn drv_next_arg(&mut self, id: usize) -> Result<()> {
        let (list_id, idx) = self.states[id]
            .drv_builds()
            .pending_list
            .ok_or("missing pending derivation list")?;
        if idx < self.list_items(list_id).len() {
            let item = self.list_items(list_id)[idx];
            self.states[id].drv_builds().pending_list = Some((list_id, idx + 1));
            self.states[id].drv_builds().phase = DrvPhase::ArgsItem;
            self.stack.push(item);
            self.work.push(Task::DrvStrictStep(id));
            self.work.push(Task::Coerce(CoerceMode::DERIVATION));
        } else {
            self.states[id].drv_builds().pending_list = None;
            self.drv_check_output_hash(id)?;
        }
        Ok(())
    }

    fn drv_check_output_hash(&mut self, id: usize) -> Result<()> {
        let attrs = self.states[id].drv_builds().attrs;
        if let Some(&v) = self.set_attrs(attrs).get("outputHash") {
            self.states[id].drv_builds().phase = DrvPhase::GotOutputHash;
            self.stack.push(v);
            self.work.push(Task::DrvStrictStep(id));
        } else {
            self.drv_start_env(id)?;
        }
        Ok(())
    }

    fn drv_check_output_hash_mode(&mut self, id: usize) -> Result<()> {
        let attrs = self.states[id].drv_builds().attrs;
        if let Some(&v) = self.set_attrs(attrs).get("outputHashMode") {
            self.states[id].drv_builds().phase = DrvPhase::GotOutputHashMode;
            self.stack.push(v);
            self.work.push(Task::DrvStrictStep(id));
        } else {
            self.drv_start_env(id)?;
        }
        Ok(())
    }

    fn drv_start_env(&mut self, id: usize) -> Result<()> {
        let attrs = self.states[id].drv_builds().attrs;
        let structured = self.states[id].drv_builds().structured_attrs;
        let ignore_nulls = self.states[id].drv_builds().ignore_nulls;
        if structured {
            if ignore_nulls {
                let mut entries: Vec<_> = self
                    .set_attrs(attrs)
                    .iter()
                    .filter(|(k, _)| {
                        !matches!(k.as_ref(), "args" | "__structuredAttrs" | "__ignoreNulls")
                    })
                    .map(|(k, &v)| (k.clone(), v))
                    .collect();
                entries.reverse();
                self.states[id].drv_builds().pending_env = entries;
                self.drv_next_structured_filter(id);
            } else {
                let filtered: AttrBuilder = self
                    .set_attrs(attrs)
                    .iter()
                    .filter(|(k, _)| {
                        !matches!(k.as_ref(), "args" | "__structuredAttrs" | "__ignoreNulls")
                    })
                    .map(|(k, &v)| (k.clone(), v))
                    .collect();
                let set_id = self.alloc_set(filtered);
                self.states[id].drv_builds().phase = DrvPhase::GotStructuredJson;
                self.start_json_render(Value::Set(set_id), Task::DrvStrictStep(id));
            }
        } else {
            let mut entries: Vec<_> = self
                .set_attrs(attrs)
                .iter()
                .filter(|(k, _)| {
                    // Explicit false is an ordinary empty environment entry.
                    !matches!(k.as_ref(), "args" | "__ignoreNulls")
                })
                .map(|(k, &v)| (k.clone(), v))
                .collect();
            entries.reverse();
            self.states[id].drv_builds().pending_env = entries;
            self.drv_next_env(id)?;
        }
        Ok(())
    }

    fn drv_next_structured_filter(&mut self, id: usize) {
        if let Some((k, v)) = self.states[id].drv_builds().pending_env.pop() {
            self.states[id].drv_builds().pending_key = Some(k);
            self.states[id].drv_builds().phase = DrvPhase::StructuredFilterCheck;
            self.stack.push(v);
            self.work.push(Task::DrvStrictStep(id));
        } else {
            let filtered = std::mem::take(&mut self.states[id].drv_builds().structured_filtered);
            let set_id = self.alloc_set(filtered);
            self.states[id].drv_builds().phase = DrvPhase::GotStructuredJson;
            self.start_json_render(Value::Set(set_id), Task::DrvStrictStep(id));
        }
    }

    fn drv_next_env(&mut self, id: usize) -> Result<()> {
        if let Some((k, v)) = self.states[id].drv_builds().pending_env.pop() {
            let ignore_nulls = self.states[id].drv_builds().ignore_nulls;
            self.states[id].drv_builds().pending_key = Some(k);
            self.stack.push(v);
            if ignore_nulls {
                self.states[id].drv_builds().phase = DrvPhase::EnvCheckNull;
                self.work.push(Task::DrvStrictStep(id));
            } else {
                self.states[id].drv_builds().phase = DrvPhase::EnvGotValue;
                self.work.push(Task::DrvStrictStep(id));
                self.work.push(Task::Coerce(CoerceMode::DERIVATION));
            }
        } else {
            self.drv_finalize(id)?;
        }
        Ok(())
    }

    fn load_drv(
        shared: &super::SharedState<'_>,
        path: &StorePath,
    ) -> std::result::Result<Derivation, String> {
        if let Some(drv) = shared
            .heap
            .derivations
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(path)
        {
            return Ok(drv.clone());
        }
        let bytes = std::fs::read(shared.physical_store_dir.join(path.base_name()))
            .map_err(|e| format!("cannot read derivation '{}': {e}", path.as_str()))?;
        Derivation::parse_in(&shared.store_dir, &bytes)
    }

    fn drv_finalize(&mut self, id: usize) -> Result<()> {
        let super::BuiltinFrame::DrvBuild(build) = &self.states[id] else {
            unreachable!()
        };
        let mut drv = Derivation {
            outputs: BTreeMap::new(),
            input_drvs: BTreeMap::new(),
            input_srcs: BTreeSet::new(),
            platform: build.system.as_bytes().to_vec(),
            builder: build.builder.as_bytes().to_vec(),
            args: build.args.iter().map(|a| a.as_bytes().to_vec()).collect(),
            env: build.env.clone(),
        };

        // Resolve string contexts into input_drvs and input_srcs.
        for elem in build.context.iter() {
            match elem {
                ContextElement::Plain(path) => {
                    drv.input_srcs.insert(path.clone());
                }
                ContextElement::Built { drv_path, output } => {
                    drv.input_drvs
                        .entry(drv_path.clone())
                        .and_modify(|inp| {
                            inp.outputs.insert(output.clone());
                        })
                        .or_insert_with(|| Input::single(output.clone()));
                }
                ContextElement::DrvDeep(root_drv) => {
                    let mut visited = BTreeSet::new();
                    let mut stack = vec![root_drv.clone()];
                    while let Some(p) = stack.pop() {
                        if !visited.insert(p.clone()) {
                            continue;
                        }
                        let sub = Self::load_drv(self.shared, &p)?;
                        drv.input_srcs.insert(p.clone());
                        drv.input_srcs.extend(sub.input_srcs.iter().cloned());
                        drv.input_drvs
                            .entry(p)
                            .or_default()
                            .outputs
                            .extend(sub.outputs.keys().cloned());
                        for dep in sub.input_drvs.keys() {
                            if !visited.contains(dep) {
                                stack.push(dep.clone());
                            }
                        }
                    }
                }
            }
        }

        let name = build.name.clone();
        let outputs_order = build.outputs.clone();

        let mut output_paths: Vec<(String, StorePath)> = Vec::with_capacity(outputs_order.len());
        if let Some(ref output_hash_str) = build.output_hash {
            if outputs_order.len() != 1 || outputs_order[0] != "out" {
                return Err(
                    "multiple outputs are not supported in fixed-output derivations".into(),
                );
            }
            let mode_str = build.output_hash_mode.as_deref().unwrap_or("flat");
            let (ingestion, aterm_method) = match mode_str {
                "flat" => (FileIngestionMethod::Flat, ContentIngestionMethod::Flat),
                "recursive" => (FileIngestionMethod::Recursive, ContentIngestionMethod::Nar),
                other => return Err(format!("invalid outputHashMode '{other}'").into()),
            };
            let algo_hint = match build.output_hash_algo.as_deref() {
                Some(a) => Some(HashAlgorithm::parse(a)?),
                None => None,
            };
            let hash = Hash::parse_nix(algo_hint, output_hash_str)?;
            let out_path = make_fixed_output_path(&self.shared.store_dir, &name, ingestion, &hash)
                .map_err(|e| format!("invalid derivation name '{name}': {e}"))?;
            drv.outputs.insert(
                "out".into(),
                DrvOutput::fixed(
                    out_path.clone(),
                    ContentAlgorithm::new(aterm_method, hash.algorithm_kind()),
                    hash.as_bytes(),
                ),
            );
            drv.env
                .insert(b"out".to_vec(), out_path.as_str().as_bytes().to_vec());
            output_paths.push(("out".into(), out_path));
        } else {
            for o in &outputs_order {
                drv.outputs.insert(o.clone(), DrvOutput::Deferred);
                drv.env.insert(o.as_bytes().to_vec(), Vec::new());
            }
            let modulo = drv.hash_modulo_with_cache(true, &mut self.drv_hashes, |p| {
                Self::load_drv(self.shared, p)
            })?;
            let HashModulo::Regular(hash) = modulo else {
                return Err("cannot compute output paths for deferred derivation".into());
            };
            for o in &outputs_order {
                let out_name = if o == "out" {
                    name.clone()
                } else {
                    format!("{name}-{o}")
                };
                let out_path =
                    make_store_path(&self.shared.store_dir, &format!("output:{o}"), &hash, &out_name)
                        .map_err(|e| format!("invalid derivation output path '{out_name}': {e}"))?;
                drv.outputs
                    .insert(o.clone(), DrvOutput::InputAddressed(out_path.clone()));
                drv.env
                    .insert(o.as_bytes().to_vec(), out_path.as_str().as_bytes().to_vec());
                output_paths.push((o.clone(), out_path));
            }
        }

        let aterm = drv.serialize();
        let refs: Vec<StorePath> = drv
            .input_srcs
            .iter()
            .chain(drv.input_drvs.keys())
            .cloned()
            .collect();
        let drv_path = make_text_path(&self.shared.store_dir, &format!("{name}.drv"), &aterm, &refs)
            .map_err(|e| format!("invalid derivation name '{name}': {e}"))?;

        self.shared
            .heap
            .derivations
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(drv_path.clone(), drv);

        let mut result = AttrBuilder::new();
        let drv_path_str = self.alloc_string(NixString::with_context(
            drv_path.as_str(),
            StringContext::from_single(ContextElement::DrvDeep(drv_path.clone())),
        ));
        result.insert("drvPath".into(), Value::String(drv_path_str));
        for (out_name, out_path) in output_paths {
            let out_str = self.alloc_string(NixString::with_context(
                out_path.as_str(),
                StringContext::from_single(ContextElement::Built {
                    drv_path: drv_path.clone(),
                    output: out_name.clone(),
                }),
            ));
            result.insert(out_name.into(), Value::String(out_str));
        }
        self.push_set(result);
        Ok(())
    }

    pub(super) fn start_derivation_wrapper(&mut self, drv_attrs: ArenaId) -> Result<()> {
        if let Some(&outputs_val) = self.set_attrs(drv_attrs).get("outputs") {
            let id = self.states.len();
            self.states
                .push(super::BuiltinFrame::DrvWrapperState(DrvWrapperState {
                    drv_attrs,
                    list: None,
                    outputs: Vec::new(),
                }));
            self.end_builtin_after_tasks(id);
            self.stack.push(outputs_val);
            self.work.push(Task::DrvWrapperOutputs(id));
        } else {
            self.finish_derivation_wrapper(drv_attrs, vec!["out".into()])?;
        }
        Ok(())
    }

    pub(super) fn drv_wrapper_outputs(&mut self, id: usize) -> Result<()> {
        if !self.ready(self.stack.len() - 1, Task::DrvWrapperOutputs(id))? {
            return Ok(());
        }
        let val = self.pop();
        if self.states[id].drv_wrappers().list.is_none() {
            let Kind::List(list_id) = val.kind(&self.shared.heap) else {
                return Err("attribute 'outputs' must be a list".into());
            };
            self.states[id].drv_wrappers().list = Some((list_id, 0));
        } else {
            let out = self.string_no_context(val)?.to_string();
            self.states[id].drv_wrappers().outputs.push(out);
        }
        let (list_id, idx) = self.states[id]
            .drv_wrappers()
            .list
            .ok_or("missing output list")?;
        if idx < self.list_items(list_id).len() {
            let item = self.list_items(list_id)[idx];
            self.states[id].drv_wrappers().list = Some((list_id, idx + 1));
            self.stack.push(item);
            self.work.push(Task::DrvWrapperOutputs(id));
        } else {
            let drv_attrs = self.states[id].drv_wrappers().drv_attrs;
            let outputs = std::mem::take(&mut self.states[id].drv_wrappers().outputs);
            self.finish_derivation_wrapper(drv_attrs, outputs)?;
        }
        Ok(())
    }

    fn finish_derivation_wrapper(
        &mut self,
        drv_attrs: ArenaId,
        outputs: Vec<String>,
    ) -> Result<()> {
        if outputs.is_empty() {
            return Err("derivation outputs list cannot be empty".into());
        }
        let strict_thunk = self.thunk(ThunkExpr::Apply(
            Value::Builtin(Builtin::DerivationStrict),
            Value::Set(drv_attrs),
        ));
        let drv_path_key = self.alloc_string(NixString::plain("drvPath"));
        let drv_path_thunk = self.thunk(ThunkExpr::Select(strict_thunk, drv_path_key));
        let type_str = self.alloc_string(NixString::plain("derivation"));

        let set_ids =
            self.shared
                .heap
                .sets
                .push_n_cyclic(self.worker_id, outputs.len(), |set_ids| {
                    let all_values: Vec<Value> =
                        set_ids.iter().map(|&sid| Value::Set(sid)).collect();
                    let all_list = Value::List(self.alloc_list(all_values));

                    let mut common = self.set_attrs(drv_attrs).to_builder();
                    // Match Nix's `listToAttrs outputsList`: first occurrence wins if duplicate.
                    let mut seen = BTreeSet::new();
                    for (out_name, &sid) in outputs.iter().zip(set_ids) {
                        if seen.insert(out_name.as_str()) {
                            common.insert(out_name.clone().into(), Value::Set(sid));
                        }
                    }
                    common.insert("all".into(), all_list);
                    common.insert("drvAttrs".into(), Value::Set(drv_attrs));

                    outputs
                        .iter()
                        .map(|out_name| {
                            let mut set = common.clone();
                            let out_key = self.alloc_string(NixString::plain(out_name.as_str()));
                            let out_path_thunk =
                                self.thunk(ThunkExpr::Select(strict_thunk, out_key));
                            set.insert("outPath".into(), out_path_thunk);
                            set.insert("drvPath".into(), drv_path_thunk);
                            set.insert("type".into(), Value::String(type_str));
                            set.insert("outputName".into(), Value::String(out_key));
                            self.shared.heap.freeze(self.worker_id, set)
                        })
                        .collect()
                });
        self.stack.push(Value::Set(set_ids[0]));
        Ok(())
    }
}

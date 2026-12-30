use super::Kind;
use super::{
    context::{clean_path, path_to_store_string, NixString, StringContext},
    heap::ArenaId,
    pool::BatchKind,
    CoerceMode, RenderState, Result, Task, Value, WorkerVm,
};
use std::fmt::Write;
use std::path::PathBuf;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Output {
    Nix,
    Json,
    Raw,
}

impl WorkerVm<'_, '_> {
    pub(super) fn join(&mut self, count: usize, separator: &str) -> Result<()> {
        let start = self.stack.len() - count;
        let mut text = String::new();
        let mut context = StringContext::default();
        for (i, &part) in self.stack[start..].iter().enumerate() {
            if i != 0 {
                text.push_str(separator);
            }
            let s = self.nix_string(part)?;
            text.push_str(&s.text);
            context.extend_from(&s.context);
        }
        self.stack.truncate(start);
        self.push_nix_string(NixString::with_context(text, context));
        Ok(())
    }

    pub(super) fn join_with_sep(&mut self, count: usize, sep_id: ArenaId) -> Result<()> {
        let start = self.stack.len() - count;
        let mut text = String::new();
        let mut context = StringContext::default();
        let sep_text = self.string_entry(sep_id).text.clone();
        let sep_ctx = self.string_entry(sep_id).context.clone();
        for (i, &part) in self.stack[start..].iter().enumerate() {
            if i != 0 {
                text.push_str(&sep_text);
                context.extend_from(&sep_ctx);
            }
            let s = self.nix_string(part)?;
            text.push_str(&s.text);
            context.extend_from(&s.context);
        }
        self.stack.truncate(start);
        self.push_nix_string(NixString::with_context(text, context));
        Ok(())
    }

    pub(super) fn join_path(&mut self, count: usize, program_id: u32) -> Result<()> {
        let start = self.stack.len() - count;
        let mut raw = String::new();
        for &part in &self.stack[start..] {
            match part.kind(&self.shared.heap) {
                Kind::String(id) => {
                    let s = self.string_entry(id);
                    if !s.context.is_empty() {
                        return Err("path cannot refer to a store path context".into());
                    }
                    raw.push_str(&s.text);
                }
                Kind::Path(id) => {
                    raw.push_str(&self.path_entry(id).to_string_lossy());
                }
                _ => return Err("cannot coerce value to a path part".into()),
            }
        }
        self.stack.truncate(start);
        let base_dir = self.module(program_id).base_dir.clone();
        let path = super::context::normalize_path(&base_dir, &raw)?;
        self.push_path(path);
        Ok(())
    }

    pub(super) fn coerce(&mut self, mode: CoerceMode) -> Result<()> {
        let value = self.pop();
        if let Kind::List(id) | Kind::Set(id) = value.kind(&self.shared.heap) {
            let set = matches!(value.kind(&self.shared.heap), Kind::Set(_));
            if !self.coercing.insert((set, id)) {
                return Err("infinite recursion coercing a string".into());
            }
            self.work.push(Task::EndCoerce(set, id));
        }
        match value.kind(&self.shared.heap) {
            Kind::String(_) => self.stack.push(value),
            Kind::Path(id) => {
                if mode.copy_to_store {
                    let resolved = self.resolve_source_path(self.path_entry(id))?;
                    let (ns, is_git) = match self.flake_root_to_store_string(&resolved)? {
                        Some(pair) => pair,
                        None => (path_to_store_string(&self.shared.store_dir, &resolved)?, false),
                    };
                    if let Some(super::context::ContextElement::Plain(sp)) = ns.context.iter().next() {
                        self.shared
                            .heap
                            .copied_paths
                            .write()
                            .unwrap_or_else(std::sync::PoisonError::into_inner)
                            .entry(sp.clone())
                            .or_insert(resolved);
                        if is_git {
                            self.shared
                                .heap
                                .git_filtered_paths
                                .write()
                                .unwrap_or_else(std::sync::PoisonError::into_inner)
                                .insert(sp.clone());
                        }
                    }
                    self.push_nix_string(ns);
                } else {
                    let text = self.logical_path(self.path_entry(id))?.to_string_lossy().into_owned();
                    self.push_string(text);
                }
            }
            Kind::Int(i) if mode.coerce_more => self.push_string(i.to_string()),
            Kind::Float(f) if mode.coerce_more => self.push_string(format!("{f:.6}")),
            Kind::Bool(true) if mode.coerce_more => self.push_static("1"),
            Kind::Bool(false) | Kind::Null if mode.coerce_more => {
                self.push_static("")
            }
            Kind::List(id) if mode.coerce_more => {
                let items = self.list_items(id).to_vec();
                self.pre_force_parallel_values(&items, 16, BatchKind::Whnf);
                self.work.push(Task::Join(items.len(), " "));
                self.work
                    .extend(items.into_iter().rev().map(|v| Task::Stringify(v, mode)));
            }
            Kind::Set(id) => {
                self.work.push(Task::Coerce(mode));
                let attrs = self.set_attrs(id);
                if let Some(&function) = attrs.get("__toString") {
                    self.stack.extend([function, value]);
                    self.work.push(Task::Call);
                } else {
                    self.stack.push(
                        *attrs
                            .get("outPath")
                            .ok_or("cannot coerce a set to a string")?,
                    );
                }
            }
            _ => return Err("cannot coerce value to a string".into()),
        }
        Ok(())
    }

    pub(super) fn coerce_path(&mut self) -> Result<()> {
        let value = self.pop();
        match value.kind(&self.shared.heap) {
            Kind::Path(_) | Kind::String(_) => self.stack.push(value),
            Kind::Set(id) => {
                self.work.push(Task::Coerce(CoerceMode::NO_COPY));
                let attrs = self.set_attrs(id);
                if let Some(&function) = attrs.get("__toString") {
                    self.stack.extend([function, value]);
                    self.work.push(Task::Call);
                } else {
                    self.stack.push(
                        *attrs
                            .get("outPath")
                            .ok_or("cannot coerce a set to a path")?,
                    );
                }
            }
            _ => return Err("expected a path or string".into()),
        }
        Ok(())
    }

    pub(super) fn value_to_fs_path(&self, value: Value) -> Result<PathBuf> {
        let path = self.value_to_path(value)?;
        self.resolve_source_path(&path)
    }

    pub(super) fn value_to_path(&self, value: Value) -> Result<PathBuf> {
        match value.kind(&self.shared.heap) {
            Kind::Path(id) => Ok(self.path_entry(id).clone()),
            Kind::String(id) => {
                let s = &self.string_entry(id).text;
                if s.contains('\0') {
                    return Err("path cannot contain NUL bytes".into());
                }
                if !s.starts_with('/') {
                    return Err(format!("string '{s}' doesn't represent an absolute path").into());
                }
                Ok(clean_path(std::path::Path::new(s.as_ref())))
            }
            _ => Err("expected a path or string".into()),
        }
    }

    pub(super) fn start_json_render(&mut self, value: Value, finish: Task) {
        self.renders.push(RenderState::new(Output::Json));
        self.work.push(finish);
        self.stack.push(value);
        self.work.push(Task::Render);
    }

    /// Pre-force unevaluated children of a Set or List across the thread pool
    /// before sequential rendering walks them in canonical deterministic order.
    fn pre_force_render_children(&mut self, values: &[Value], json: bool) {
        if self.shared.pool.num_workers() <= 1 || values.len() < 2 {
            return;
        }
        let mut to_eval = Vec::new();
        let mut has_drv_sets = false;
        for &v in values {
            match v.kind(&self.shared.heap) {
                Kind::Thunk(tid) => {
                    if self.shared.heap.thunks.get(tid).is_unevaluated() {
                        to_eval.push(v);
                    }
                }
                Kind::Set(sid) if json => {
                    let attrs = self.set_attrs(sid);
                    if !attrs.contains_key("__toString") {
                        if let Some(Kind::Thunk(out_tid)) = attrs.get("outPath").map(|v| v.kind(&self.shared.heap)) {
                            if self.shared.heap.thunks.get(out_tid).is_unevaluated() {
                                has_drv_sets = true;
                                to_eval.push(Value::Thunk(out_tid));
                            }
                        }
                    }
                }
                _ => {}
            }
        }
        let min_threshold = if has_drv_sets { 2 } else { 16 };
        if to_eval.len() >= min_threshold {
            self.shared.pool.submit_and_wait(
                self,
                to_eval,
                BatchKind::DeepRender { json, max_depth: 2 },
            );
        }
    }

    pub(super) fn render(&mut self) -> Result<()> {
        let frame = self
            .renders
            .len()
            .checked_sub(1)
            .ok_or("missing render frame")?;
        let json = self.renders[frame].output == Output::Json;
        let value = self.pop();
        match value.kind(&self.shared.heap) {
            Kind::Null => self.renders[frame].text.push_str("null"),
            Kind::Bool(b) => self.renders[frame]
                .text
                .push_str(if b { "true" } else { "false" }),
            Kind::Int(i) => {
                write!(self.renders[frame].text, "{i}").map_err(|_| "render formatting failed")?
            }
            Kind::Float(f) if json => {
                self.renders[frame].text.push_str(&json_float(f));
            }
            Kind::Float(f) => {
                self.renders[frame].text.push_str(&format_float(f));
            }
            Kind::String(i) => {
                let s = self.shared.heap.strings.get(i);
                let state = &mut self.renders[frame];
                quote(&mut state.text, &s.text, json);
                if json {
                    state.context.extend_from(&s.context);
                }
            }
            Kind::Path(i) => {
                if self.shared.flakes.is_some() {
                    let path = self.logical_path(self.path_entry(i))?;
                    let display = path.to_string_lossy();
                    let state = &mut self.renders[frame];
                    if json {
                        quote(&mut state.text, &display, true);
                    } else {
                        state.text.push_str(&display);
                    }
                } else if json {
                    let resolved = self.path_entry(i).clone();
                    let ns = path_to_store_string(&self.shared.store_dir, &resolved)?;
                    if let Some(super::context::ContextElement::Plain(sp)) = ns.context.iter().next() {
                        self.shared
                            .heap
                            .copied_paths
                            .write()
                            .unwrap_or_else(std::sync::PoisonError::into_inner)
                            .entry(sp.clone())
                            .or_insert(resolved);
                    }
                    let state = &mut self.renders[frame];
                    quote(&mut state.text, &ns.text, true);
                    state.context.extend_from(&ns.context);
                } else {
                    let display = self.shared.heap.paths.get(i).to_string_lossy();
                    self.renders[frame].text.push_str(&display);
                }
            }
            Kind::List(id) | Kind::Set(id) => {
                let set = matches!(value.kind(&self.shared.heap), Kind::Set(_));
                let is_empty_list = !set && self.list_items(id).is_empty();
                let state = &mut self.renders[frame];
                // The plain printer treats the outer list as a copy and
                // prints empty lists in full at every occurrence.
                let track = json || set || (!state.text.is_empty() && !is_empty_list);
                if track && !state.seen.insert((set, id)) {
                    if json {
                        return Err("infinite recursion while converting to JSON".into());
                    }
                    state.text.push_str("«repeated»");
                    return Ok(());
                }
                if json {
                    self.work.push(Task::Unmark(set, id));
                }
                if set {
                    let attrs = self.set_attrs(id);
                    if json && (attrs.contains_key("__toString") || attrs.contains_key("outPath"))
                    {
                        if attrs.contains_key("__toString") {
                            self.stack.push(value);
                            self.work.push(Task::Render);
                            self.work.push(Task::Coerce(CoerceMode::INTERPOLATE));
                        } else {
                            self.work
                                .push(Task::Print(*attrs.get("outPath").ok_or("missing outPath")?));
                        }
                        return Ok(());
                    }
                    let entries = attrs.lexical();
                    let values: Vec<Value> = entries.iter().map(|&&(_, v)| v).collect();
                    self.pre_force_render_children(&values, json);

                    self.work.push(Task::Emit("}"));
                    self.renders[frame]
                        .text
                        .push_str(if json { "{" } else { "{ " });
                    for (i, &(name, item)) in entries.into_iter().enumerate().rev() {
                        if !json {
                            self.work.push(Task::Emit("; "));
                        }
                        self.work.push(Task::Print(item));
                        let key_id = name.string();
                        self.work.push(Task::Key(key_id));
                        if json && i != 0 {
                            self.work.push(Task::Emit(","));
                        }
                    }
                } else {
                    let items = self.list_items(id).to_vec();
                    self.pre_force_render_children(&items, json);

                    self.work.push(Task::Emit("]"));
                    self.renders[frame]
                        .text
                        .push_str(if json { "[" } else { "[ " });
                    for (i, item) in items.into_iter().enumerate().rev() {
                        if !json {
                            self.work.push(Task::Emit(" "));
                        }
                        self.work.push(Task::Print(item));
                        if json && i != 0 {
                            self.work.push(Task::Emit(","));
                        }
                    }
                }
            }
            Kind::Closure(id) if !json => {
                let (closure, offset) = *self.shared.heap.closures.get(id);
                let module = self.module(closure.program);
                let (line, col) = module.position(offset);
                let name = module
                    .program()
                    .lambda_names
                    .get(&offset)
                    .map(|&s| module.program().string(s));
                let text = &mut self.renders[frame].text;
                text.push_str("«lambda");
                if let Some(name) = name {
                    text.push(' ');
                    text.push_str(name);
                }
                write!(text, " @ {}:{line}:{col}»", module.source_name)
                    .map_err(|_| "render formatting failed")?;
            }
            Kind::Builtin(b) if !json => write!(self.renders[frame].text, "«primop {}»", b.name())
                .map_err(|_| "render formatting failed")?,
            Kind::Partial(b, _) if !json => write!(
                self.renders[frame].text,
                "«partially applied primop {}»",
                b.name()
            )
            .map_err(|_| "render formatting failed")?,
            _ => return Err("cannot convert a function to JSON".into()),
        }
        Ok(())
    }

    pub(super) fn key(&mut self, id: ArenaId) {
        let name = &self.shared.heap.strings.get(id).text;
        let Some(state) = self.renders.last_mut() else {
            unreachable!("key outside render")
        };
        let json = state.output == Output::Json;
        if !json && identifier(name) {
            state.text.push_str(name);
        } else {
            quote(&mut state.text, name, json);
        }
        state.text.push_str(if json { ":" } else { " = " });
    }
}

fn identifier(name: &str) -> bool {
    let mut chars = name.chars();
    matches!(chars.next(), Some('a'..='z' | 'A'..='Z' | '_'))
        && chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '\''))
        && !matches!(
            name,
            "if" | "then" | "else" | "assert" | "with" | "let" | "in" | "rec" | "inherit"
        )
}

fn quote(out: &mut String, text: &str, json: bool) {
    if json {
        out.push_str(
            &serde_json::to_string(text)
                .unwrap_or_else(|_| unreachable!("UTF-8 string serializes as JSON")),
        );
    } else {
        out.push('"');
        let mut chars = text.chars().peekable();
        while let Some(c) = chars.next() {
            match c {
                '\n' => out.push_str("\\n"),
                '\r' => out.push_str("\\r"),
                '\t' => out.push_str("\\t"),
                '"' | '\\' => {
                    out.push('\\');
                    out.push(c);
                }
                '$' if chars.peek() == Some(&'{') => out.push_str("\\$"),
                _ => out.push(c),
            }
        }
        out.push('"');
    }
}

// Match the exponent thresholds and zero padding of Nix's JSON printer.
fn json_float(f: f64) -> String {
    if !f.is_finite() {
        return "null".into();
    }
    if f != 0.0 && !(1e-4..1e15).contains(&f.abs()) {
        let sci = format!("{f:e}");
        let Some((digits, exponent)) = sci.split_once('e') else {
            return sci;
        };
        let Ok(exp) = exponent.parse::<i32>() else {
            return sci;
        };
        format!("{digits}e{exp:+03}")
    } else {
        serde_json::Value::from(f).to_string()
    }
}

// Nix uses six significant digits for ordinary output.
fn format_float(f: f64) -> String {
    let sci = format!("{f:.5e}");
    let Some((mantissa, exponent)) = sci.split_once('e') else {
        return sci;
    };
    let Ok(exp) = exponent.parse::<i32>() else {
        return sci;
    };
    if !(-4..6).contains(&exp) {
        let digits = mantissa.trim_end_matches('0').trim_end_matches('.');
        format!("{digits}e{exp:+03}")
    } else {
        let s = format!("{f:.*}", (5 - exp) as usize);
        if s.contains('.') {
            s.trim_end_matches('0').trim_end_matches('.').into()
        } else {
            s
        }
    }
}

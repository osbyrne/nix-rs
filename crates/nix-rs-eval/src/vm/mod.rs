//! One evaluation owns all arenas. Edges between values, thunks and captured
//! cells are indices, so even cyclic environments have flat destruction.
mod call;
mod context;
mod derivation;
mod ops;
mod output;

use crate::bytecode::{Capture, Number, Op, Program, Symbol};
use call::{
    AppendContextState, Builtin, ConcatListsState, FilterState, ListToAttrsState, RemoveAttrsState,
};
use context::{NixString, StringContext};
use derivation::{DrvBuild, DrvWrapperState};
use nix_rs_core::{derivation::Derivation, StorePath};
pub use output::Output;
use std::collections::{BTreeMap, HashSet};
use std::path::PathBuf;
use std::sync::Arc;

type Result<T> = std::result::Result<T, String>;
const MAX_WORK: usize = 1_000_000;
type Attrs = BTreeMap<Arc<str>, Value>;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct CoerceMode {
    pub(super) coerce_more: bool,
    pub(super) copy_to_store: bool,
}

impl CoerceMode {
    pub(super) const INTERPOLATE: Self = Self {
        coerce_more: false,
        copy_to_store: true,
    };
    pub(super) const TO_STRING: Self = Self {
        coerce_more: true,
        copy_to_store: false,
    };
    pub(super) const DERIVATION: Self = Self {
        coerce_more: true,
        copy_to_store: true,
    };
    pub(super) const NO_COPY: Self = Self {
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
    String(usize),
    Path(usize),
    List(usize),
    Set(usize),
    Closure(usize),
    Thunk(usize),
    With(usize),
    Builtin(Builtin),
    Partial(Builtin, usize),
}

#[derive(Clone, Copy)]
struct Closure {
    chunk: usize,
    captures: usize,
}

enum Thunk {
    Suspended(Closure),
    Apply(Value, Value),
    Select(Value, usize),
    Evaluating,
    Ready(Value),
}

#[derive(Clone, Copy)]
struct Frame {
    closure: Closure,
    locals: usize,
    pc: usize,
}

struct RenderState {
    text: String,
    context: StringContext,
    output: Output,
    seen: HashSet<(bool, usize)>,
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
    Memoize(usize, usize),
    Lookup(Symbol, Value),
    SelectAttr(usize),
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
    JoinSep(usize, usize),
    JoinPath(usize),
    Compare,
    Print(Value),
    Render,
    FinishToJson,
    Key(usize),
    Emit(&'static str),
    Unmark(bool, usize),
    EndCoerce(bool, usize),
    FoldlStep { op: Value, list: usize, index: usize },
    FilterNext(usize),
    FilterCheck(usize),
    ListToAttrsElem(usize),
    ListToAttrsName(usize),
    ListToAttrsInsert(usize, Value),
    ConcatListsStep(usize),
    RemoveAttrsStep(usize),
    AppendContextStep(usize),
    DrvStrictStep(usize),
    DrvWrapperOutputs(usize),
}

struct Vm<'a> {
    program: &'a Program,
    base_dir: PathBuf,
    stack: Vec<Value>,
    work: Vec<Task>,
    cells: Vec<Option<Value>>,
    captures: Vec<usize>,
    closures: Vec<(Closure, u32)>,
    thunks: Vec<Thunk>,
    partials: Vec<Vec<Value>>,
    namespaces: Vec<(Value, Value)>,
    strings: Vec<NixString>,
    paths: Vec<PathBuf>,
    lists: Vec<Vec<Value>>,
    sets: Vec<Attrs>,
    globals: Attrs,
    renders: Vec<RenderState>,
    coercing: HashSet<(bool, usize)>,
    comparisons: Vec<ops::Comparison>,
    filters: Vec<FilterState>,
    list_to_attrs: Vec<ListToAttrsState>,
    concat_lists: Vec<ConcatListsState>,
    remove_attrs: Vec<RemoveAttrsState>,
    append_contexts: Vec<AppendContextState>,
    drv_builds: Vec<DrvBuild>,
    drv_wrappers: Vec<DrvWrapperState>,
    derivations: BTreeMap<StorePath, Derivation>,
    offset: u32,
}

/// Execute a program produced by [crate::compile]. Returns the rendered
/// value without a trailing newline. All runtime storage is freed on return.
pub fn evaluate(program: &Program, output: Output) -> Result<String> {
    let base_dir = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("/"));
    let mut vm = Vm {
        program,
        base_dir,
        stack: vec![],
        work: vec![match output {
            Output::Raw => Task::Coerce(CoerceMode::INTERPOLATE),
            _ => Task::Render,
        }],
        cells: vec![],
        captures: vec![],
        closures: vec![],
        thunks: vec![],
        partials: vec![],
        namespaces: vec![],
        strings: program
            .strings
            .iter()
            .cloned()
            .map(NixString::plain)
            .collect(),
        paths: vec![],
        lists: vec![],
        sets: vec![],
        globals: Attrs::new(),
        renders: vec![RenderState::new(output)],
        coercing: HashSet::new(),
        comparisons: vec![],
        filters: vec![],
        list_to_attrs: vec![],
        concat_lists: vec![],
        remove_attrs: vec![],
        append_contexts: vec![],
        drv_builds: vec![],
        drv_wrappers: vec![],
        derivations: BTreeMap::new(),
        offset: 0,
    };
    vm.install_builtins();
    vm.enter(Closure {
        chunk: 0,
        captures: 0,
    });
    while let Some(task) = vm.work.pop() {
        if vm.work.len() > MAX_WORK {
            return Err("evaluation stack limit exceeded".into());
        }
        if let Err(message) = vm.step(task) {
            let (line, column) = vm.position(vm.offset);
            return Err(format!("«string»:{line}:{column}: {message}"));
        }
    }
    if output == Output::Raw {
        return Ok(vm.nix_string(vm.stack[0])?.text.to_string());
    }
    Ok(vm.renders.pop().unwrap().text)
}

impl Vm<'_> {
    fn position(&self, offset: u32) -> (usize, u32) {
        let line = self.program.line(offset);
        (line, offset - self.program.line_starts[line - 1] + 1)
    }

    fn pop(&mut self) -> Value {
        self.stack.pop().expect("compiler emitted stack underflow")
    }

    fn nix_string(&self, value: Value) -> Result<&NixString> {
        match value {
            Value::String(id) => Ok(&self.strings[id]),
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

    fn alloc_string(&mut self, s: NixString) -> usize {
        let id = self.strings.len();
        self.strings.push(s);
        id
    }

    fn push_nix_string(&mut self, s: NixString) {
        let id = self.alloc_string(s);
        self.stack.push(Value::String(id));
    }

    fn push_string(&mut self, text: String) {
        self.push_nix_string(NixString::plain(text));
    }

    fn push_path(&mut self, path: PathBuf) {
        let id = self.paths.len();
        self.paths.push(path);
        self.stack.push(Value::Path(id));
    }

    fn push_list(&mut self, list: Vec<Value>) {
        self.stack.push(Value::List(self.lists.len()));
        self.lists.push(list);
    }

    fn push_set(&mut self, set: Attrs) {
        self.stack.push(Value::Set(self.sets.len()));
        self.sets.push(set);
    }

    fn thunk(&mut self, thunk: Thunk) -> Value {
        let id = self.thunks.len();
        self.thunks.push(thunk);
        Value::Thunk(id)
    }

    fn enter(&mut self, closure: Closure) -> usize {
        let locals = self.cells.len();
        let count = self.program.chunks[closure.chunk].locals as usize;
        self.cells.resize(locals + count, None);
        self.work.push(Task::Run(Frame {
            closure,
            locals,
            pc: 0,
        }));
        locals
    }

    // Suspend the consumer if needed. The thunk's result goes above all
    // existing operands, even when the requested slot isn't the top one.
    fn ready(&mut self, slot: usize, resume: Task) -> Result<bool> {
        let Value::Thunk(id) = self.stack[slot] else {
            return Ok(true);
        };
        match self.thunks[id] {
            Thunk::Ready(value) => {
                self.stack[slot] = value;
                return Ok(true);
            }
            Thunk::Evaluating => return Err("infinite recursion encountered".into()),
            _ => {}
        }
        self.work.push(resume);
        self.work.push(Task::Memoize(id, slot));
        match std::mem::replace(&mut self.thunks[id], Thunk::Evaluating) {
            Thunk::Suspended(closure) => {
                self.enter(closure);
            }
            Thunk::Apply(f, arg) => {
                self.stack.extend([f, arg]);
                self.work.push(Task::Call);
            }
            Thunk::Select(target, key) => {
                self.stack.push(target);
                self.work.push(Task::SelectAttr(key));
            }
            _ => unreachable!(),
        }
        Ok(false)
    }

    fn step(&mut self, task: Task) -> Result<()> {
        match task {
            Task::Run(frame) => return self.run(frame),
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
                self.thunks[id] = Thunk::Ready(result);
                self.stack[slot] = result;
            }
            Task::SelectAttr(key) => {
                let set = self.pop().set()?;
                let name = self.strings[key].text.clone();
                let value = *self.sets[set]
                    .get(&name)
                    .ok_or_else(|| format!("attribute '{name}' missing"))?;
                self.stack.push(value);
            }
            Task::Lookup(name, parent) => {
                let set = self.pop().set()?;
                if let Some(value) = self.sets[set].get(self.program.string(name)) {
                    self.stack.push(*value);
                } else {
                    self.lookup(name, parent)?;
                }
            }
            Task::Overrides => {
                let overlay = self.pop().set()?;
                let set = self.stack.last().unwrap().set()?;
                let extra = self.sets[overlay].clone();
                self.sets[set].extend(extra);
            }
            Task::Coerce(mode) => return self.coerce(mode),
            Task::CoercePath => return self.coerce_path(),
            Task::Render => return self.render(),
        }
        Ok(())
    }

    fn lookup(&mut self, name: Symbol, chain: Value) -> Result<()> {
        let key = self.program.string(name);
        if let Some(value) = self.globals.get(key) {
            self.stack.push(*value);
        } else if let Value::With(id) = chain {
            let (scope, parent) = self.namespaces[id];
            self.stack.push(scope);
            self.work.push(Task::Lookup(name, parent));
        } else {
            return Err(format!("undefined variable '{key}'"));
        }
        Ok(())
    }

    fn run(&mut self, mut frame: Frame) -> Result<()> {
        let chunk = &self.program.chunks[frame.closure.chunk];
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
        let local = |i: u32| frame.locals + i as usize;
        let capture = |i: u32| self.captures[frame.closure.captures + i as usize];
        match op {
            Return => return Ok(()),
            Number(id) => self.stack.push(self.program.numbers[id as usize].into()),
            Text(s) => self.stack.push(Value::String(s.0 as usize)),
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
                self.stack
                    .push(self.cells[slot].ok_or("uninitialized variable")?);
            }
            Init(i) | InitDefault(i) => {
                let value = self.pop();
                if matches!(op, Init(_)) || self.cells[local(i)].is_none() {
                    self.cells[local(i)] = Some(value);
                }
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
                self.stack.push(Value::With(self.namespaces.len()));
                self.namespaces.push((scope, parent));
            }
            Thunk(id) | Closure(id) => {
                let closure = self::Closure {
                    chunk: id as usize,
                    captures: self.captures.len(),
                };
                for source in &self.program.chunks[closure.chunk].captures {
                    let slot = match *source {
                        Capture::Local(i) => local(i),
                        Capture::Upvalue(i) => self.captures[frame.closure.captures + i as usize],
                    };
                    self.captures.push(slot);
                }
                let value = if matches!(op, Thunk(_)) {
                    self.thunk(self::Thunk::Suspended(closure))
                } else {
                    self.closures.push((closure, self.offset));
                    Value::Closure(self.closures.len() - 1)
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
                    Insert(s) => Value::String(s.0 as usize),
                    _ => self.pop(),
                };
                if key != Value::Null {
                    let name: Arc<str> = self.string_no_context(key)?.into();
                    let set = self.stack.last().unwrap().set()?;
                    if self.sets[set].insert(name.clone(), value).is_some() {
                        return Err(format!("attribute '{name}' already defined"));
                    }
                }
            }
            ApplyOverrides => {
                let set = self.stack[n - 1].set()?;
                self.stack.push(self.sets[set]["__overrides"]);
                self.work.push(Task::Run(frame));
                self.work.push(Task::Overrides);
                return Ok(());
            }
            Select | TrySelect(_) | HasAttr => {
                let key = self.pop();
                let base = self.pop();
                let name = self.string_no_context(key)?.to_string();
                let found = match base {
                    Value::Set(id) => self.sets[id].get(name.as_str()),
                    _ => None,
                };
                match (op, found) {
                    (HasAttr, _) => self.stack.push(Value::Bool(found.is_some())),
                    (_, Some(&value)) => self.stack.push(value),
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

    fn set(self) -> Result<usize> {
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
mod tests;

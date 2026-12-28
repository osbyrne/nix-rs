//! One evaluation owns all arenas. Edges between values, thunks and captured
//! cells are indices, so even cyclic environments have flat destruction.
mod call;
mod ops;
mod output;

use crate::bytecode::{Capture, Number, Op, Program, Symbol};
use call::Builtin;
pub use output::Output;
use std::collections::{BTreeMap, HashSet};
use std::sync::Arc;

type Result<T> = std::result::Result<T, String>;
const MAX_WORK: usize = 1_000_000;
type Attrs = BTreeMap<Arc<str>, Value>;

#[derive(Clone, Copy, Debug, PartialEq)]
enum Value {
    Null,
    Bool(bool),
    Int(i64),
    Float(f64),
    String(usize),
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
    Evaluating,
    Ready(Value),
}

#[derive(Clone, Copy)]
struct Frame {
    closure: Closure,
    locals: usize,
    pc: usize,
}

// Each continuation consumes its inputs from the operand stack. In
// particular, forcing, calling and printing never re-enter the interpreter.
#[derive(Clone, Copy)]
enum Task {
    Run(Frame),
    Memoize(usize, usize),
    Lookup(Symbol, Value),
    Overrides,
    Call,
    Apply(Value),
    Builtin(Builtin),
    Coerce(bool),
    Stringify(Value),
    Throw,
    Join(usize, &'static str),
    Compare,
    Print(Value),
    Render,
    Key(usize),
    Emit(&'static str),
    Unmark(bool, usize),
    EndCoerce(bool, usize),
}

struct Vm<'a> {
    program: &'a Program,
    stack: Vec<Value>,
    work: Vec<Task>,
    cells: Vec<Option<Value>>,
    captures: Vec<usize>,
    closures: Vec<(Closure, u32)>,
    thunks: Vec<Thunk>,
    namespaces: Vec<(Value, Value)>,
    strings: Vec<Arc<str>>,
    lists: Vec<Vec<Value>>,
    sets: Vec<Attrs>,
    globals: Attrs,
    output: Output,
    text: String,
    seen: HashSet<(bool, usize)>,
    coercing: HashSet<(bool, usize)>,
    comparisons: Vec<ops::Comparison>,
    offset: u32,
}

/// Execute a program produced by [crate::compile]. Returns the rendered
/// value without a trailing newline. All runtime storage is freed on return.
pub fn evaluate(program: &Program, output: Output) -> Result<String> {
    let mut vm = Vm {
        program,
        stack: vec![],
        work: vec![match output {
            Output::Raw => Task::Coerce(false),
            _ => Task::Render,
        }],
        cells: vec![],
        captures: vec![],
        closures: vec![],
        thunks: vec![],
        namespaces: vec![],
        strings: program.strings.clone(),
        lists: vec![],
        sets: vec![],
        globals: Attrs::new(),
        output,
        text: String::new(),
        seen: HashSet::new(),
        coercing: HashSet::new(),
        comparisons: vec![],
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
        return Ok(vm.string(vm.stack[0])?.to_string());
    }
    Ok(vm.text)
}

impl Vm<'_> {
    fn position(&self, offset: u32) -> (usize, u32) {
        let line = self.program.line(offset);
        (line, offset - self.program.line_starts[line - 1] + 1)
    }

    fn pop(&mut self) -> Value {
        self.stack.pop().expect("compiler emitted stack underflow")
    }

    fn string(&self, value: Value) -> Result<&Arc<str>> {
        match value {
            Value::String(id) => Ok(&self.strings[id]),
            _ => Err("expected a string".into()),
        }
    }

    fn push_string(&mut self, text: String) {
        self.stack.push(Value::String(self.strings.len()));
        self.strings.push(text.into());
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
            Task::Stringify(value) => {
                self.stack.push(value);
                self.work.push(Task::Coerce(true));
            }
            Task::Throw => {
                let message = self.pop();
                return Err(self.string(message)?.to_string());
            }
            Task::Print(value) => {
                self.stack.push(value);
                self.work.push(Task::Render);
            }
            Task::Emit(text) => self.text.push_str(text),
            Task::Unmark(set, id) => {
                self.seen.remove(&(set, id));
            }
            Task::EndCoerce(set, id) => {
                self.coercing.remove(&(set, id));
            }
            Task::Key(name) => self.key(name),
            _ if !self.ready(self.stack.len() - 1, task)? => {}
            Task::Memoize(id, slot) => {
                // Force through chains of aliases before clearing a blackhole.
                let result = self.pop();
                self.thunks[id] = Thunk::Ready(result);
                self.stack[slot] = result;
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
            Task::Coerce(more) => return self.coerce(more),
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
            SearchPath(_) | JoinPath(_) | ToPathPart => {
                return Err("path evaluation requires store support".into())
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
                    let name = self.string(key)?.clone();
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
                let name = self.string(key)?;
                let found = match base {
                    Value::Set(id) => self.sets[id].get(name),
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
                self.work.push(Task::Coerce(false));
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

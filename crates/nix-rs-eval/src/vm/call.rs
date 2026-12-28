use super::{Attrs, Result, Task, Thunk, Value, Vm};
use crate::bytecode::ChunkKind;

#[derive(Clone, Copy, Debug, PartialEq)]
pub(super) enum Builtin {
    ToString,
    Map,
    GenList,
    Length,
    Head,
    Tail,
    ElemAt,
    Seq,
    Throw,
}

use Builtin::*;

const BUILTINS: &[(Builtin, &str)] = &[
    (ToString, "toString"),
    (Map, "map"),
    (GenList, "genList"),
    (Length, "length"),
    (Head, "head"),
    (Tail, "tail"),
    (ElemAt, "elemAt"),
    (Seq, "seq"),
    (Throw, "throw"),
];

impl Builtin {
    pub(super) fn name(self) -> &'static str {
        BUILTINS.iter().find(|(b, _)| *b == self).unwrap().1
    }
}

impl Vm<'_> {
    pub(super) fn install_builtins(&mut self) {
        let mut builtins = Attrs::from([
            ("true".into(), Value::Bool(true)),
            ("false".into(), Value::Bool(false)),
            ("null".into(), Value::Null),
        ]);
        self.globals = builtins.clone();
        for &(builtin, name) in BUILTINS {
            builtins.insert(name.into(), Value::Builtin(builtin));
            let global = match builtin {
                ToString | Map | Throw => name.to_owned(),
                _ => format!("__{name}"),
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
            Value::Builtin(b @ (Map | GenList | ElemAt | Seq)) => {
                let arg = self.pop();
                self.pop();
                self.stack.push(Value::Partial(b, self.cells.len()));
                self.cells.push(Some(arg));
            }
            Value::Builtin(b) => {
                if !self.ready(n - 1, Task::Call)? {
                    return Ok(());
                }
                let arg = self.pop();
                self.pop();
                match b {
                    ToString | Throw => {
                        self.stack.push(arg);
                        if b == Throw {
                            self.work.push(Task::Throw);
                        }
                        self.work.push(Task::Coerce(b == ToString));
                    }
                    Length | Head | Tail => {
                        let Value::List(id) = arg else {
                            return Err("expected a list".into());
                        };
                        let list = &self.lists[id];
                        match b {
                            Length => self.stack.push(Value::Int(list.len() as i64)),
                            Head => self.stack.push(*list.first().ok_or("head of empty list")?),
                            Tail => {
                                self.push_list(list.get(1..).ok_or("tail of empty list")?.to_vec())
                            }
                            _ => unreachable!(),
                        }
                    }
                    _ => unreachable!(),
                }
            }
            Value::Partial(b, cell) => {
                let first = self.cells[cell].unwrap();
                self.stack[n - 2] = first;
                self.work.push(Task::Builtin(b));
            }
            _ => return Err("expected a function".into()),
        }
        Ok(())
    }

    pub(super) fn builtin(&mut self, b: Builtin) -> Result<()> {
        let n = self.stack.len();
        if b != Seq && !self.ready(n - 1, Task::Builtin(b))? {
            return Ok(());
        }
        let empty_map =
            b == Map && matches!(self.stack[n-1], Value::List(i) if self.lists[i].is_empty());
        if !empty_map && !self.ready(n - 2, Task::Builtin(b))? {
            return Ok(());
        }
        let arg = self.pop();
        let first = self.pop();
        if matches!(b, Map | GenList) && !empty_map {
            match first {
                Value::Closure(_) | Value::Builtin(_) | Value::Partial(..) => {}
                Value::Set(id) if self.sets[id].contains_key("__functor") => {}
                _ => return Err("expected a function".into()),
            }
        }
        match (b, first, arg) {
            (Seq, _, value) => self.stack.push(value),
            (ElemAt, Value::List(id), Value::Int(i)) => {
                self.stack.push(
                    *self.lists[id]
                        .get(i as usize)
                        .ok_or("list index out of bounds")?,
                );
            }
            (Map, f, Value::List(id)) => {
                let mut items = Vec::with_capacity(self.lists[id].len());
                for i in 0..self.lists[id].len() {
                    let value = self.lists[id][i];
                    items.push(self.thunk(Thunk::Apply(f, value)));
                }
                self.push_list(items);
            }
            (GenList, f, Value::Int(count)) => {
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
            _ => return Err(format!("invalid arguments to builtins.{}", b.name())),
        }
        Ok(())
    }
}

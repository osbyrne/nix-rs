//! Merge static paths one level at a time. A group owns only the path
//! suffixes and explicit sets that contribute to *this* set. Its children
//! are expanded later, in their own thunk frames.

use super::{Body, Compiler, Local, Task};
use crate::{
    ast::{Attr, Binding, Expr, NodeId},
    bytecode::{Instr, Symbol},
    Span,
};

pub(crate) struct Group<'a> {
    recursive: bool,
    parts: Vec<Part<'a>>,
}

enum Part<'a> {
    Bindings(&'a [Binding]),
    Path(&'a [Attr], NodeId),
}

impl<'a> Group<'a> {
    pub(super) fn new(recursive: bool, bindings: &'a [Binding]) -> Self {
        Self {
            recursive,
            parts: vec![Part::Bindings(bindings)],
        }
    }
}

pub(super) enum Key {
    Static(Symbol),
    Dynamic(NodeId),
}

#[derive(Default)]
struct Fields<'a> {
    named: Vec<(Symbol, Span, Body<'a>)>,
    index: std::collections::HashMap<Symbol, usize>,
    dynamic: Vec<(NodeId, Span, Body<'a>)>,
}

impl<'a> Fields<'a> {
    fn add(&mut self, key: Key, span: Span, value: Body<'a>) {
        match key {
            Key::Dynamic(id) => self.dynamic.push((id, span, value)),
            Key::Static(name) => {
                // Linear search is cheaper for small sets. Index large ones
                // without changing declaration order or merge semantics.
                let existing = if self.named.len() < 24 {
                    self.named.iter().position(|x| x.0 == name)
                } else {
                    if self.index.is_empty() {
                        self.index
                            .extend(self.named.iter().enumerate().map(|(i, x)| (x.0, i)));
                    }
                    self.index.get(&name).copied()
                };
                if let Some(i) = existing {
                    let first = &mut self.named[i].2;
                    // Validation guarantees only sets can share a static key.
                    // The first definition determines the recursive flag.
                    let (Body::Set(first), Body::Set(next)) = (first, value) else {
                        unreachable!("conflicting static definitions")
                    };
                    first.parts.extend(next.parts);
                } else {
                    if !self.index.is_empty() {
                        self.index.insert(name, self.named.len());
                    }
                    self.named.push((name, span, value));
                }
            }
        }
    }
}

impl<'a> Compiler<'a> {
    pub(super) fn key(&mut self, attr: Attr) -> (Span, Key) {
        let (span, name) = self.ast.name(attr);
        let key = match name {
            Some(name) => Key::Static(self.symbol(&name)),
            None => match attr {
                Attr::Dynamic { value, .. } | Attr::Quoted(value) => Key::Dynamic(value),
                Attr::Ident(_) => unreachable!(),
            },
        };
        (span, key)
    }

    fn assign(&mut self, fields: &mut Fields<'a>, path: &'a [Attr], value: NodeId) {
        let (span, key) = self.key(path[0]);
        let body = if path.len() > 1 {
            Body::Set(Group {
                recursive: false,
                parts: vec![Part::Path(&path[1..], value)],
            })
        } else if let Expr::Set {
            recursive,
            bindings,
        } = self.ast[self.ast.ungroup(value)].expr
        {
            Body::Set(Group::new(recursive, &self.ast[bindings]))
        } else {
            Body::Expr(value)
        };
        fields.add(key, span, body);
    }

    fn collect(&mut self, parts: Vec<Part<'a>>) -> Fields<'a> {
        let ast = self.ast;
        let mut fields = Fields::default();
        for part in parts {
            let bindings = match part {
                Part::Path(path, value) => {
                    self.assign(&mut fields, path, value);
                    continue;
                }
                Part::Bindings(bindings) => bindings,
            };
            for &binding in bindings {
                match binding {
                    Binding::Assign { path, value } => self.assign(&mut fields, &ast[path], value),
                    Binding::Inherit { from, names } => {
                        // One shared lazy source, evaluated in the new scope.
                        let source = from.map(|id| {
                            let local = self.reserve_slot(false, false);
                            self.lazy(id);
                            self.later(Instr::Init(local.slot), ast[id].span);
                            local
                        });
                        for &attr in &ast[names] {
                            let (span, Key::Static(name)) = self.key(attr) else {
                                unreachable!("validated inherit")
                            };
                            // Plain inherit must bypass the new recursive scope.
                            let value = match source {
                                Some(local) => Body::Project(local, name),
                                None => Body::Inherit(
                                    name,
                                    self.names.get(name.0 as usize).copied().flatten(),
                                ),
                            };
                            fields.add(Key::Static(name), span, value);
                        }
                    }
                }
            }
        }
        fields
    }

    pub(super) fn group(&mut self, group: Group<'a>, body: Option<NodeId>, span: Span) {
        let mark = self.declarations.len();
        let fields = self.collect(group.parts);
        if body.is_none() {
            self.later(Instr::NewSet(), span);
        }
        let overrides = group.recursive
            && body.is_none()
            && fields
                .named
                .iter()
                .any(|(name, _, _)| self.program.string(*name) == "__overrides");
        let mut locals: Vec<Option<Local>> = Vec::with_capacity(fields.named.len());
        // Reserve all static cells before compiling *any* RHS. The queued
        // thunks can capture forward references without reading empty cells.
        for (name, _, _) in &fields.named {
            let local = group.recursive.then(|| {
                let local = self.reserve_slot(false, overrides);
                self.bind(*name, local);
                local
            });
            locals.push(local);
        }
        let mut refresh = Vec::new();
        for ((name, key_span, value), local) in fields.named.into_iter().zip(locals) {
            let value_span = match &value {
                Body::Expr(id) => {
                    // Nix prints the binding name on every curried parameter.
                    let mut lambda = self.ast.ungroup(*id);
                    while let Expr::Lambda { body, .. } = self.ast[lambda].expr {
                        self.program
                            .lambda_names
                            .insert(self.ast[lambda].span.start, name);
                        lambda = self.ast.ungroup(body);
                    }
                    self.ast[*id].span
                }
                _ => key_span,
            };
            self.work.push(Task::Lazy(value, value_span));
            if let Some(local) = local {
                if overrides {
                    refresh.push((name, local.slot, key_span));
                }
                self.later(Instr::Init(local.slot), key_span);
                if body.is_none() {
                    self.later(Instr::Local(local.slot), key_span);
                }
            }
            if body.is_none() {
                self.later(Instr::Insert(name), key_span);
            }
        }
        if overrides {
            self.later(Instr::ApplyOverrides(), span);
            // Keep the original cells so already-built closures see replacements.
            for (name, slot, key_span) in refresh {
                self.later(Instr::Dup(), key_span);
                self.later(Instr::SelectConst(name), key_span);
                self.later(Instr::Init(slot), key_span);
            }
        }
        // Dynamic keys see the initialized static cells but never introduce
        // names into lexical scope, including for later dynamic attributes.
        for (id, key_span, value) in fields.dynamic {
            self.work.push(Task::Expr(id));
            self.work.push(Task::Lazy(value, key_span));
            self.later(Instr::InsertDynamic(), key_span);
        }
        if let Some(body) = body {
            self.work.push(Task::Expr(body));
        } else {
            self.later(Instr::FinishSet(), span);
        }
        self.work.push(Task::LeaveScope(mark));
    }
}

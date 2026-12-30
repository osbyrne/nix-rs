//! Static binding checks, without rewriting the original dotted paths.

use crate::{ast::*, Fragment, Span, SyntaxError};
use rustc_hash::FxHashMap;
use std::borrow::Cow;

impl<'s> Ast<'s> {
    pub(crate) fn ungroup(&self, mut id: NodeId) -> NodeId {
        while let Expr::Group(inner) = self[id].expr {
            id = inner;
        }
        id
    }

    pub(crate) fn name(&self, attr: Attr) -> (Span, Option<Cow<'s, str>>) {
        let (span, value) = match attr {
            Attr::Ident(span) => return (span, Some(Cow::Borrowed(span.text(self.source)))),
            Attr::Quoted(id) => (self[id].span, id),
            // Dynamic keys are never folded, even for `${"literal"}`.
            Attr::Dynamic { span, .. } => return (span, None),
        };
        if !matches!(self[value].expr, Expr::String { .. }) {
            return (span, None);
        }
        let mut name = Cow::Borrowed("");
        let Some(parts) = self.fragments(value) else {
            return (span, None);
        };
        for part in parts {
            match part {
                Fragment::Interpolation(_) => return (span, None),
                Fragment::Text(s) if name.is_empty() => name = Cow::Borrowed(s),
                Fragment::Text(s) => name.to_mut().push_str(s),
            }
        }
        (span, Some(name))
    }

    pub(crate) fn validate_bindings(&self) -> Result<(), SyntaxError> {
        // Parents follow children in the arena. Walk outermost first so
        // `a.b = 1; a = { c = 2; };` shares one scope for b and c. Each
        // explicit set is visited once, even through parenthesized values.
        let mut visited = vec![false; self.nodes().len()];
        let mut scopes = Scopes::default();
        let mut stack = Vec::new();
        for (index, node) in self.nodes().iter().enumerate().rev() {
            let bindings = match node.expr {
                Expr::Set { bindings, .. } if !visited[index] => bindings,
                Expr::Let { bindings, .. } | Expr::LegacyLet(bindings) => bindings,
                _ => continue,
            };
            scopes.names.clear();
            stack.push((0, bindings, matches!(node.expr, Expr::Let { .. })));
            while let Some((scope, bindings, in_let)) = stack.pop() {
                for &binding in &self[bindings] {
                    match binding {
                        Binding::Inherit { names, .. } => {
                            for &attr in &self[names] {
                                let (span, name) = self.name(attr);
                                let name = name.ok_or_else(|| {
                                    SyntaxError::new(
                                        self.source,
                                        span,
                                        "dynamic attributes are not allowed in inherit",
                                    )
                                })?;
                                scopes.define(self.source, scope, name, span, Incoming::Leaf)?;
                            }
                        }
                        Binding::Assign { path, value, .. } => {
                            let value = self.ungroup(value);
                            let mut parent = scope;
                            let path = &self[path];
                            let last_index = path.len() - 1;
                            for (i, &attr) in path.iter().enumerate() {
                                let (span, name) = self.name(attr);
                                let Some(name) = name else {
                                    if in_let {
                                        return Err(SyntaxError::new(
                                            self.source,
                                            span,
                                            "dynamic attributes are not allowed in let",
                                        ));
                                    }
                                    // A dynamic key cannot collide until evaluation.
                                    break;
                                };
                                let last = i == last_index;
                                let incoming = if !last {
                                    Incoming::Namespace
                                } else if let Expr::Set { recursive, bindings } =
                                    self[value].expr
                                {
                                    Incoming::ExplicitSet(recursive, bindings)
                                } else {
                                    Incoming::Leaf
                                };
                                parent =
                                    scopes.define(self.source, parent, name, span, incoming)?;
                                if let Incoming::ExplicitSet(_, bindings) = incoming {
                                    visited[value.index()] = true;
                                    stack.push((parent, bindings, false));
                                }
                            }
                        }
                    }
                }
            }
        }
        Ok(())
    }
}

#[derive(Clone, Copy)]
enum Incoming {
    Namespace,
    ExplicitSet(bool, Slice<Binding>),
    Leaf,
}

#[derive(Clone, Copy)]
enum Kind {
    Namespace,
    ExplicitSet(bool),
    Leaf,
}

#[derive(Clone, Copy)]
struct AttrEntry {
    span: Span,
    scope: Option<usize>,
    kind: Kind,
}

#[derive(Default)]
struct Scopes<'s> {
    // Scope 0 is the root. Only sets may be extended by another definition.
    names: FxHashMap<(usize, Cow<'s, str>), AttrEntry>,
    next_scope: usize,
}

impl<'s> Scopes<'s> {
    fn define(
        &mut self,
        source: &str,
        parent: usize,
        name: Cow<'s, str>,
        span: Span,
        incoming: Incoming,
    ) -> Result<usize, SyntaxError> {
        use std::collections::hash_map::Entry;
        if self.next_scope == 0 {
            self.next_scope = 1;
        }
        match self.names.entry((parent, name)) {
            Entry::Vacant(slot) => {
                let (kind, scope) = match incoming {
                    Incoming::Namespace => {
                        let id = self.next_scope;
                        self.next_scope += 1;
                        (Kind::Namespace, Some(id))
                    }
                    Incoming::ExplicitSet(recursive, _) => {
                        let id = self.next_scope;
                        self.next_scope += 1;
                        (Kind::ExplicitSet(recursive), Some(id))
                    }
                    Incoming::Leaf => (Kind::Leaf, None),
                };
                slot.insert(AttrEntry { span, scope, kind });
                Ok(scope.unwrap_or(0))
            }
            Entry::Occupied(mut slot) => {
                let entry = *slot.get();
                let allowed = match (entry.kind, incoming) {
                    (Kind::Leaf, _) => false,
                    (Kind::ExplicitSet(true), _) => false,
                    (Kind::ExplicitSet(false), Incoming::Namespace) => true,
                    (Kind::ExplicitSet(false), _) => false,
                    (Kind::Namespace, Incoming::Namespace) => true,
                    (Kind::Namespace, Incoming::ExplicitSet(false, _)) => true,
                    (Kind::Namespace, Incoming::ExplicitSet(true, _)) => false,
                    (Kind::Namespace, Incoming::Leaf) => false,
                };
                if allowed {
                    if matches!(entry.kind, Kind::Namespace)
                        && matches!(incoming, Incoming::ExplicitSet(false, _))
                    {
                        slot.get_mut().kind = Kind::ExplicitSet(false);
                    }
                    entry.scope.ok_or_else(|| {
                        SyntaxError::new(source, span, "missing attribute namespace")
                    })
                } else {
                    let later = if span.start > entry.span.start {
                        span
                    } else {
                        entry.span
                    };
                    Err(SyntaxError::new(
                        source,
                        later,
                        format!("attribute `{}` already defined", slot.key().1),
                    ))
                }
            }
        }
    }
}

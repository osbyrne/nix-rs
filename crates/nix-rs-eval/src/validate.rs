//! Static binding checks, without rewriting the original dotted paths.

use crate::{ast::*, Fragment, Span, SyntaxError};
use std::{borrow::Cow, collections::HashMap};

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
            Attr::Dynamic { span, value } => (span, self.ungroup(value)),
        };
        if !matches!(self[value].expr, Expr::String { .. }) {
            return (span, None);
        }
        let mut name = Cow::Borrowed("");
        for part in self.fragments(value).unwrap() {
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
                                scopes.define(self.source, scope, name, span, false)?;
                            }
                        }
                        Binding::Assign { path, value, .. } => {
                            let value = self.ungroup(value);
                            let mut parent = scope;
                            let path = &self[path];
                            for (i, &attr) in path.iter().enumerate() {
                                let (span, name) = self.name(attr);
                                let Some(name) = name else {
                                    if i == 0 && in_let {
                                        return Err(SyntaxError::new(
                                            self.source,
                                            span,
                                            "dynamic attributes are not allowed in let",
                                        ));
                                    }
                                    // A dynamic key cannot collide until evaluation.
                                    break;
                                };
                                let last = i + 1 == path.len();
                                let set = matches!(self[value].expr, Expr::Set { .. });
                                parent =
                                    scopes.define(self.source, parent, name, span, !last || set)?;
                                if last {
                                    if let Expr::Set { bindings, .. } = self[value].expr {
                                        visited[value.index()] = true;
                                        stack.push((parent, bindings, false));
                                    }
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

#[derive(Default)]
struct Scopes<'s> {
    // Scope 0 is the root. Only sets may be extended by another definition.
    names: HashMap<(usize, Cow<'s, str>), (Span, Option<usize>)>,
}

impl<'s> Scopes<'s> {
    fn define(
        &mut self,
        source: &str,
        parent: usize,
        name: Cow<'s, str>,
        span: Span,
        set: bool,
    ) -> Result<usize, SyntaxError> {
        use std::collections::hash_map::Entry;
        let next = self.names.len() + 1;
        match self.names.entry((parent, name)) {
            Entry::Vacant(slot) => {
                slot.insert((span, set.then_some(next)));
                Ok(next)
            }
            Entry::Occupied(slot) => {
                let (previous, scope) = *slot.get();
                if let Some(scope) = scope.filter(|_| set) {
                    return Ok(scope);
                }
                let later = if span.start > previous.start {
                    span
                } else {
                    previous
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

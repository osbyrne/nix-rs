use super::{
    bindings::{Group, Key},
    Compiler, Task,
};
use crate::{
    ast::{Attr, BinaryOp, Expr, NodeId, Part, Slice},
    bytecode::{Instr, Number},
    Fragment, Span,
};

enum Selection {
    Required,
    Default(NodeId),
    Has,
}

impl Compiler<'_> {
    pub(super) fn expr(&mut self, id: NodeId) {
        let ast = self.ast;
        let span = ast[id].span;
        match ast[id].expr {
            Expr::Ident => {
                let name = self.symbol(&ast[span]);
                let local = self.names.get(name.0 as usize).copied().flatten();
                self.reference(name, local, span);
            }
            Expr::Integer(n) => self.number(Number::Integer(n), span),
            Expr::Float(n) => self.number(Number::Float(n), span),
            Expr::Uri => {
                let text = self.symbol(&ast[span]);
                self.emit(Instr::Text(text), span);
            }
            Expr::SearchPath => {
                let raw = &ast[span];
                let path = self.symbol(&raw[1..raw.len() - 1]);
                self.emit(Instr::SearchPath(path), span);
            }
            Expr::String { .. } => self.literal(id, false, span),
            Expr::Path(_) => self.literal(id, true, span),
            Expr::Group(inner) => self.work.push(Task::Expr(inner)),
            Expr::List(items) => {
                for &item in &ast[items] {
                    self.lazy(item);
                }
                let count = crate::limits::index32(ast[items].len());
                self.later(Instr::List(count), span);
            }
            Expr::Set {
                recursive,
                bindings,
            } => {
                self.group(Group::new(recursive, &ast[bindings]), None, span);
            }
            Expr::LegacyLet(bindings) => {
                self.group(Group::new(true, &ast[bindings]), None, span);
                let body = self.symbol("body");
                self.later(Instr::SelectConst(body), span);
            }
            Expr::Let { bindings, body } => {
                self.group(Group::new(true, &ast[bindings]), Some(body), span);
            }
            Expr::With { scope, body } => {
                if let Some(chain) = self.with {
                    self.load(chain, span);
                } else {
                    self.emit(Instr::EmptyWith(), span);
                }
                // The namespace itself sees only the enclosing chain.
                self.lazy(scope);
                self.later(Instr::ExtendWith(), ast[scope].span);
                self.work.push(Task::WithBody(body));
            }
            Expr::Assert { condition, body } => {
                self.work.push(Task::Expr(condition));
                self.later(Instr::Assert(), ast[condition].span);
                self.work.push(Task::Expr(body));
            }
            Expr::If {
                condition,
                then_branch,
                else_branch,
            } => {
                let otherwise = self.label();
                let end = self.label();
                self.work.push(Task::Expr(condition));
                self.later(Instr::JumpIfFalse(otherwise), ast[condition].span);
                self.work.push(Task::Expr(then_branch));
                self.later(Instr::Jump(end), span);
                self.work.push(Task::Label(otherwise));
                self.work.push(Task::Expr(else_branch));
                self.work.push(Task::Label(end));
            }
            Expr::Lambda { param, body } => self.lambda(param, body, span),
            Expr::Apply { function, argument } => self.call(function, argument, span),
            Expr::Select {
                base,
                path,
                default,
            } => {
                let mode = default.map_or(Selection::Required, Selection::Default);
                self.select(base, path, mode, span);
            }
            Expr::HasAttr { base, path } => self.select(base, path, Selection::Has, span),
            Expr::Unary { op, operand } => {
                self.work.push(Task::Expr(operand));
                self.later(Instr::Unary(op), span);
            }
            Expr::Binary { op, left, right } => self.binary(op, left, right, span),
        }
    }

    fn call(&mut self, function: NodeId, argument: NodeId, span: Span) {
        self.work.push(Task::Expr(function));
        self.lazy(argument);
        self.later(Instr::Call(), span);
    }

    fn binary(&mut self, op: BinaryOp, left: NodeId, right: NodeId, span: Span) {
        use BinaryOp::*;
        match op {
            PipeInto => self.call(right, left, span),
            PipeFrom => self.call(left, right, span),
            And | Or | Imply => {
                let end = self.label();
                self.work.push(Task::Expr(left));
                self.later(
                    match op {
                        And => Instr::AndJump(end),
                        Or => Instr::OrJump(end),
                        Imply => Instr::ImplyJump(end),
                        _ => unreachable!(),
                    },
                    span,
                );
                self.work.push(Task::Expr(right));
                self.later(Instr::CheckBool(), self.ast[right].span);
                self.work.push(Task::Label(end));
            }
            _ => {
                self.work.push(Task::Expr(left));
                self.work.push(Task::Expr(right));
                self.later(Instr::Binary(op), span);
            }
        }
    }

    fn select(&mut self, base: NodeId, path: Slice<Attr>, mode: Selection, span: Span) {
        let ast = self.ast;
        let path = &ast[path];
        let last = path.len() - 1;
        let fallback = match mode {
            Selection::Required => None,
            Selection::Default(_) => Some(self.label()),
            Selection::Has => {
                let dynamic = path.iter().any(|&attr| ast.name(attr).1.is_none());
                (path.len() > 1 || dynamic).then(|| self.label())
            }
        };
        let end = fallback.map(|_| self.label());

        // Fold `local.name` into one superinstruction when no fallback is
        // involved. Only current-frame locals are encoded by LoadLocalSelect.
        let mut start = 0;
        if matches!(mode, Selection::Required) {
            let base_id = ast.ungroup(base);
            if matches!(ast[base_id].expr, Expr::Ident) && !path.is_empty() {
                let (_, name) = ast.name(path[0]);
                if let Some(name) = name {
                    let base_text = &ast[ast[base_id].span];
                    let local = self
                        .lookup_local_text(base_text)
                        .filter(|local| local.depth + 1 == self.frames.len());
                    if let Some(local) = local {
                        let symbol = self.symbol(&name);
                        let index = self.local_select(local.slot, symbol);
                        self.later(Instr::LoadLocalSelect(index), ast[base_id].span);
                        start = 1;
                    }
                }
            }
        }
        if start == 0 {
            self.work.push(Task::Expr(base));
        }

        for (i, &attr) in path.iter().enumerate().skip(start) {
            let (key_span, key) = self.key(attr);
            let is_last = i == last;
            match key {
                Key::Static(name) => {
                    let op = if is_last && matches!(mode, Selection::Has) {
                        Instr::HasAttrConst(name)
                    } else if let Some(missing) = fallback {
                        let index = self.try_const(name, missing);
                        Instr::TrySelectConst(index)
                    } else {
                        Instr::SelectConst(name)
                    };
                    self.later(op, key_span);
                }
                Key::Dynamic(id) => {
                    if let Some(missing) = fallback {
                        // Do not evaluate a dynamic key unless the base is
                        // already known to be a set.
                        self.later(Instr::CheckSetJump(missing), key_span);
                    }
                    self.work.push(Task::Expr(id));
                    let op = if is_last && matches!(mode, Selection::Has) {
                        Instr::HasAttr()
                    } else if let Some(missing) = fallback {
                        Instr::TrySelect(missing)
                    } else {
                        Instr::Select()
                    };
                    self.later(op, key_span);
                }
            }
        }

        if let Some((missing, end)) = fallback.zip(end) {
            self.later(Instr::Jump(end), span);
            self.work.push(Task::Label(missing));
            match mode {
                Selection::Default(id) => self.work.push(Task::Expr(id)),
                Selection::Has => self.later(Instr::bool(false), span),
                Selection::Required => unreachable!(),
            }
            self.work.push(Task::Label(end));
        }
    }

    fn literal(&mut self, id: NodeId, path: bool, span: Span) {
        let ast = self.ast;
        if path {
            let Expr::Path(parts) = ast[id].expr else {
                unreachable!()
            };
            if !ast[parts]
                .iter()
                .any(|part| matches!(part, Part::Interpolation { .. }))
            {
                let mut raw = String::new();
                for fragment in ast
                    .fragments(id)
                    .unwrap_or_else(|| unreachable!("non-literal in literal lowering"))
                {
                    if let Fragment::Text(text) = fragment {
                        raw.push_str(text);
                    }
                }
                let symbol = self.symbol(&raw);
                let index = self.path_constant(symbol);
                self.emit(Instr::PathConst(index), span);
                return;
            }
            let mut text = String::new();
            let mut count = 0u32;
            for fragment in ast
                .fragments(id)
                .unwrap_or_else(|| unreachable!("non-literal in literal lowering"))
            {
                match fragment {
                    Fragment::Text(s) => text.push_str(s),
                    Fragment::Interpolation(value) => {
                        if !text.is_empty() {
                            let part = self.symbol(&text);
                            self.later(Instr::Text(part), span);
                            count += 1;
                            text.clear();
                        }
                        self.work.push(Task::Expr(value));
                        self.later(Instr::ToPathPart(), ast[value].span);
                        count += 1;
                    }
                }
            }
            if !text.is_empty() || count == 0 {
                let part = self.symbol(&text);
                self.later(Instr::Text(part), span);
                count += 1;
            }
            self.later(Instr::JoinPath(count), span);
            return;
        }

        let mut fragments = ast
            .fragments(id)
            .unwrap_or_else(|| unreachable!("non-literal in literal lowering"));
        if let Some(Fragment::Text(text)) = fragments.next() {
            if fragments.next().is_none() {
                let symbol = self.symbol(text);
                self.emit(Instr::Text(symbol), span);
                return;
            }
        }
        let mut text = String::new();
        let mut count = 0u32;
        for fragment in ast
            .fragments(id)
            .unwrap_or_else(|| unreachable!("non-literal in literal lowering"))
        {
            match fragment {
                Fragment::Text(s) => text.push_str(s),
                Fragment::Interpolation(value) => {
                    if !text.is_empty() {
                        let part = self.symbol(&text);
                        self.later(Instr::Text(part), span);
                        count += 1;
                        text.clear();
                    }
                    self.work.push(Task::Expr(value));
                    self.later(Instr::ToStringWithContext(), ast[value].span);
                    count += 1;
                }
            }
        }
        if !text.is_empty() || count == 0 {
            let part = self.symbol(&text);
            self.later(Instr::Text(part), span);
            count += 1;
        }
        if count > 1 {
            self.later(Instr::JoinString(count), span);
        }
    }
}

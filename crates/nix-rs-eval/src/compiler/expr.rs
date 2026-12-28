use super::{
    bindings::{Group, Key},
    Compiler, Task,
};
use crate::{
    ast::{Attr, BinaryOp, Expr, NodeId, Slice},
    bytecode::{Number, Op},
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
                self.reference(name, self.names.get(&name).copied(), span);
            }
            Expr::CurrentPosition => self.emit(Op::CurrentPosition, span),
            Expr::Integer(n) => self.number(Number::Integer(n), span),
            Expr::Float(n) => self.number(Number::Float(n), span),
            Expr::Uri => {
                let text = self.symbol(&ast[span]);
                self.emit(Op::Text(text), span);
            }
            Expr::SearchPath => {
                let raw = &ast[span];
                let path = self.symbol(&raw[1..raw.len() - 1]);
                self.emit(Op::SearchPath(path), span);
            }
            Expr::String { .. } => self.literal(id, false, span),
            Expr::Path(_) => self.literal(id, true, span),
            Expr::Group(inner) => self.work.push(Task::Expr(inner)),
            Expr::List(items) => {
                for &item in &ast[items] {
                    self.lazy(item);
                }
                self.later(Op::List(ast[items].len() as u32), span);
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
                self.later(Op::Text(body), span);
                self.later(Op::Select, span);
            }
            Expr::Let { bindings, body } => {
                self.group(Group::new(true, &ast[bindings]), Some(body), span);
            }
            Expr::With { scope, body } => {
                if let Some(chain) = self.with {
                    self.load(chain, span);
                } else {
                    self.emit(Op::EmptyWith, span);
                }
                // The namespace itself sees only the enclosing chain.
                self.lazy(scope);
                self.later(Op::ExtendWith, ast[scope].span);
                self.work.push(Task::WithBody(body));
            }
            Expr::Assert { condition, body } => {
                self.work.push(Task::Expr(condition));
                self.later(Op::Assert, ast[condition].span);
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
                self.later(Op::JumpIfFalse(otherwise), ast[condition].span);
                self.work.push(Task::Expr(then_branch));
                self.later(Op::Jump(end), span);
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
                self.later(Op::Unary(op), span);
            }
            Expr::Binary { op, left, right } => self.binary(op, left, right, span),
        }
    }

    fn number(&mut self, n: Number, span: Span) {
        let index = self.program.numbers.len() as u32;
        self.program.numbers.push(n);
        self.emit(Op::Number(index), span);
    }

    fn call(&mut self, function: NodeId, argument: NodeId, span: Span) {
        self.work.push(Task::Expr(function));
        self.lazy(argument);
        self.later(Op::Call, span);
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
                        And => Op::AndJump(end),
                        Or => Op::OrJump(end),
                        Imply => Op::ImplyJump(end),
                        _ => unreachable!(),
                    },
                    span,
                );
                self.work.push(Task::Expr(right));
                self.later(Op::CheckBool, self.ast[right].span);
                self.work.push(Task::Label(end));
            }
            _ => {
                self.work.push(Task::Expr(left));
                self.work.push(Task::Expr(right));
                self.later(Op::Binary(op), span);
            }
        }
    }

    fn select(&mut self, base: NodeId, path: Slice<Attr>, mode: Selection, span: Span) {
        let path = &self.ast[path];
        let fallback = match mode {
            Selection::Required => None,
            Selection::Has if path.len() == 1 => None,
            _ => Some(self.label()),
        };
        self.work.push(Task::Expr(base));
        for (i, &attr) in path.iter().enumerate() {
            let (key_span, key) = self.key(attr);
            match key {
                Key::Static(name) => self.later(Op::Text(name), key_span),
                Key::Dynamic(id) => self.work.push(Task::Expr(id)),
            }
            // Branch before evaluating any subsequent dynamic path component.
            let op = if matches!(mode, Selection::Has) && i + 1 == path.len() {
                Op::HasAttr
            } else {
                fallback.map_or(Op::Select, Op::TrySelect)
            };
            self.later(op, key_span);
        }
        if let Some(missing) = fallback {
            let end = self.label();
            self.later(Op::Jump(end), span);
            self.work.push(Task::Label(missing));
            match mode {
                Selection::Default(id) => self.work.push(Task::Expr(id)),
                Selection::Has => self.later(Op::Bool(false), span),
                Selection::Required => unreachable!(),
            }
            self.work.push(Task::Label(end));
        }
    }

    fn literal(&mut self, id: NodeId, path: bool, span: Span) {
        let mut text = String::new();
        let mut count = 0;
        for fragment in self.ast.fragments(id).unwrap() {
            match fragment {
                Fragment::Text(s) => text.push_str(s),
                Fragment::Interpolation(value) => {
                    if !text.is_empty() {
                        let part = self.symbol(&text);
                        self.later(Op::Text(part), span);
                        count += 1;
                        text.clear();
                    }
                    self.work.push(Task::Expr(value));
                    let coerce = if path {
                        Op::ToPathPart
                    } else {
                        Op::ToStringWithContext
                    };
                    self.later(coerce, self.ast[value].span);
                    count += 1;
                }
            }
        }
        if !text.is_empty() || count == 0 {
            let part = self.symbol(&text);
            self.later(Op::Text(part), span);
            count += 1;
        }
        if path {
            self.later(Op::JoinPath(count), span);
        } else if count > 1 {
            self.later(Op::JoinString(count), span);
        }
    }
}

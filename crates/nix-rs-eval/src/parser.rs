use crate::{
    ast::*,
    lexer::{Lexer, Token, TokenKind as K},
    Span, SyntaxError,
};
use std::collections::HashSet;

type Result<T> = std::result::Result<T, Box<SyntaxError>>;

/// Parse exactly one expression without resolving paths, names or imports.
/// Pipe operators are accepted in both directions.
///
/// ```
/// use nix_rs_eval::{parse, ast::Expr};
/// let tree = parse("f [ 1 2 ]").unwrap();
/// let Expr::Apply { function, argument } = tree[tree.root].expr else { panic!() };
/// assert_eq!(&tree[tree[function].span], "f");
/// let Expr::List(items) = tree[argument].expr else { panic!() };
/// assert_eq!(tree[items].len(), 2);
/// ```
pub fn parse(source: &str) -> std::result::Result<Ast<'_>, SyntaxError> {
    parse_source(source, false)
}

/// Files imported from upstream packages permit a trailing comma after a
/// named formal. The standalone parser retains its strict syntax contract.
pub(crate) fn parse_file(source: &str) -> std::result::Result<Ast<'_>, SyntaxError> {
    parse_source(source, true)
}

fn parse_source(source: &str, trailing_formal: bool) -> std::result::Result<Ast<'_>, SyntaxError> {
    let mut lexer = Lexer::new(source);
    let current = lexer.next().unwrap()?;
    let eof = Token {
        kind: K::Eof,
        span: Span {
            start: source.len() as u32,
            end: source.len() as u32,
        },
    };
    Parser {
        trailing_formal,
        source,
        lexer,
        current,
        ahead: [eof; 2],
        ahead_len: 0,
        end: 0,
        nodes: Nodes::default(),
        ranges: Vec::new(),
        patterns: Vec::new(),
        items: Builder::default(),
        parts: Builder::default(),
        attrs: Builder::default(),
        bindings: Builder::default(),
        formals: Builder::default(),
    }
    .parse()
    .map_err(|e| *e)
}

struct Parser<'s> {
    trailing_formal: bool,
    source: &'s str,
    lexer: Lexer<'s>,
    current: Token,
    ahead: [Token; 2],
    ahead_len: usize,
    end: u32,
    nodes: Nodes,
    ranges: Vec<(u32, u32)>,
    patterns: Vec<Pattern>,
    items: Builder<NodeId>,
    parts: Builder<Part>,
    attrs: Builder<Attr>,
    bindings: Builder<Binding>,
    formals: Builder<Formal>,
}

impl<'s> Parser<'s> {
    fn parse(mut self) -> Result<Ast<'s>> {
        let root = self.expr(0)?;
        if self.current.kind != K::Eof {
            return Err(self.expected("end of input"));
        }
        let ast = Ast {
            root,
            source: self.source,
            nodes: self.nodes,
            ranges: self.ranges,
            items: self.items.arena,
            parts: self.parts.arena,
            attrs: self.attrs.arena,
            bindings: self.bindings.arena,
            formals: self.formals.arena,
            patterns: self.patterns,
        };
        ast.validate_bindings()?;
        Ok(ast)
    }

    fn error(&self, span: Span, message: impl Into<String>) -> Box<SyntaxError> {
        Box::new(SyntaxError::new(self.source, span, message))
    }

    fn expected(&self, expected: &str) -> Box<SyntaxError> {
        let found = if self.current.kind == K::Eof {
            "end of input".to_owned()
        } else {
            format!("`{}`", self.current.span.text(self.source))
        };
        self.error(
            self.current.span,
            format!("expected {expected}, found {found}"),
        )
    }

    fn check_depth(&self, depth: usize) -> Result<()> {
        if depth > 128 {
            return Err(self.error(self.current.span, "expression nesting limit exceeded"));
        }
        Ok(())
    }

    // Only lambda and legacy let disambiguation need lookahead, at most two tokens.
    fn peek(&mut self, n: usize) -> Result<K> {
        while self.ahead_len < n {
            let token = match self.lexer.next() {
                Some(token) => token?,
                None => Token {
                    kind: K::Eof,
                    span: Span {
                        start: self.source.len() as u32,
                        end: self.source.len() as u32,
                    },
                },
            };
            self.ahead[self.ahead_len] = token;
            self.ahead_len += 1;
        }
        Ok(self.ahead[n - 1].kind)
    }

    fn bump(&mut self) -> Result<Span> {
        let span = self.current.span;
        self.end = span.end;
        self.current = if self.ahead_len > 0 {
            let next = self.ahead[0];
            self.ahead[0] = self.ahead[1];
            self.ahead_len -= 1;
            next
        } else {
            match self.lexer.next() {
                Some(token) => token?,
                None => Token {
                    kind: K::Eof,
                    span: Span {
                        start: self.source.len() as u32,
                        end: self.source.len() as u32,
                    },
                },
            }
        };
        Ok(span)
    }

    fn eat(&mut self, kind: K) -> Result<bool> {
        if self.current.kind != kind {
            return Ok(false);
        }
        self.bump()?;
        Ok(true)
    }

    fn expect(&mut self, kind: K, name: &str) -> Result<Span> {
        if self.current.kind != kind {
            return Err(self.expected(name));
        }
        self.bump()
    }

    fn span(&self, start: u32) -> Span {
        Span {
            start,
            end: self.end,
        }
    }

    fn node(&mut self, start: u32, expr: Expr) -> NodeId {
        self.nodes.alloc(Node {
            span: self.span(start),
            expr,
        })
    }

    fn expr(&mut self, depth: usize) -> Result<NodeId> {
        // These productions end in an unrestricted expression. Collect their
        // prefixes so long assertion chains and else-if ladders use no stack.
        enum Prefix {
            Lambda(Param),
            If(NodeId, NodeId),
            Let(Slice<Binding>),
            Assert(NodeId),
            With(NodeId),
        }
        self.check_depth(depth)?;
        let mut prefixes = Vec::new();
        loop {
            let start = self.current.span.start;
            let kind = self.current.kind;
            let prefix = match kind {
                K::Ident if matches!(self.peek(1)?, K::Colon | K::At) => {
                    let name = self.bump()?;
                    let param = if self.eat(K::At)? {
                        self.pattern(Some(name), depth)?
                    } else {
                        Param::name(name)
                    };
                    self.expect(K::Colon, "`:` after lambda parameter")?;
                    Prefix::Lambda(param)
                }
                K::LBrace if self.starts_pattern()? => {
                    let param = self.pattern(None, depth)?;
                    self.expect(K::Colon, "`:` after lambda pattern")?;
                    Prefix::Lambda(param)
                }
                K::If => {
                    self.bump()?;
                    let condition = self.expr(depth + 1)?;
                    self.expect(K::Then, "`then`")?;
                    let then_branch = self.expr(depth + 1)?;
                    self.expect(K::Else, "`else`")?;
                    Prefix::If(condition, then_branch)
                }
                K::Let if self.peek(1)? != K::LBrace => {
                    self.bump()?;
                    Prefix::Let(self.bindings(K::In, depth)?)
                }
                K::Assert | K::With => {
                    self.bump()?;
                    let first = self.expr(depth + 1)?;
                    self.expect(K::Semi, "`;`")?;
                    if kind == K::Assert {
                        Prefix::Assert(first)
                    } else {
                        Prefix::With(first)
                    }
                }
                _ => break,
            };
            prefixes.push((start, prefix));
        }
        let mut body = self.pipes(depth)?;
        for (start, prefix) in prefixes.into_iter().rev() {
            let expr = match prefix {
                Prefix::Lambda(param) => Expr::Lambda { param, body },
                Prefix::If(condition, then_branch) => Expr::If {
                    condition,
                    then_branch,
                    else_branch: body,
                },
                Prefix::Let(bindings) => Expr::Let { bindings, body },
                Prefix::With(scope) => Expr::With { scope, body },
                Prefix::Assert(condition) => Expr::Assert { condition, body },
            };
            body = self.node(start, expr);
        }
        Ok(body)
    }

    fn starts_pattern(&mut self) -> Result<bool> {
        Ok(match self.peek(1)? {
            K::RBrace => matches!(self.peek(2)?, K::Colon | K::At),
            K::Ident => matches!(self.peek(2)?, K::Comma | K::Question | K::RBrace),
            K::Ellipsis => true,
            _ => false,
        })
    }

    fn pattern(&mut self, mut alias: Option<Span>, depth: usize) -> Result<Param> {
        self.expect(K::LBrace, "`{` before lambda pattern")?;
        let mark = self.formals.pending.len();
        let mut ellipsis = false;
        let mut names = HashSet::new();
        while self.current.kind != K::RBrace {
            if self.eat(K::Ellipsis)? {
                ellipsis = true;
                break;
            }
            let name = self.expect(K::Ident, "a parameter name or `...`")?;
            if !names.insert(name.text(self.source)) {
                return Err(self.error(name, "duplicate lambda parameter"));
            }
            let default = if self.eat(K::Question)? {
                Some(self.expr(depth + 1)?)
            } else {
                None
            };
            self.formals.pending.push(Formal { name, default });
            if !self.eat(K::Comma)? {
                break;
            }
            if !self.trailing_formal && self.current.kind == K::RBrace {
                return Err(self.expected("a parameter name or `...`"));
            }
        }
        self.expect(K::RBrace, "`}` after lambda pattern")?;
        if alias.is_none() && self.eat(K::At)? {
            alias = Some(self.expect(K::Ident, "a name after `@`")?);
        }
        if let Some(name) = alias {
            if names.contains(name.text(self.source)) {
                return Err(self.error(name, "lambda alias duplicates a parameter"));
            }
        }
        let formals = self.formals.finish(mark, &mut self.ranges);
        let id = PatternId::from_index(self.patterns.len() as u32);
        self.patterns.push(Pattern {
            alias,
            formals,
            ellipsis,
        });
        Ok(Param::pattern(id))
    }

    // Pipes are two separate grammar productions. A direction change requires
    // parentheses. Forward chains fold left, backward chains fold right.
    fn pipes(&mut self, depth: usize) -> Result<NodeId> {
        use BinaryOp::*;
        let start = self.current.span.start;
        let mut value = self.binary(0, depth)?;
        if self.current.kind == K::Binary(PipeFrom) {
            let mut functions = Vec::new();
            while self.eat(K::Binary(PipeFrom))? {
                functions.push(value);
                value = self.binary(0, depth)?;
            }
            for left in functions.into_iter().rev() {
                value = self.node(
                    self.nodes[left].span.start,
                    Expr::Binary {
                        op: PipeFrom,
                        left,
                        right: value,
                    },
                );
            }
        } else {
            while self.eat(K::Binary(PipeInto))? {
                let right = self.binary(0, depth)?;
                value = self.node(
                    start,
                    Expr::Binary {
                        op: PipeInto,
                        left: value,
                        right,
                    },
                );
            }
        }
        if matches!(self.current.kind, K::Binary(PipeFrom | PipeInto)) {
            return Err(self.error(self.current.span, "parenthesize mixed pipe directions"));
        }
        Ok(value)
    }

    fn binary(&mut self, min: u8, depth: usize) -> Result<NodeId> {
        use BinaryOp::*;
        self.check_depth(depth)?;
        let start = self.current.span.start;
        let mut left = match self.current.kind {
            K::Not | K::Binary(Subtract) => {
                let (op, power) = if self.current.kind == K::Not {
                    (UnaryOp::Not, 7)
                } else {
                    (UnaryOp::Negate, 12)
                };
                self.bump()?;
                let operand = self.binary(power, depth + 1)?;
                self.node(start, Expr::Unary { op, operand })
            }
            _ => self.application(depth)?,
        };
        let mut previous = 0;
        loop {
            if min <= 11 && self.eat(K::Question)? {
                let path = self.attrpath(depth)?;
                left = self.node(start, Expr::HasAttr { base: left, path });
                continue;
            }
            let K::Binary(op) = self.current.kind else {
                break;
            };
            // Equal left/right binding powers give right associativity.
            let (lbp, rbp) = match op {
                PipeInto | PipeFrom => break,
                Imply => (1, 1),
                Or => (2, 3),
                And => (3, 4),
                Equal | NotEqual => (4, 5),
                Less | LessEqual | Greater | GreaterEqual => (5, 6),
                Update => (6, 6),
                Add | Subtract => (8, 9),
                Multiply | Divide => (9, 10),
                Concat => (10, 10),
            };
            if lbp < min {
                break;
            }
            if matches!(lbp, 4 | 5) && previous == lbp {
                return Err(self.error(
                    self.current.span,
                    "comparison operators cannot be chained without parentheses",
                ));
            }
            previous = lbp;
            self.bump()?;
            if lbp == rbp {
                // Fold long right-associative chains (`->`, `//`, `++`) with
                // an explicit stack instead of recursing per operator.
                let mut operands = vec![left];
                let mut ops = vec![op];
                loop {
                    operands.push(self.binary(lbp + 1, depth + 1)?);
                    if matches!(self.current.kind, K::Binary(next) if next == op) {
                        self.bump()?;
                        ops.push(op);
                    } else {
                        break;
                    }
                }
                let mut right = operands.pop().unwrap();
                while let Some(lhs) = operands.pop() {
                    let op = ops.pop().unwrap();
                    let node_start = self.nodes[lhs].span.start;
                    right = self.node(
                        node_start,
                        Expr::Binary {
                            op,
                            left: lhs,
                            right,
                        },
                    );
                }
                left = right;
            } else {
                let right = self.binary(rbp, depth + 1)?;
                left = self.node(start, Expr::Binary { op, left, right });
            }
        }
        Ok(left)
    }

    fn application(&mut self, depth: usize) -> Result<NodeId> {
        let start = self.current.span.start;
        let mut function = self.select(depth)?;
        while matches!(
            self.current.kind,
            K::Ident
                | K::Integer
                | K::Float
                | K::Uri
                | K::SearchPath
                | K::Path
                | K::Quote
                | K::Indent
                | K::LParen
                | K::LBrace
                | K::LBracket
                | K::Rec
                | K::Let
        ) {
            let argument = self.select(depth)?;
            function = self.node(start, Expr::Apply { function, argument });
        }
        Ok(function)
    }

    fn select(&mut self, depth: usize) -> Result<NodeId> {
        self.check_depth(depth)?;
        let start = self.current.span.start;
        let base = self.simple(depth)?;
        if self.eat(K::Dot)? {
            let path = self.attrpath(depth)?;
            let default = if self.eat(K::Or)? {
                Some(self.select(depth + 1)?)
            } else {
                None
            };
            return Ok(self.node(
                start,
                Expr::Select {
                    base,
                    path,
                    default,
                },
            ));
        }
        // Historical grammar allows `map or [ ... ]`.
        if self.current.kind == K::Or {
            let span = self.bump()?;
            let argument = self.node(span.start, Expr::Ident);
            return Ok(self.node(
                start,
                Expr::Apply {
                    function: base,
                    argument,
                },
            ));
        }
        Ok(base)
    }

    fn simple(&mut self, depth: usize) -> Result<NodeId> {
        let Token { kind, span } = self.current;
        let expr = match kind {
            K::Ident => {
                self.bump()?;
                Expr::Ident
            }
            K::Integer => {
                self.bump()?;
                Expr::Integer(
                    span.text(self.source)
                        .parse()
                        .map_err(|_| self.error(span, "integer out of range"))?,
                )
            }
            K::Float => {
                self.bump()?;
                let number = span
                    .text(self.source)
                    .parse::<f64>()
                    .map_err(|_| self.error(span, "invalid floating-point literal"))?;
                // Rust rounds underflow to zero, while Nix rejects range errors.
                let underflow = number == 0.0
                    && span
                        .text(self.source)
                        .bytes()
                        .take_while(|b| !matches!(b, b'e' | b'E'))
                        .any(|b| matches!(b, b'1'..=b'9'));
                if !number.is_finite() || number.is_subnormal() || underflow {
                    return Err(self.error(span, "float out of range"));
                }
                Expr::Float(number)
            }
            K::Uri => {
                self.bump()?;
                Expr::Uri
            }
            K::SearchPath => {
                self.bump()?;
                Expr::SearchPath
            }
            K::Quote | K::Indent | K::Path => return self.literal(depth),
            K::LParen => {
                self.bump()?;
                let value = self.expr(depth + 1)?;
                self.expect(K::RParen, "`)`")?;
                Expr::Group(value)
            }
            K::Let | K::Rec | K::LBrace => {
                if kind != K::LBrace {
                    self.bump()?;
                }
                self.expect(K::LBrace, "`{`")?;
                let bindings = self.bindings(K::RBrace, depth)?;
                if kind == K::Let {
                    Expr::LegacyLet(bindings)
                } else {
                    Expr::Set {
                        recursive: kind == K::Rec,
                        bindings,
                    }
                }
            }
            K::LBracket => {
                self.bump()?;
                let mark = self.items.pending.len();
                while !self.eat(K::RBracket)? {
                    if self.current.kind == K::Eof {
                        return Err(self.expected("`]`"));
                    }
                    let item = self.select(depth + 1)?;
                    self.items.pending.push(item);
                }
                Expr::List(self.items.finish(mark, &mut self.ranges))
            }
            _ => return Err(self.expected("an expression")),
        };
        Ok(self.node(span.start, expr))
    }

    fn interpolation(&mut self, depth: usize) -> Result<(Span, NodeId)> {
        let start = self.bump()?.start;
        let value = self.expr(depth + 1)?;
        self.expect(K::RBrace, "`}` after interpolation")?;
        Ok((self.span(start), value))
    }

    fn literal(&mut self, depth: usize) -> Result<NodeId> {
        let kind = self.current.kind;
        let opening = self.bump()?;
        let mark = self.parts.pending.len();
        if kind == K::Path {
            self.parts.pending.push(Part::Literal(opening));
        }
        loop {
            let part = match self.current.kind {
                K::Text => Part::Literal(self.bump()?),
                K::Escape => Part::Escape(self.bump()?),
                K::Interpolation => {
                    let (_, value) = self.interpolation(depth)?;
                    Part::Interpolation { value }
                }
                K::StringEnd | K::PathEnd => {
                    self.bump()?;
                    break;
                }
                _ => return Err(self.expected("a literal fragment or interpolation")),
            };
            self.parts.pending.push(part);
        }
        let parts = self.parts.finish(mark, &mut self.ranges);
        let expr = if kind == K::Path {
            Expr::Path(parts)
        } else {
            Expr::String {
                indented: kind == K::Indent,
                parts,
            }
        };
        Ok(self.node(opening.start, expr))
    }

    fn attr(&mut self, depth: usize) -> Result<()> {
        let attr = match self.current.kind {
            K::Ident | K::Or => Attr::Ident(self.bump()?),
            K::Quote => Attr::Quoted(self.literal(depth)?),
            K::Interpolation => {
                let (span, value) = self.interpolation(depth)?;
                Attr::Dynamic { span, value }
            }
            _ => return Err(self.expected("an attribute name")),
        };
        self.attrs.pending.push(attr);
        Ok(())
    }

    fn attrpath(&mut self, depth: usize) -> Result<Slice<Attr>> {
        let mark = self.attrs.pending.len();
        self.attr(depth)?;
        while self.eat(K::Dot)? {
            self.attr(depth)?;
        }
        Ok(self.attrs.finish(mark, &mut self.ranges))
    }

    fn bindings(&mut self, stop: K, depth: usize) -> Result<Slice<Binding>> {
        let mark = self.bindings.pending.len();
        while !self.eat(stop)? {
            if self.current.kind == K::Eof {
                return Err(self.expected(if stop == K::In { "`in`" } else { "`}`" }));
            }
            let binding = if self.eat(K::Inherit)? {
                let from = if self.eat(K::LParen)? {
                    let value = self.expr(depth + 1)?;
                    self.expect(K::RParen, "`)` after inherit source")?;
                    Some(value)
                } else {
                    None
                };
                let names = self.attrs.pending.len();
                while !self.eat(K::Semi)? {
                    if matches!(self.current.kind, K::RBrace | K::In | K::Eof) {
                        return Err(self.expected("`;` after inherit"));
                    }
                    self.attr(depth)?;
                }
                Binding::Inherit {
                    from,
                    names: self.attrs.finish(names, &mut self.ranges),
                }
            } else {
                let path = self.attrpath(depth)?;
                self.expect(K::Assign, "`=` after attribute path")?;
                let value = self.expr(depth + 1)?;
                self.expect(K::Semi, "`;` after binding")?;
                Binding::Assign { path, value }
            };
            self.bindings.pending.push(binding);
        }
        Ok(self.bindings.finish(mark, &mut self.ranges))
    }
}

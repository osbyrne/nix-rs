use crate::{
    ast::*,
    lexer::{Lexer, Token, TokenKind as K},
    Span, SyntaxError,
};
use rustc_hash::FxHashSet;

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
    let Some(current) = lexer.next() else {
        unreachable!("lexer emits EOF")
    };
    let current = current?;
    let eof = Token {
        kind: K::Eof,
        span: Span {
            start: crate::limits::index32(source.len()),
            end: crate::limits::index32(source.len()),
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
        let root = self.expression()?;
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

    // Only lambda and legacy let disambiguation need lookahead, at most two tokens.
    fn peek(&mut self, n: usize) -> Result<K> {
        while self.ahead_len < n {
            let token = match self.lexer.next() {
                Some(token) => token?,
                None => Token {
                    kind: K::Eof,
                    span: Span {
                        start: crate::limits::index32(self.source.len()),
                        end: crate::limits::index32(self.source.len()),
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
                        start: crate::limits::index32(self.source.len()),
                        end: crate::limits::index32(self.source.len()),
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

    fn starts_pattern(&mut self) -> Result<bool> {
        Ok(match self.peek(1)? {
            K::RBrace => matches!(self.peek(2)?, K::Colon | K::At),
            K::Ident => matches!(self.peek(2)?, K::Comma | K::Question | K::RBrace),
            K::Ellipsis => true,
            _ => false,
        })
    }

    // Each continuation stores only the state needed after its child. A child
    // returns one node in `value`, or appends to the appropriate arena builder.
    fn expression(&mut self) -> Result<NodeId> {
        use BinaryOp::*;
        use Step::*;
        enum Step {
            Expression,
            Lambda(u32, Param),
            Condition(u32),
            Then(u32, NodeId),
            Scope(u32, K),
            Body(u32, K, NodeId, Option<NodeId>),
            Let(u32, Slice<Binding>),
            PatternStart(u32, Option<Span>),
            Parameter(u32, Option<Span>, usize, bool),
            DefaultParam(Span),
            Pipes(Option<BinaryOp>),
            JoinPipe(NodeId, BinaryOp),
            Binary(u8),
            Unary(u32, UnaryOp),
            Operator(u32, u8, u8),
            Join(u32, NodeId, BinaryOp),
            Apply(u32),
            Argument(u32, NodeId),
            Select,
            Suffix(u32),
            Simple,
            Group(u32),
            List(u32, usize),
            Item,
            Fragment(u32, K, usize),
            Interpolated(u32, bool),
            Attribute,
            Quoted,
            PathTail(u32, NodeId, usize, bool),
            Fallback(u32, NodeId, Slice<Attr>),
            Bindings(u32, K, usize),
            AssignPath(usize),
            Assign(Slice<Attr>),
            InheritSource,
            Inherit(Option<NodeId>, usize),
        }
        let mut steps = vec![(0usize, Expression)];
        let mut patterns: Vec<FxHashSet<&str>> = Vec::new();
        let mut value: Option<NodeId> = None;
        while let Some((depth, step)) = steps.pop() {
            if depth > crate::limits::PARSE_DEPTH {
                return Err(self.error(self.current.span, "expression nesting limit exceeded"));
            }
            macro_rules! push {
                ($next:expr) => {{
                    if steps.len() == crate::limits::PARSE_FRAMES {
                        return Err(
                            self.error(self.current.span, "expression nesting limit exceeded")
                        );
                    }
                    steps.push((depth, $next))
                }};
            }
            macro_rules! child {
                ($next:expr) => {{
                    if steps.len() == crate::limits::PARSE_FRAMES {
                        return Err(
                            self.error(self.current.span, "expression nesting limit exceeded")
                        );
                    }
                    steps.push((depth + 1, $next))
                }};
            }
            macro_rules! take {
                () => {
                    value
                        .take()
                        .unwrap_or_else(|| unreachable!("parser child returned no node"))
                };
            }
            let Token { kind, span } = self.current;
            let start = span.start;
            match step {
                Expression => match kind {
                    K::Ident if matches!(self.peek(1)?, K::Colon | K::At) => {
                        let name = self.bump()?;
                        if self.eat(K::At)? {
                            push!(PatternStart(start, Some(name)));
                        } else {
                            self.expect(K::Colon, "`:` after lambda parameter")?;
                            push!(Lambda(start, Param::name(name)));
                            push!(Expression);
                        }
                    }
                    K::LBrace if self.starts_pattern()? => push!(PatternStart(start, None)),
                    K::If | K::Assert | K::With => {
                        self.bump()?;
                        push!(if kind == K::If {
                            Condition(start)
                        } else {
                            Scope(start, kind)
                        });
                        child!(Expression);
                    }
                    K::Let if self.peek(1)? != K::LBrace => {
                        self.bump()?;
                        push!(Bindings(start, K::In, self.bindings.pending.len()));
                    }
                    _ => {
                        push!(Pipes(None));
                        push!(Binary(0));
                    }
                },
                Lambda(s, param) => {
                    let body = take!();
                    value = Some(self.node(s, Expr::Lambda { param, body }));
                }
                Condition(s) => {
                    self.expect(K::Then, "`then`")?;
                    push!(Then(s, take!()));
                    child!(Expression);
                }
                Then(s, condition) => {
                    self.expect(K::Else, "`else`")?;
                    push!(Body(s, K::If, condition, Some(take!())));
                    push!(Expression);
                }
                Scope(s, k) => {
                    self.expect(K::Semi, "`;`")?;
                    push!(Body(s, k, take!(), None));
                    push!(Expression);
                }
                Body(s, k, first, branch) => {
                    let body = take!();
                    let expr = match (k, branch) {
                        (K::If, Some(then_branch)) => Expr::If {
                            condition: first,
                            then_branch,
                            else_branch: body,
                        },
                        (K::With, None) => Expr::With { scope: first, body },
                        (K::Assert, None) => Expr::Assert {
                            condition: first,
                            body,
                        },
                        _ => unreachable!("invalid expression prefix"),
                    };
                    value = Some(self.node(s, expr));
                }
                Let(s, bindings) => {
                    let body = take!();
                    value = Some(self.node(s, Expr::Let { bindings, body }));
                }
                PatternStart(s, alias) => {
                    self.expect(K::LBrace, "`{` before lambda pattern")?;
                    patterns.push(FxHashSet::default());
                    push!(Parameter(s, alias, self.formals.pending.len(), false));
                }
                Parameter(s, mut alias, mark, after_name) => {
                    let more = !after_name || self.eat(K::Comma)?;
                    if more && after_name && !self.trailing_formal && self.current.kind == K::RBrace
                    {
                        return Err(self.expected("a parameter name or `...`"));
                    }
                    let ellipsis = more && self.eat(K::Ellipsis)?;
                    if more && !ellipsis && self.current.kind != K::RBrace {
                        let name = self.expect(K::Ident, "a parameter name or `...`")?;
                        let i = patterns.len() - 1;
                        if !patterns[i].insert(name.text(self.source)) {
                            return Err(self.error(name, "duplicate lambda parameter"));
                        }
                        push!(Parameter(s, alias, mark, true));
                        if self.eat(K::Question)? {
                            push!(DefaultParam(name));
                            child!(Expression);
                        } else {
                            self.formals.pending.push(Formal {
                                name,
                                default: None,
                            });
                        }
                        continue;
                    }
                    self.expect(K::RBrace, "`}` after lambda pattern")?;
                    if alias.is_none() && self.eat(K::At)? {
                        alias = Some(self.expect(K::Ident, "a name after `@`")?);
                    }
                    let Some(names) = patterns.pop() else {
                        unreachable!("unpaired lambda pattern")
                    };
                    if let Some(name) = alias {
                        if names.contains(name.text(self.source)) {
                            return Err(self.error(name, "lambda alias duplicates a parameter"));
                        }
                    }
                    let formals = self.formals.finish(mark, &mut self.ranges);
                    let id = PatternId::from_index(
                        u32::try_from(self.patterns.len())
                            .map_err(|_| self.error(span, "too many patterns"))?,
                    );
                    self.patterns.push(Pattern {
                        alias,
                        formals,
                        ellipsis,
                    });
                    self.expect(K::Colon, "`:` after lambda pattern")?;
                    push!(Lambda(s, Param::pattern(id)));
                    push!(Expression);
                }
                DefaultParam(name) => self.formals.pending.push(Formal {
                    name,
                    default: Some(take!()),
                }),
                Pipes(direction) => {
                    if let K::Binary(op @ (PipeFrom | PipeInto)) = kind {
                        if direction.is_some_and(|prev| prev != op) {
                            return Err(self.error(span, "parenthesize mixed pipe directions"));
                        }
                        self.bump()?;
                        let left = take!();
                        if op == PipeInto {
                            push!(Pipes(Some(op)));
                        }
                        push!(JoinPipe(left, op));
                        if op == PipeFrom {
                            push!(Pipes(Some(op)));
                        }
                        push!(Binary(0));
                    }
                }
                JoinPipe(left, op) => {
                    let right = take!();
                    value = Some(self.node(
                        self.nodes[left].span.start,
                        Expr::Binary { op, left, right },
                    ));
                }
                Binary(min) => {
                    push!(Operator(start, min, 0));
                    if matches!(kind, K::Not | K::Binary(Subtract)) {
                        let (op, power) = if kind == K::Not {
                            (UnaryOp::Not, 7)
                        } else {
                            (UnaryOp::Negate, 12)
                        };
                        self.bump()?;
                        push!(Unary(start, op));
                        child!(Binary(power));
                    } else {
                        push!(Apply(start));
                        push!(Select);
                    }
                }
                Unary(s, op) => {
                    let operand = take!();
                    value = Some(self.node(s, Expr::Unary { op, operand }));
                }
                Operator(s, min, previous) => {
                    if min <= 11 && self.eat(K::Question)? {
                        push!(Operator(s, min, previous));
                        push!(PathTail(s, take!(), self.attrs.pending.len(), true));
                        push!(Attribute);
                        continue;
                    }
                    let K::Binary(op) = kind else { continue };
                    let (lbp, rbp) = match op {
                        PipeInto | PipeFrom => continue,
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
                        continue;
                    }
                    if matches!(lbp, 4 | 5) && previous == lbp {
                        return Err(self.error(
                            span,
                            "comparison operators cannot be chained without parentheses",
                        ));
                    }
                    self.bump()?;
                    push!(Operator(s, min, lbp));
                    push!(Join(s, take!(), op));
                    // Right-associative chains consume frames, not semantic nesting depth.
                    if lbp == rbp {
                        push!(Binary(rbp));
                    } else {
                        child!(Binary(rbp));
                    }
                }
                Join(s, left, op) => {
                    let right = take!();
                    value = Some(self.node(s, Expr::Binary { op, left, right }));
                }
                Apply(s) => {
                    if matches!(
                        kind,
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
                        push!(Apply(s));
                        push!(Argument(s, take!()));
                        push!(Select);
                    }
                }
                Argument(s, function) => {
                    let argument = take!();
                    value = Some(self.node(s, Expr::Apply { function, argument }));
                }
                Select => {
                    push!(Suffix(start));
                    push!(Simple);
                }
                Suffix(s) => {
                    if self.eat(K::Dot)? {
                        push!(PathTail(s, take!(), self.attrs.pending.len(), false));
                        push!(Attribute);
                    } else if self.eat(K::Or)? {
                        let function = take!();
                        let argument = self.node(start, Expr::Ident);
                        value = Some(self.node(s, Expr::Apply { function, argument }));
                    }
                }
                Simple => match kind {
                    K::Quote | K::Indent | K::Path => {
                        let opening = self.bump()?;
                        let mark = self.parts.pending.len();
                        if kind == K::Path {
                            self.parts.pending.push(Part::Literal(opening));
                        }
                        push!(Fragment(start, kind, mark));
                    }
                    K::LParen => {
                        self.bump()?;
                        push!(Group(start));
                        child!(Expression);
                    }
                    K::Let | K::Rec | K::LBrace => {
                        if kind != K::LBrace {
                            self.bump()?;
                        }
                        self.expect(K::LBrace, "`{`")?;
                        push!(Bindings(start, kind, self.bindings.pending.len()));
                    }
                    K::LBracket => {
                        self.bump()?;
                        push!(List(start, self.items.pending.len()));
                    }
                    _ => value = Some(self.atom()?),
                },
                Group(s) => {
                    self.expect(K::RParen, "`)`")?;
                    let inner = take!();
                    value = Some(self.node(s, Expr::Group(inner)));
                }
                List(s, mark) => {
                    if self.eat(K::RBracket)? {
                        let items = self.items.finish(mark, &mut self.ranges);
                        value = Some(self.node(s, Expr::List(items)));
                    } else {
                        if kind == K::Eof {
                            return Err(self.expected("`]`"));
                        }
                        push!(List(s, mark));
                        push!(Item);
                        child!(Select);
                    }
                }
                Item => self.items.pending.push(take!()),
                Fragment(s, k, mark) => {
                    if matches!(kind, K::StringEnd | K::PathEnd) {
                        self.bump()?;
                        let parts = self.parts.finish(mark, &mut self.ranges);
                        let expr = if k == K::Path {
                            Expr::Path(parts)
                        } else {
                            Expr::String {
                                indented: k == K::Indent,
                                parts,
                            }
                        };
                        value = Some(self.node(s, expr));
                    } else {
                        push!(Fragment(s, k, mark));
                        match kind {
                            K::Text | K::Escape => {
                                let token = self.bump()?;
                                self.parts.pending.push(if kind == K::Text {
                                    Part::Literal(token)
                                } else {
                                    Part::Escape(token)
                                });
                            }
                            K::Interpolation => {
                                self.bump()?;
                                push!(Interpolated(start, false));
                                child!(Expression);
                            }
                            _ => return Err(self.expected("a literal fragment or interpolation")),
                        }
                    }
                }
                Interpolated(s, attr) => {
                    self.expect(K::RBrace, "`}` after interpolation")?;
                    let value = take!();
                    if attr {
                        self.attrs.pending.push(Attr::Dynamic {
                            span: self.span(s),
                            value,
                        });
                    } else {
                        self.parts.pending.push(Part::Interpolation { value });
                    }
                }
                Attribute => match kind {
                    K::Ident | K::Or => {
                        let name = self.bump()?;
                        self.attrs.pending.push(Attr::Ident(name));
                    }
                    K::Quote => {
                        push!(Quoted);
                        push!(Simple);
                    }
                    K::Interpolation => {
                        self.bump()?;
                        push!(Interpolated(start, true));
                        child!(Expression);
                    }
                    _ => return Err(self.expected("an attribute name")),
                },
                Quoted => self.attrs.pending.push(Attr::Quoted(take!())),
                PathTail(s, base, mark, has) => {
                    if self.eat(K::Dot)? {
                        push!(PathTail(s, base, mark, has));
                        push!(Attribute);
                    } else {
                        let path = self.attrs.finish(mark, &mut self.ranges);
                        if has {
                            value = Some(self.node(s, Expr::HasAttr { base, path }));
                        } else if self.eat(K::Or)? {
                            push!(Fallback(s, base, path));
                            child!(Select);
                        } else {
                            value = Some(self.node(
                                s,
                                Expr::Select {
                                    base,
                                    path,
                                    default: None,
                                },
                            ));
                        }
                    }
                }
                Fallback(s, base, path) => {
                    let default = Some(take!());
                    value = Some(self.node(
                        s,
                        Expr::Select {
                            base,
                            path,
                            default,
                        },
                    ));
                }
                Bindings(s, k, mark) => {
                    let stop = if k == K::In { K::In } else { K::RBrace };
                    if self.eat(stop)? {
                        let bindings = self.bindings.finish(mark, &mut self.ranges);
                        if k == K::In {
                            push!(Let(s, bindings));
                            push!(Expression);
                        } else if k == K::Let {
                            value = Some(self.node(s, Expr::LegacyLet(bindings)));
                        } else {
                            value = Some(self.node(
                                s,
                                Expr::Set {
                                    recursive: k == K::Rec,
                                    bindings,
                                },
                            ));
                        }
                    } else {
                        if kind == K::Eof {
                            return Err(self.expected(if k == K::In { "`in`" } else { "`}`" }));
                        }
                        push!(Bindings(s, k, mark));
                        if self.eat(K::Inherit)? {
                            if self.eat(K::LParen)? {
                                push!(InheritSource);
                                child!(Expression);
                            } else {
                                push!(Inherit(None, self.attrs.pending.len()));
                            }
                        } else {
                            push!(AssignPath(self.attrs.pending.len()));
                            push!(Attribute);
                        }
                    }
                }
                AssignPath(mark) => {
                    if self.eat(K::Dot)? {
                        push!(AssignPath(mark));
                        push!(Attribute);
                    } else {
                        self.expect(K::Assign, "`=` after attribute path")?;
                        push!(Assign(self.attrs.finish(mark, &mut self.ranges)));
                        child!(Expression);
                    }
                }
                Assign(path) => {
                    self.expect(K::Semi, "`;` after binding")?;
                    self.bindings.pending.push(Binding::Assign {
                        path,
                        value: take!(),
                    });
                }
                InheritSource => {
                    self.expect(K::RParen, "`)` after inherit source")?;
                    push!(Inherit(Some(take!()), self.attrs.pending.len()));
                }
                Inherit(from, mark) => {
                    if self.eat(K::Semi)? {
                        let names = self.attrs.finish(mark, &mut self.ranges);
                        self.bindings.pending.push(Binding::Inherit { from, names });
                    } else {
                        if matches!(kind, K::RBrace | K::In | K::Eof) {
                            return Err(self.expected("`;` after inherit"));
                        }
                        push!(Inherit(from, mark));
                        push!(Attribute);
                    }
                }
            }
        }
        value.ok_or_else(|| self.expected("an expression"))
    }
    fn atom(&mut self) -> Result<NodeId> {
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
            _ => return Err(self.expected("an expression")),
        };
        Ok(self.node(span.start, expr))
    }
}

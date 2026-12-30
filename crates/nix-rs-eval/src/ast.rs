//! Immutable, source-backed syntax. Index an [Ast] with a [NodeId] to
//! retrieve a node, a [Slice] to walk children, or a [Span] to read text.

pub use crate::lexer::BinaryOp;
use crate::Span;
use std::{fmt, marker::PhantomData, num::NonZeroU32, ops::Index};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NodeId(NonZeroU32);
impl NodeId {
    pub(crate) fn index(self) -> usize {
        self.0.get() as usize - 1
    }
}

/// Contiguous children in a typed side arena. The slice only stores an index
/// into the AST's shared range table, keeping node payloads compact.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Slice<T> {
    index: u32,
    marker: PhantomData<fn() -> T>,
}

impl<T> Slice<T> {
    #[inline]
    fn range(self, ranges: &[(u32, u32)]) -> (usize, usize) {
        let (start, end) = ranges[self.index as usize];
        (start as usize, end as usize)
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Node {
    pub span: Span,
    pub expr: Expr,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnaryOp {
    Not,
    Negate,
}

/// Lambda parameter: either a plain name span or a reference to a side-table
/// [Pattern]. Packed into 8 bytes using the high bit of the name's end offset
/// as the pattern tag (source files are limited to 2 GiB).
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Param(u64);

const PARAM_PATTERN_BIT: u64 = 1 << 63;

impl Param {
    #[inline]
    pub const fn name(span: Span) -> Self {
        Self((span.start as u64) | ((span.end as u64) << 32))
    }

    #[inline]
    pub const fn pattern(id: PatternId) -> Self {
        Self(PARAM_PATTERN_BIT | id.0 as u64)
    }

    #[inline]
    pub const fn is_pattern(self) -> bool {
        self.0 & PARAM_PATTERN_BIT != 0
    }

    #[inline]
    pub fn as_name(self) -> Option<Span> {
        if self.is_pattern() {
            None
        } else {
            Some(Span {
                start: self.0 as u32,
                end: (self.0 >> 32) as u32,
            })
        }
    }

    #[inline]
    pub fn as_pattern(self) -> Option<PatternId> {
        self.is_pattern()
            .then_some(PatternId((self.0 & !PARAM_PATTERN_BIT) as u32))
    }
}

impl fmt::Debug for Param {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.as_name() {
            Some(span) => f.debug_tuple("Name").field(&span).finish(),
            None => f
                .debug_tuple("Pattern")
                .field(&self.as_pattern().ok_or(fmt::Error)?)
                .finish(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PatternId(u32);

impl PatternId {
    #[inline]
    pub(crate) fn from_index(index: u32) -> Self {
        Self(index)
    }

    #[inline]
    fn index(self) -> usize {
        self.0 as usize
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Pattern {
    pub alias: Option<Span>,
    pub formals: Slice<Formal>,
    pub ellipsis: bool,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Expr {
    Ident,
    Integer(i64),
    Float(f64),
    Uri,
    SearchPath,
    String {
        indented: bool,
        parts: Slice<Part>,
    },
    Path(Slice<Part>),
    Group(NodeId),
    List(Slice<NodeId>),
    Set {
        recursive: bool,
        bindings: Slice<Binding>,
    },
    /// The historical `let { body = ...; }` form.
    LegacyLet(Slice<Binding>),
    Let {
        bindings: Slice<Binding>,
        body: NodeId,
    },
    With {
        scope: NodeId,
        body: NodeId,
    },
    Assert {
        condition: NodeId,
        body: NodeId,
    },
    If {
        condition: NodeId,
        then_branch: NodeId,
        else_branch: NodeId,
    },
    Lambda {
        param: Param,
        body: NodeId,
    },
    Apply {
        function: NodeId,
        argument: NodeId,
    },
    Select {
        base: NodeId,
        path: Slice<Attr>,
        default: Option<NodeId>,
    },
    HasAttr {
        base: NodeId,
        path: Slice<Attr>,
    },
    Unary {
        op: UnaryOp,
        operand: NodeId,
    },
    Binary {
        op: BinaryOp,
        left: NodeId,
        right: NodeId,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Formal {
    pub name: Span,
    pub default: Option<NodeId>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Binding {
    Assign {
        path: Slice<Attr>,
        value: NodeId,
    },
    Inherit {
        from: Option<NodeId>,
        names: Slice<Attr>,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Attr {
    Ident(Span),
    Quoted(NodeId),
    Dynamic { span: Span, value: NodeId },
}

/// Literal and escape spans preserve spelling.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Part {
    Literal(Span),
    Escape(Span),
    Interpolation { value: NodeId },
}

#[derive(Debug)]
pub struct Ast<'s> {
    pub root: NodeId,
    pub source: &'s str,
    pub(crate) nodes: Nodes,
    pub(crate) ranges: Vec<(u32, u32)>,
    pub(crate) items: Arena<NodeId>,
    pub(crate) parts: Arena<Part>,
    pub(crate) attrs: Arena<Attr>,
    pub(crate) bindings: Arena<Binding>,
    pub(crate) formals: Arena<Formal>,
    pub(crate) patterns: Vec<Pattern>,
}

impl Ast<'_> {
    pub fn nodes(&self) -> &[Node] {
        &self.nodes.0
    }

    #[inline]
    pub fn pattern(&self, id: PatternId) -> &Pattern {
        &self.patterns[id.index()]
    }
}

impl Index<Span> for Ast<'_> {
    type Output = str;
    fn index(&self, span: Span) -> &str {
        span.text(self.source)
    }
}

impl Index<NodeId> for Ast<'_> {
    type Output = Node;
    fn index(&self, id: NodeId) -> &Node {
        &self.nodes[id]
    }
}

impl Index<PatternId> for Ast<'_> {
    type Output = Pattern;
    fn index(&self, id: PatternId) -> &Pattern {
        &self.patterns[id.index()]
    }
}

macro_rules! index_children {
    ($ty:ty, $field:ident) => {
        impl Index<Slice<$ty>> for Ast<'_> {
            type Output = [$ty];
            fn index(&self, slice: Slice<$ty>) -> &[$ty] {
                let (start, end) = slice.range(&self.ranges);
                &self.$field.0[start..end]
            }
        }
    };
}

index_children!(NodeId, items);
index_children!(Part, parts);
index_children!(Attr, attrs);
index_children!(Binding, bindings);
index_children!(Formal, formals);

#[derive(Debug, Default)]
pub(crate) struct Nodes(Vec<Node>);

impl Nodes {
    pub fn alloc(&mut self, node: Node) -> NodeId {
        self.0.push(node);
        let Some(id) = u32::try_from(self.0.len()).ok().and_then(NonZeroU32::new) else {
            unreachable!("AST node ID out of range")
        };
        NodeId(id)
    }
}

impl Index<NodeId> for Nodes {
    type Output = Node;
    fn index(&self, id: NodeId) -> &Node {
        &self.0[id.index()]
    }
}

#[derive(Debug, Default)]
pub(crate) struct Arena<T>(Vec<T>);

/// Save the pending length before descending. Completed inner sequences are
/// moved into the arena first, leaving each outer sequence contiguous.
pub(crate) struct Builder<T> {
    pub pending: Vec<T>,
    pub arena: Arena<T>,
}

impl<T> Default for Builder<T> {
    fn default() -> Self {
        Self {
            pending: Vec::new(),
            arena: Arena(Vec::new()),
        }
    }
}

impl<T> Builder<T> {
    pub fn finish(&mut self, mark: usize, ranges: &mut Vec<(u32, u32)>) -> Slice<T> {
        let start = crate::limits::index32(self.arena.0.len());
        self.arena.0.extend(self.pending.drain(mark..));
        let end = crate::limits::index32(self.arena.0.len());
        let index = crate::limits::index32(ranges.len());
        ranges.push((start, end));
        Slice {
            index,
            marker: PhantomData,
        }
    }
}

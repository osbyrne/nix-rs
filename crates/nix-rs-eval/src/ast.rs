//! Immutable, source-backed syntax. Index an [Ast] with a [NodeId] to
//! retrieve a node, a [Slice] to walk children, or a [Span] to read text.

pub use crate::lexer::BinaryOp;
use crate::Span;
use std::{marker::PhantomData, num::NonZeroU32, ops::Index};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NodeId(NonZeroU32);
impl NodeId {
    pub(crate) fn index(self) -> usize {
        self.0.get() as usize - 1
    }
}

/// Contiguous children in a typed side arena.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Slice<T> {
    start: u32,
    end: u32,
    marker: PhantomData<T>,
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

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Expr {
    Ident,
    CurrentPosition,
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
pub enum Param {
    Name(Span),
    Pattern {
        alias: Option<Span>,
        formals: Slice<Formal>,
        ellipsis: bool,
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
        span: Span,
        path: Slice<Attr>,
        value: NodeId,
    },
    Inherit {
        span: Span,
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

/// Literal and escape spans preserve spelling. Interpolation spans include `${…}`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Part {
    Literal(Span),
    Escape(Span),
    Interpolation { span: Span, value: NodeId },
}

#[derive(Debug)]
pub struct Ast<'s> {
    pub root: NodeId,
    pub source: &'s str,
    pub(crate) nodes: Nodes,
    pub(crate) items: Arena<NodeId>,
    pub(crate) parts: Arena<Part>,
    pub(crate) attrs: Arena<Attr>,
    pub(crate) bindings: Arena<Binding>,
    pub(crate) formals: Arena<Formal>,
}

impl Ast<'_> {
    pub fn nodes(&self) -> &[Node] {
        &self.nodes.0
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

macro_rules! index_children {
    ($ty:ty, $field:ident) => {
        impl Index<Slice<$ty>> for Ast<'_> {
            type Output = [$ty];
            fn index(&self, slice: Slice<$ty>) -> &[$ty] {
                &self.$field[slice]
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
        NodeId(NonZeroU32::new(self.0.len() as u32).unwrap())
    }
}

impl Index<NodeId> for Nodes {
    type Output = Node;
    fn index(&self, id: NodeId) -> &Node {
        &self.0[id.index()]
    }
}

#[derive(Debug)]
pub(crate) struct Arena<T>(Vec<T>);

impl<T> Index<Slice<T>> for Arena<T> {
    type Output = [T];
    fn index(&self, slice: Slice<T>) -> &[T] {
        &self.0[slice.start as usize..slice.end as usize]
    }
}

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
    pub fn finish(&mut self, mark: usize) -> Slice<T> {
        let start = self.arena.0.len() as u32;
        self.arena.0.extend(self.pending.drain(mark..));
        Slice {
            start,
            end: self.arena.0.len() as u32,
            marker: PhantomData,
        }
    }
}

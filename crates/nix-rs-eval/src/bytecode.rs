//! Stack bytecode. Chunk zero is the entry point. Indices and jump targets
//! are zero-based, and jumps are absolute instruction offsets in one chunk.
//! The program owns its constants and can outlive both source and AST.

use crate::{
    ast::{BinaryOp, UnaryOp},
    Span,
};
use std::{fmt::Write, sync::Arc};

/// Index in [Program::strings], shared by names and decoded literal text.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Symbol(pub u32);

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Number {
    Integer(i64),
    Float(f64),
}

#[derive(Debug, Default)]
pub struct Program {
    pub chunks: Vec<Chunk>,
    pub strings: Vec<Arc<str>>,
    pub numbers: Vec<Number>,
    /// Static binding names for printing lambdas, keyed by source byte offset.
    pub lambda_names: std::collections::BTreeMap<u32, Symbol>,
    /// Byte offset of each line, including offset zero.
    pub line_starts: Vec<u32>,
}

#[derive(Debug)]
pub struct Chunk {
    pub kind: ChunkKind,
    /// Number of cells to reserve on entry, including parameters.
    pub locals: u32,
    pub captures: Vec<Capture>,
    pub code: Vec<Op>,
    /// One half-open source range for each instruction, indexed by PC.
    pub spans: Vec<Span>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum ChunkKind {
    Entry,
    Thunk,
    /// Slot zero receives the unforced argument.
    Lambda(Symbol),
    /// Check the argument set on entry. Slot zero holds the original set,
    /// then one slot per formal, in order. Leave absent optional slots empty.
    Pattern {
        alias: Option<Symbol>,
        formals: Vec<Formal>,
        ellipsis: bool,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Formal {
    pub name: Symbol,
    pub optional: bool,
}

/// Reference a cell in the creating frame, even before its initialization.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Capture {
    Local(u32),
    Upvalue(u32),
}

/// Loads push values without forcing. Consumers force only as required
/// (e.g. the callee of Call, the condition of a branch, or the set of Select).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Op {
    Number(u32),
    Text(Symbol),
    Bool(bool),
    CurrentPosition,
    SearchPath(Symbol),
    Local(u32),
    Upvalue(u32),
    Global(Symbol),
    /// Pop a chain. Check static globals first, then lazy sets newest first.
    ResolveWith(Symbol),
    EmptyWith,
    /// Pop the scope thunk and parent chain, push a new persistent chain.
    ExtendWith,
    /// Pop a value into a frame cell. A repeated write updates captured references.
    Init(u32),
    /// Pop a thunk and install it only if the formal was omitted.
    InitDefault(u32),
    Thunk(u32),
    Closure(u32),
    Call,
    Return,
    List(u32),
    NewSet,
    /// Merge the forced `__overrides` field into the set on top of the stack.
    ApplyOverrides,
    Dup,
    /// Pop a lazy value, leaving the updated set on the stack.
    Insert(Symbol),
    /// Pop value and key. Skip null keys, reject contexts and duplicates.
    InsertDynamic,
    /// Pop key and set, push the selected value.
    Select,
    /// Like Select, but on a missing key or non-set jump with both popped.
    TrySelect(u32),
    /// Test membership without forcing the final value.
    HasAttr,
    Unary(UnaryOp),
    /// Strict operators only. String addition unions both contexts.
    Binary(BinaryOp),
    Assert,
    Jump(u32),
    /// Pop a boolean, jump if false.
    JumpIfFalse(u32),
    /// Consume the left boolean. On a short circuit push the result and
    /// jump, otherwise fall through to evaluate and check the right operand.
    AndJump(u32),
    OrJump(u32),
    ImplyJump(u32),
    CheckBool,
    /// Coerce the top value to a string, collecting store references.
    ToStringWithContext,
    /// Coerce without copying paths to the store. Reject string contexts.
    ToPathPart,
    /// Concatenate N strings and union their contexts.
    JoinString(u32),
    /// Join N path parts and resolve relative to the source file.
    JoinPath(u32),
}

impl Program {
    pub fn string(&self, symbol: Symbol) -> &str {
        &self.strings[symbol.0 as usize]
    }

    /// One-based line number for a source byte offset.
    pub fn line(&self, offset: u32) -> usize {
        self.line_starts.partition_point(|&start| start <= offset)
    }

    /// Stable, source-independent dump in allocation order.
    pub fn disassemble(&self) -> String {
        let mut out = String::new();
        for (i, s) in self.strings.iter().enumerate() {
            writeln!(out, "s{i} = {s:?}").unwrap();
        }
        for (i, n) in self.numbers.iter().enumerate() {
            writeln!(out, "n{i} = {n:?}").unwrap();
        }
        for (i, chunk) in self.chunks.iter().enumerate() {
            writeln!(
                out,
                "chunk {i} {:?} locals={} captures={:?}",
                chunk.kind, chunk.locals, chunk.captures
            )
            .unwrap();
            for (pc, (op, span)) in chunk.code.iter().zip(&chunk.spans).enumerate() {
                writeln!(
                    out,
                    "  {pc:04} L{} [{}..{}] {op:?}",
                    self.line(span.start),
                    span.start,
                    span.end
                )
                .unwrap();
            }
        }
        out
    }
}

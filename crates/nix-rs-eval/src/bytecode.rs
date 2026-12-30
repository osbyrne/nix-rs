//! Compact stack bytecode. Chunk zero is the entry point. Instructions are
//! 32-bit words (`opcode: u8`, `argument: 24-bit`), jumps are absolute
//! instruction offsets in [Program::code], and all per-chunk arenas are
//! flattened into [Program].

use crate::{
    ast::{BinaryOp, UnaryOp},
    Span,
};
use std::{fmt, fmt::Write, sync::Arc};

/// Index in [Program::strings], shared by names and decoded literal text.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Symbol(pub u32);

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Number {
    Integer(i64),
    Float(f64),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum OpCode {
    SmallInt = 0,
    Number,
    Text,
    Bool,
    CurrentPosition,
    SearchPath,
    Local,
    Upvalue,
    Global,
    ResolveWith,
    EmptyWith,
    ExtendWith,
    Init,
    InitDefault,
    Thunk,
    Closure,
    Call,
    TailCall,
    Return,
    List,
    NewSet,
    ApplyOverrides,
    Dup,
    Insert,
    InsertDynamic,
    Select,
    TrySelect,
    HasAttr,
    Unary,
    Binary,
    Assert,
    Jump,
    JumpIfFalse,
    AndJump,
    OrJump,
    ImplyJump,
    CheckBool,
    ToStringWithContext,
    ToPathPart,
    JoinString,
    JoinPath,
    SelectConst,
    TrySelectConst,
    HasAttrConst,
    LoadLocalSelect,
    ApplyThunk,
    SelectThunk,
    PathConst,
    CheckSetJump,
    FinishSet,
}

impl OpCode {
    fn from_u8(value: u8) -> Self {
        use OpCode::*;
        // Ordered exactly like the enum declaration above.
        const ALL: [OpCode; 50] = [
            SmallInt,
            Number,
            Text,
            Bool,
            CurrentPosition,
            SearchPath,
            Local,
            Upvalue,
            Global,
            ResolveWith,
            EmptyWith,
            ExtendWith,
            Init,
            InitDefault,
            Thunk,
            Closure,
            Call,
            TailCall,
            Return,
            List,
            NewSet,
            ApplyOverrides,
            Dup,
            Insert,
            InsertDynamic,
            Select,
            TrySelect,
            HasAttr,
            Unary,
            Binary,
            Assert,
            Jump,
            JumpIfFalse,
            AndJump,
            OrJump,
            ImplyJump,
            CheckBool,
            ToStringWithContext,
            ToPathPart,
            JoinString,
            JoinPath,
            SelectConst,
            TrySelectConst,
            HasAttrConst,
            LoadLocalSelect,
            ApplyThunk,
            SelectThunk,
            PathConst,
            CheckSetJump,
            FinishSet,
        ];
        ALL[value as usize]
    }

}

const ARG_BITS: u32 = 24;
const ARG_MASK: u32 = (1 << ARG_BITS) - 1;
const OP_SHIFT: u32 = ARG_BITS;
const SMALL_INT_MIN: i32 = -(1 << (ARG_BITS - 1));
const SMALL_INT_MAX: i32 = (1 << (ARG_BITS - 1)) - 1;

/// One packed instruction word. The opcode occupies the high 8 bits and the
/// argument (or signed 24-bit immediate) the low 24 bits.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Instr(u32);

/// Historical name for [Instr].
pub type Op = Instr;

impl Instr {
    #[inline]
    pub const fn new(op: OpCode, arg: u32) -> Self {
        debug_assert!(arg <= ARG_MASK);
        Self(((op as u32) << OP_SHIFT) | (arg & ARG_MASK))
    }

    #[inline]
    pub fn from_raw(raw: u32) -> Self {
        Self(raw)
    }

    #[inline]
    pub const fn raw(self) -> u32 {
        self.0
    }

    #[inline]
    pub fn opcode(self) -> OpCode {
        OpCode::from_u8((self.0 >> OP_SHIFT) as u8)
    }

    #[inline]
    pub const fn arg(self) -> u32 {
        self.0 & ARG_MASK
    }

    /// Sign-extended argument, for `SmallInt` and signed immediates.
    #[inline]
    pub const fn signed_arg(self) -> i32 {
        ((self.arg() << 8) as i32) >> 8
    }

    #[inline]
    pub fn bool(flag: bool) -> Self {
        Self::new(OpCode::Bool, flag as u32)
    }

    #[inline]
    pub fn small_int(value: i32) -> Self {
        debug_assert!((SMALL_INT_MIN..=SMALL_INT_MAX).contains(&value));
        Self::new(OpCode::SmallInt, (value as u32) & ARG_MASK)
    }

    #[allow(non_snake_case)]
    pub fn Number(index: u32) -> Self {
        Self::new(OpCode::Number, index)
    }
    #[allow(non_snake_case)]
    pub fn Text(symbol: Symbol) -> Self {
        Self::new(OpCode::Text, symbol.0)
    }
    #[allow(non_snake_case)]
    pub fn CurrentPosition() -> Self {
        Self::new(OpCode::CurrentPosition, 0)
    }
    #[allow(non_snake_case)]
    pub fn SearchPath(symbol: Symbol) -> Self {
        Self::new(OpCode::SearchPath, symbol.0)
    }
    #[allow(non_snake_case)]
    pub fn Local(slot: u32) -> Self {
        Self::new(OpCode::Local, slot)
    }
    #[allow(non_snake_case)]
    pub fn Upvalue(index: u32) -> Self {
        Self::new(OpCode::Upvalue, index)
    }
    #[allow(non_snake_case)]
    pub fn Global(symbol: Symbol) -> Self {
        Self::new(OpCode::Global, symbol.0)
    }
    #[allow(non_snake_case)]
    pub fn ResolveWith(symbol: Symbol) -> Self {
        Self::new(OpCode::ResolveWith, symbol.0)
    }
    #[allow(non_snake_case)]
    pub const fn EmptyWith() -> Self {
        Self::new(OpCode::EmptyWith, 0)
    }
    #[allow(non_snake_case)]
    pub const fn ExtendWith() -> Self {
        Self::new(OpCode::ExtendWith, 0)
    }
    #[allow(non_snake_case)]
    pub fn Init(slot: u32) -> Self {
        Self::new(OpCode::Init, slot)
    }
    #[allow(non_snake_case)]
    pub fn InitDefault(slot: u32) -> Self {
        Self::new(OpCode::InitDefault, slot)
    }
    #[allow(non_snake_case)]
    pub fn Thunk(chunk: u32) -> Self {
        Self::new(OpCode::Thunk, chunk)
    }
    #[allow(non_snake_case)]
    pub fn Closure(chunk: u32) -> Self {
        Self::new(OpCode::Closure, chunk)
    }
    #[allow(non_snake_case)]
    pub const fn Call() -> Self {
        Self::new(OpCode::Call, 0)
    }
    #[allow(non_snake_case)]
    pub const fn TailCall() -> Self {
        Self::new(OpCode::TailCall, 0)
    }
    #[allow(non_snake_case)]
    pub const fn Return() -> Self {
        Self::new(OpCode::Return, 0)
    }
    #[allow(non_snake_case)]
    pub fn List(count: u32) -> Self {
        Self::new(OpCode::List, count)
    }
    #[allow(non_snake_case)]
    pub const fn FinishSet() -> Self { Self::new(OpCode::FinishSet, 0) }
    #[allow(non_snake_case)]
    pub const fn NewSet() -> Self {
        Self::new(OpCode::NewSet, 0)
    }
    #[allow(non_snake_case)]
    pub const fn ApplyOverrides() -> Self {
        Self::new(OpCode::ApplyOverrides, 0)
    }
    #[allow(non_snake_case)]
    pub const fn Dup() -> Self {
        Self::new(OpCode::Dup, 0)
    }
    #[allow(non_snake_case)]
    pub fn Insert(symbol: Symbol) -> Self {
        Self::new(OpCode::Insert, symbol.0)
    }
    #[allow(non_snake_case)]
    pub const fn InsertDynamic() -> Self {
        Self::new(OpCode::InsertDynamic, 0)
    }
    #[allow(non_snake_case)]
    pub const fn Select() -> Self {
        Self::new(OpCode::Select, 0)
    }
    #[allow(non_snake_case)]
    pub fn TrySelect(target: u32) -> Self {
        Self::new(OpCode::TrySelect, target)
    }
    #[allow(non_snake_case)]
    pub const fn HasAttr() -> Self {
        Self::new(OpCode::HasAttr, 0)
    }
    #[allow(non_snake_case)]
    pub fn Unary(op: UnaryOp) -> Self {
        Self::new(OpCode::Unary, encode_unary(op))
    }
    #[allow(non_snake_case)]
    pub fn Binary(op: BinaryOp) -> Self {
        Self::new(OpCode::Binary, encode_binary(op))
    }
    #[allow(non_snake_case)]
    pub const fn Assert() -> Self {
        Self::new(OpCode::Assert, 0)
    }
    #[allow(non_snake_case)]
    pub fn Jump(target: u32) -> Self {
        Self::new(OpCode::Jump, target)
    }
    #[allow(non_snake_case)]
    pub fn JumpIfFalse(target: u32) -> Self {
        Self::new(OpCode::JumpIfFalse, target)
    }
    #[allow(non_snake_case)]
    pub fn AndJump(target: u32) -> Self {
        Self::new(OpCode::AndJump, target)
    }
    #[allow(non_snake_case)]
    pub fn OrJump(target: u32) -> Self {
        Self::new(OpCode::OrJump, target)
    }
    #[allow(non_snake_case)]
    pub fn ImplyJump(target: u32) -> Self {
        Self::new(OpCode::ImplyJump, target)
    }
    #[allow(non_snake_case)]
    pub const fn CheckBool() -> Self {
        Self::new(OpCode::CheckBool, 0)
    }
    #[allow(non_snake_case)]
    pub const fn ToStringWithContext() -> Self {
        Self::new(OpCode::ToStringWithContext, 0)
    }
    #[allow(non_snake_case)]
    pub const fn ToPathPart() -> Self {
        Self::new(OpCode::ToPathPart, 0)
    }
    #[allow(non_snake_case)]
    pub fn JoinString(count: u32) -> Self {
        Self::new(OpCode::JoinString, count)
    }
    #[allow(non_snake_case)]
    pub fn JoinPath(count: u32) -> Self {
        Self::new(OpCode::JoinPath, count)
    }
    #[allow(non_snake_case)]
    pub fn SelectConst(symbol: Symbol) -> Self {
        Self::new(OpCode::SelectConst, symbol.0)
    }
    #[allow(non_snake_case)]
    pub fn TrySelectConst(index: u32) -> Self {
        Self::new(OpCode::TrySelectConst, index)
    }
    #[allow(non_snake_case)]
    pub fn HasAttrConst(symbol: Symbol) -> Self {
        Self::new(OpCode::HasAttrConst, symbol.0)
    }
    #[allow(non_snake_case)]
    pub fn LoadLocalSelect(index: u32) -> Self {
        Self::new(OpCode::LoadLocalSelect, index)
    }
    #[allow(non_snake_case)]
    pub const fn ApplyThunk() -> Self {
        Self::new(OpCode::ApplyThunk, 0)
    }
    #[allow(non_snake_case)]
    pub fn SelectThunk(symbol: Symbol) -> Self {
        Self::new(OpCode::SelectThunk, symbol.0)
    }
    #[allow(non_snake_case)]
    pub fn PathConst(index: u32) -> Self {
        Self::new(OpCode::PathConst, index)
    }
    #[allow(non_snake_case)]
    pub fn CheckSetJump(target: u32) -> Self {
        Self::new(OpCode::CheckSetJump, target)
    }
}

impl fmt::Debug for Instr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let op = self.opcode();
        match op {
            OpCode::SmallInt => write!(f, "SmallInt({})", self.signed_arg()),
            OpCode::Bool => write!(f, "Bool({})", self.arg() != 0),
            OpCode::Unary => match decode_unary(self.arg()) {
                Some(u) => write!(f, "Unary({u:?})"),
                None => write!(f, "Unary({})", self.arg()),
            },
            OpCode::Binary => match decode_binary(self.arg()) {
                Some(b) => write!(f, "Binary({b:?})"),
                None => write!(f, "Binary({})", self.arg()),
            },
            _ if is_unit_op(op) => write!(f, "{op:?}"),
            _ => write!(f, "{op:?}({})", self.arg()),
        }
    }
}

fn is_unit_op(op: OpCode) -> bool {
    matches!(
        op,
        OpCode::CurrentPosition
            | OpCode::EmptyWith
            | OpCode::ExtendWith
            | OpCode::Call
            | OpCode::TailCall
            | OpCode::Return
            | OpCode::FinishSet
            | OpCode::NewSet
            | OpCode::ApplyOverrides
            | OpCode::Dup
            | OpCode::InsertDynamic
            | OpCode::Select
            | OpCode::HasAttr
            | OpCode::Assert
            | OpCode::CheckBool
            | OpCode::ToStringWithContext
            | OpCode::ToPathPart
            | OpCode::ApplyThunk
    )
}

fn encode_unary(op: UnaryOp) -> u32 {
    match op {
        UnaryOp::Not => 0,
        UnaryOp::Negate => 1,
    }
}

pub(crate) fn decode_unary(arg: u32) -> Option<UnaryOp> {
    Some(match arg {
        0 => UnaryOp::Not,
        1 => UnaryOp::Negate,
        _ => return None,
    })
}

fn encode_binary(op: BinaryOp) -> u32 {
    use BinaryOp::*;
    match op {
        PipeInto => 0,
        PipeFrom => 1,
        Imply => 2,
        Or => 3,
        And => 4,
        Equal => 5,
        NotEqual => 6,
        Less => 7,
        LessEqual => 8,
        Greater => 9,
        GreaterEqual => 10,
        Update => 11,
        Add => 12,
        Subtract => 13,
        Multiply => 14,
        Divide => 15,
        Concat => 16,
    }
}

pub(crate) fn decode_binary(arg: u32) -> Option<BinaryOp> {
    use BinaryOp::*;
    Some(match arg {
        0 => PipeInto,
        1 => PipeFrom,
        2 => Imply,
        3 => Or,
        4 => And,
        5 => Equal,
        6 => NotEqual,
        7 => Less,
        8 => LessEqual,
        9 => Greater,
        10 => GreaterEqual,
        11 => Update,
        12 => Add,
        13 => Subtract,
        14 => Multiply,
        15 => Divide,
        16 => Concat,
        _ => return None,
    })
}

#[derive(Debug, Default)]
pub struct Program {
    pub chunks: Vec<Chunk>,
    pub code: Vec<Instr>,
    pub captures: Vec<Capture>,
    pub formals: Vec<Formal>,
    pub strings: Vec<Arc<str>>,
    pub numbers: Vec<Number>,
    pub path_constants: Vec<Symbol>,
    /// `(symbol, absolute target pc)` for `TrySelectConst` instructions.
    pub try_consts: Vec<(Symbol, u32)>,
    /// `(local slot, symbol)` for `LoadLocalSelect` instructions.
    pub local_selects: Vec<(u32, Symbol)>,
    /// Sparse run-length encoded `(absolute pc, source byte offset)` pairs.
    pub spans: Vec<(u32, u32)>,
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
    pub code_start: u32,
    pub code_len: u32,
    pub captures_start: u32,
    pub captures_len: u32,
    pub spans_start: u32,
    pub spans_len: u32,
}

impl Chunk {
    #[inline]
    pub fn code<'a>(&self, program: &'a Program) -> &'a [Instr] {
        let start = self.code_start as usize;
        &program.code[start..start + self.code_len as usize]
    }

    #[inline]
    pub fn captures<'a>(&self, program: &'a Program) -> &'a [Capture] {
        let start = self.captures_start as usize;
        &program.captures[start..start + self.captures_len as usize]
    }

    #[inline]
    pub fn spans<'a>(&self, program: &'a Program) -> &'a [(u32, u32)] {
        let start = self.spans_start as usize;
        &program.spans[start..start + self.spans_len as usize]
    }

    #[inline]
    pub fn formals<'a>(&self, program: &'a Program) -> &'a [Formal] {
        match self.kind {
            ChunkKind::Pattern {
                formals_start,
                formals_len,
                ..
            } => {
                let start = formals_start as usize;
                &program.formals[start..start + formals_len as usize]
            }
            _ => &[],
        }
    }

    #[inline]
    pub fn formals_range(&self) -> (usize, usize) {
        match self.kind {
            ChunkKind::Pattern {
                formals_start,
                formals_len,
                ..
            } => (formals_start as usize, formals_len as usize),
            _ => (0, 0),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChunkKind {
    Entry,
    Thunk,
    /// Slot zero receives the unforced argument.
    Lambda(Symbol),
    /// Check the argument set on entry. Slot zero holds the original set,
    /// then one slot per formal, in order. Leave absent optional slots empty.
    Pattern {
        alias: Option<Symbol>,
        formals_start: u32,
        formals_len: u32,
        ellipsis: bool,
    },
}

/// Packed capture descriptor: the high bit selects `Upvalue` instead of `Local`.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Capture(u32);

const CAPTURE_UPVALUE: u32 = 1 << 31;

impl Capture {
    #[allow(non_snake_case)]
    #[inline]
    pub const fn Local(slot: u32) -> Self {
        Self(slot)
    }

    #[allow(non_snake_case)]
    #[inline]
    pub const fn Upvalue(index: u32) -> Self {
        Self(index | CAPTURE_UPVALUE)
    }

    #[inline]
    pub const fn is_upvalue(self) -> bool {
        self.0 & CAPTURE_UPVALUE != 0
    }

    #[inline]
    pub const fn index(self) -> u32 {
        self.0 & !CAPTURE_UPVALUE
    }

    #[inline]
    pub const fn local_slot(self) -> Option<u32> {
        if self.is_upvalue() {
            None
        } else {
            Some(self.0)
        }
    }

    #[inline]
    pub const fn upvalue_index(self) -> Option<u32> {
        if self.is_upvalue() {
            Some(self.0 & !CAPTURE_UPVALUE)
        } else {
            None
        }
    }
}

impl fmt::Debug for Capture {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.local_slot() {
            Some(slot) => write!(f, "Local({slot})"),
            None => write!(f, "Upvalue({})", self.index()),
        }
    }
}

impl From<Capture> for u32 {
    #[inline]
    fn from(value: Capture) -> Self {
        value.0
    }
}

/// Packed formal descriptor: 31-bit symbol index plus an optional flag.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Formal(u32);

const FORMAL_OPTIONAL: u32 = 1 << 31;

impl Formal {
    #[inline]
    pub const fn new(name: Symbol, optional: bool) -> Self {
        Self(name.0 | if optional { FORMAL_OPTIONAL } else { 0 })
    }

    #[inline]
    pub const fn name(self) -> Symbol {
        Symbol(self.0 & !FORMAL_OPTIONAL)
    }

    #[inline]
    pub const fn optional(self) -> bool {
        self.0 & FORMAL_OPTIONAL != 0
    }
}

impl fmt::Debug for Formal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Formal")
            .field("name", &self.name())
            .field("optional", &self.optional())
            .finish()
    }
}

impl Program {
    #[inline]
    pub fn string(&self, symbol: Symbol) -> &str {
        &self.strings[symbol.0 as usize]
    }

    /// One-based line number for a source byte offset.
    pub fn line(&self, offset: u32) -> usize {
        self.line_starts.partition_point(|&start| start <= offset)
    }

    /// Source byte offset for an instruction at an absolute program PC.
    #[inline]
    pub fn offset_at(&self, pc: u32) -> u32 {
        match self.spans.binary_search_by_key(&pc, |&(at, _)| at) {
            Ok(index) => self.spans[index].1,
            Err(0) => 0,
            Err(index) => self.spans[index - 1].1,
        }
    }

    /// Span for an instruction. Only the start offset is retained; end equals
    /// start because bytecode consumers need positions, not source ranges.
    #[inline]
    pub fn span_at(&self, pc: u32) -> Span {
        let start = self.offset_at(pc);
        Span { start, end: start }
    }

    /// Stable, source-independent dump in allocation order.
    pub fn disassemble(&self) -> String {
        let mut out = String::new();
        for (i, s) in self.strings.iter().enumerate() {
            writeln!(out, "s{i} = {s:?}")
                .unwrap_or_else(|_| unreachable!("formatting into String"));
        }
        for (i, n) in self.numbers.iter().enumerate() {
            writeln!(out, "n{i} = {n:?}")
                .unwrap_or_else(|_| unreachable!("formatting into String"));
        }
        for (i, chunk) in self.chunks.iter().enumerate() {
            writeln!(
                out,
                "chunk {i} {:?} locals={} captures={:?}",
                chunk.kind,
                chunk.locals,
                chunk.captures(self)
            )
            .unwrap_or_else(|_| unreachable!("formatting into String"));
            for (offset, op) in chunk.code(self).iter().enumerate() {
                let pc = chunk.code_start as usize + offset;
                let span = self.span_at(crate::limits::index32(pc));
                writeln!(
                    out,
                    "  {pc:04} L{} [{}..{}] {op:?}",
                    self.line(span.start),
                    span.start,
                    span.end
                )
                .unwrap_or_else(|_| unreachable!("formatting into String"));
            }
        }
        out
    }
}

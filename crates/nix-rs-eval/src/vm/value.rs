//! Only positive NaN encodings are used as tags. Canonicalizing numeric NaNs
//! to a negative quiet NaN preserves infinities, subnormals and both zeros.
use super::{ArenaId, Builtin, Result, SharedHeap, WorkerVm};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(transparent)]
pub(super) struct Value(pub(super) u64);

const MASK: u64 = (1 << 48) - 1;

#[derive(Clone, Copy, Debug, PartialEq)]
pub(super) enum Kind {
    Null,
    Bool(bool),
    Int(i64),
    Float(f64),
    String(ArenaId),
    Path(ArenaId),
    List(ArenaId),
    Set(ArenaId),
    Closure(ArenaId),
    Thunk(ArenaId),
    With(ArenaId),
    Builtin(Builtin),
    Partial(Builtin, ArenaId),
}

#[allow(non_snake_case, non_upper_case_globals)]
impl Value {
    const fn tagged(tag: u64, payload: u64) -> Self {
        debug_assert!(payload <= MASK);
        Self((tag << 48) | payload)
    }

    pub(super) const EMPTY: Self = Self::tagged(0x7fff, 0);
    pub(super) const Null: Self = Self::tagged(0x7ff1, 0);
    pub(super) fn Bool(b: bool) -> Self {
        Self::tagged(0x7ff2, b as u64)
    }
    pub(super) fn Float(f: f64) -> Self {
        Self(if f.is_nan() {
            0xfff8_0000_0000_0000
        } else {
            f.to_bits()
        })
    }
    pub(super) fn integer(i: i64, heap: &SharedHeap, worker: usize) -> Self {
        if i << 16 >> 16 == i {
            Self::tagged(0x7ff3, i as u64 & MASK)
        } else {
            Self::tagged(0x7ff4, heap.integers.push(worker, i).0)
        }
    }
    pub(super) fn String(id: ArenaId) -> Self {
        Self::tagged(0x7ff5, id.0)
    }
    // A plain interned string can be reused as a key without hashing it
    // again. The high payload bit lies outside the 40-bit arena handle.
    pub(super) fn symbol(sym: super::SymId) -> Self {
        Self::tagged(0x7ff5, (1 << 47) | sym.string().0)
    }
    pub(super) fn as_symbol(self) -> Option<super::SymId> {
        (self.0 >> 47 == (0x7ff5 << 1 | 1))
            .then(|| super::SymId::new(ArenaId(self.0 & (MASK >> 1))))
    }
    pub(super) fn Path(id: ArenaId) -> Self {
        Self::tagged(0x7ff6, id.0)
    }
    pub(super) fn List(id: ArenaId) -> Self {
        Self::tagged(0x7ff7, id.0)
    }
    pub(super) fn Set(id: ArenaId) -> Self {
        Self::tagged(0x7ff8, id.0)
    }
    pub(super) fn Closure(id: ArenaId) -> Self {
        Self::tagged(0x7ff9, id.0)
    }
    pub(super) fn Thunk(id: ArenaId) -> Self {
        Self::tagged(0x7ffa, id.0)
    }
    #[inline]
    pub(super) fn as_thunk(self) -> Option<ArenaId> {
        (self.0 >> 48 == 0x7ffa).then_some(ArenaId(self.0 & MASK))
    }
    pub(super) fn With(id: ArenaId) -> Self {
        Self::tagged(0x7ffb, id.0)
    }
    pub(super) fn Builtin(b: Builtin) -> Self {
        Self::tagged(0x7ffc, b as u64)
    }
    pub(super) fn Partial(b: Builtin, id: ArenaId) -> Self {
        Self::tagged(0x7ffd, id.0 << 8 | b as u64)
    }
    pub(super) fn cell(id: ArenaId) -> Self {
        Self::tagged(0x7ffe, id.0)
    }
    pub(super) fn as_cell(self) -> Option<ArenaId> {
        (self.0 >> 48 == 0x7ffe).then_some(ArenaId(self.0 & MASK))
    }
    pub(super) fn boolean(self) -> Result<bool> {
        if self.0 >> 48 == 0x7ff2 {
            Ok(self.0 & 1 != 0)
        } else {
            Err("expected a Boolean".into())
        }
    }
    pub(super) fn set(self) -> Result<ArenaId> {
        if self.0 >> 48 == 0x7ff8 {
            Ok(ArenaId(self.0 & MASK))
        } else {
            Err("expected an attribute set".into())
        }
    }
    #[inline]
    pub(super) fn kind(self, heap: &SharedHeap) -> Kind {
        let p = self.0 & MASK;
        match self.0 >> 48 {
            0x7ff1 => Kind::Null,
            0x7ff2 => Kind::Bool(p != 0),
            0x7ff3 => Kind::Int((p << 16) as i64 >> 16),
            0x7ff4 => Kind::Int(*heap.integers.get(ArenaId(p))),
            0x7ff5 => Kind::String(ArenaId(p & (MASK >> 1))),
            0x7ff6 => Kind::Path(ArenaId(p)),
            0x7ff7 => Kind::List(ArenaId(p)),
            0x7ff8 => Kind::Set(ArenaId(p)),
            0x7ff9 => Kind::Closure(ArenaId(p)),
            0x7ffa => Kind::Thunk(ArenaId(p)),
            0x7ffb => Kind::With(ArenaId(p)),
            0x7ffc => Kind::Builtin(Builtin::from_u8(p as u8)),
            0x7ffd => Kind::Partial(Builtin::from_u8(p as u8), ArenaId(p >> 8)),
            0x7ffe | 0x7fff => unreachable!("internal local escaped"),
            _ => Kind::Float(f64::from_bits(self.0)),
        }
    }
}

impl WorkerVm<'_, '_> {
    #[inline]
    pub(super) fn int(&self, i: i64) -> Value {
        Value::integer(i, &self.shared.heap, self.worker_id)
    }
}

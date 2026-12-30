//! Evaluation-wide symbol table. Each bucket is an append-only chain.
//! Readers see immutable entries after an Acquire load. A losing writer
//! searches the new prefix again, so a spelling always has one canonical id.
use super::{heap::ShardedArena, ArenaId, AttrBuilder, NixString, SharedHeap, Value};
use std::cmp::Ordering;
use std::hash::{BuildHasher, RandomState};
use std::sync::{
    atomic::{AtomicU64, Ordering as Memory},
    Arc,
};

#[derive(Copy, Clone, PartialEq, Eq, Debug)]
pub(super) struct SymId(u32);

impl SymId {
    fn new(id: ArenaId) -> Self {
        assert!(id.index() < 1 << 26, "symbol index limit");
        Self((id.shard() as u32) << 26 | id.index() as u32)
    }
    pub(super) fn string(self) -> ArenaId {
        ArenaId::new((self.0 >> 26) as usize, (self.0 & 0x3ff_ffff) as usize)
    }
}

pub(super) struct Interner {
    hash: RandomState,
    buckets: Box<[AtomicU64]>,
    links: ShardedArena<(SymId, u64)>,
}

impl Interner {
    pub(super) fn new(workers: usize) -> Self {
        Self {
            hash: RandomState::new(),
            buckets: (0..16384).map(|_| AtomicU64::new(0)).collect(),
            links: ShardedArena::new(workers),
        }
    }
}

pub(super) type Attrs = Box<[(SymId, Value)]>;

impl SharedHeap {
    pub(super) fn intern(&self, worker: usize, name: &str) -> SymId {
        self.intern_with(worker, name, || Arc::from(name))
    }

    pub(super) fn intern_with(
        &self,
        worker: usize,
        name: &str,
        make: impl FnOnce() -> Arc<str>,
    ) -> SymId {
        let table = &self.symbols;
        let bucket = &table.buckets[table.hash.hash_one(name) as usize & (table.buckets.len() - 1)];
        let mut head = bucket.load(Memory::Acquire);
        let mut stop = 0;
        let mut make = Some(make);
        let mut candidate = None;
        loop {
            let mut cur = head;
            while cur != stop {
                let &(sym, next) = table.links.get(ArenaId(cur - 1));
                if &**self.name(sym) == name {
                    return sym;
                }
                cur = next;
            }
            let sym = *candidate.get_or_insert_with(|| {
                SymId::new(
                    self.strings
                        .push(worker, NixString::plain(make.take().unwrap()())),
                )
            });
            let link = table.links.push(worker, (sym, head));
            match bucket.compare_exchange(head, link.0 + 1, Memory::Release, Memory::Acquire) {
                Ok(_) => return sym,
                Err(actual) => {
                    stop = head;
                    head = actual;
                }
            }
        }
    }

    #[inline]
    pub(super) fn name(&self, sym: SymId) -> &Arc<str> {
        &self.strings.get(sym.string()).text
    }
    pub(super) fn freeze(&self, worker: usize, set: AttrBuilder) -> Attrs {
        set.into_iter()
            .map(|(name, v)| (self.intern_with(worker, &name, || name.clone()), v))
            .collect()
    }
    pub(super) fn attrs(&self, id: ArenaId) -> AttrView<'_> {
        AttrView {
            heap: self,
            entries: self.sets.get(id),
        }
    }
}

/// Storage order is lexical, independent of symbol allocation races.
/// This is also the traversal order for rendering and deterministic errors.
#[derive(Clone, Copy)]
pub(super) struct AttrView<'a> {
    heap: &'a SharedHeap,
    pub(super) entries: &'a [(SymId, Value)],
}

impl<'a> AttrView<'a> {
    pub(super) fn len(self) -> usize {
        self.entries.len()
    }
    pub(super) fn get(self, name: &str) -> Option<&'a Value> {
        let i = self
            .entries
            .binary_search_by(|&(s, _)| self.heap.name(s).as_ref().cmp(name))
            .ok()?;
        Some(&self.entries[i].1)
    }
    pub(super) fn get_sym(self, key: SymId) -> Option<&'a Value> {
        if self.len() <= 12 {
            self.entries.iter().find(|x| x.0 == key).map(|x| &x.1)
        } else {
            self.get(self.heap.name(key))
        }
    }
    pub(super) fn contains_key(self, name: &str) -> bool {
        self.get(name).is_some()
    }
    pub(super) fn iter(
        self,
    ) -> impl DoubleEndedIterator<Item = (&'a Arc<str>, &'a Value)> + ExactSizeIterator {
        self.entries
            .iter()
            .map(move |(k, v)| (self.heap.name(*k), v))
    }
    pub(super) fn keys(self) -> impl DoubleEndedIterator<Item = &'a Arc<str>> {
        self.iter().map(|(k, _)| k)
    }
    pub(super) fn values(self) -> impl DoubleEndedIterator<Item = &'a Value> + ExactSizeIterator {
        self.entries.iter().map(|(_, v)| v)
    }
    pub(super) fn to_builder(self) -> AttrBuilder {
        self.iter().map(|(k, &v)| (k.clone(), v)).collect()
    }
    pub(super) fn merge(self, other: Self) -> Attrs {
        let (mut a, mut b) = (self.entries, other.entries);
        let mut out = Vec::with_capacity(a.len() + b.len());
        while let (Some(x), Some(y)) = (a.first(), b.first()) {
            match self.heap.name(x.0).cmp(self.heap.name(y.0)) {
                Ordering::Less => {
                    out.push(*x);
                    a = &a[1..];
                }
                Ordering::Equal => {
                    out.push(*y);
                    a = &a[1..];
                    b = &b[1..];
                }
                Ordering::Greater => {
                    out.push(*y);
                    b = &b[1..];
                }
            }
        }
        out.extend_from_slice(a);
        out.extend_from_slice(b);
        out.into_boxed_slice()
    }
}

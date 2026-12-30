use super::*;
use crate::hash::encode_hex_buf;
use crate::{Hash, Sha256Digest};
use sha2::{Digest, Sha256};
use std::io;

/// Ordinary outputs share a hash. Fixed outputs are identified independently
/// of their build recipes. Dynamic and floating inputs may need realization.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum HashModulo {
    Regular(Hash),
    Fixed(BTreeMap<String, Hash>),
    Deferred,
}

/// Reusable cache of unmasked `hashDerivationModulo` results keyed by derivation store path.
#[derive(Clone, Debug, Default)]
pub struct HashModuloCache {
    entries: BTreeMap<StorePath, HashModulo>,
}

impl HashModuloCache {
    #[inline]
    pub const fn new() -> Self {
        Self {
            entries: BTreeMap::new(),
        }
    }

    #[inline]
    pub fn get(&self, path: &StorePath) -> Option<&HashModulo> {
        self.entries.get(path)
    }

    #[inline]
    pub fn insert(&mut self, path: StorePath, value: HashModulo) -> Option<HashModulo> {
        if self.entries.len() >= crate::limits::MODULO_ENTRIES && !self.entries.contains_key(&path)
        {
            self.entries.pop_first();
        }
        self.entries.insert(path, value)
    }

    #[inline]
    pub fn contains_key(&self, path: &StorePath) -> bool {
        self.entries.contains_key(path)
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    #[inline]
    pub fn clear(&mut self) {
        self.entries.clear();
    }
}

/// Small stack-buffered writer into `Sha256` to coalesce tiny ATerm punctuation
/// writes into multi-block SHA-256 updates with zero heap allocations.
struct Sha256Buf {
    hasher: Sha256,
    buf: [u8; 256],
    len: usize,
}

impl Sha256Buf {
    #[inline]
    fn new() -> Self {
        Self {
            hasher: Sha256::new(),
            buf: [0u8; 256],
            len: 0,
        }
    }

    #[inline]
    fn finalize(mut self) -> [u8; 32] {
        if self.len > 0 {
            self.hasher.update(&self.buf[..self.len]);
        }
        self.hasher.finalize().into()
    }
}

impl io::Write for Sha256Buf {
    #[inline]
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        self.write_all(data)?;
        Ok(data.len())
    }

    #[inline]
    fn write_all(&mut self, data: &[u8]) -> io::Result<()> {
        if self.len + data.len() <= self.buf.len() {
            self.buf[self.len..self.len + data.len()].copy_from_slice(data);
            self.len += data.len();
            return Ok(());
        }
        if self.len > 0 {
            self.hasher.update(&self.buf[..self.len]);
            self.len = 0;
        }
        if data.len() >= self.buf.len() {
            self.hasher.update(data);
        } else {
            self.buf[..data.len()].copy_from_slice(data);
            self.len = data.len();
        }
        Ok(())
    }

    #[inline]
    fn flush(&mut self) -> io::Result<()> {
        if self.len > 0 {
            self.hasher.update(&self.buf[..self.len]);
            self.len = 0;
        }
        Ok(())
    }
}

impl Derivation {
    /// Compute Nix's `hashDerivationModulo`. Mask the root's output paths and
    /// corresponding environment entries when calculating its output paths.
    /// Input derivations are always hashed unmasked, once per store path.
    pub fn hash_modulo(
        &self,
        mask_outputs: bool,
        load: impl FnMut(&StorePath) -> Result<Self, String>,
    ) -> Result<HashModulo, String> {
        let mut cache = HashModuloCache::new();
        self.hash_modulo_with_cache(mask_outputs, &mut cache, load)
    }

    /// Compute Nix's `hashDerivationModulo` using an external [`HashModuloCache`]
    /// so shared transitive derivation graphs are loaded and hashed at most once.
    pub fn hash_modulo_with_cache(
        &self,
        mask_outputs: bool,
        cache: &mut HashModuloCache,
        mut load: impl FnMut(&StorePath) -> Result<Self, String>,
    ) -> Result<HashModulo, String> {
        if self.input_drvs.is_empty() || !self.needs_inputs() {
            return self.hash_with_inputs(mask_outputs, cache);
        }

        // Explicit 2-stack postorder traversal: `visit` holds pending input paths and
        // `finish` holds `(path, drv, visit_len_mark)` frames ready to complete once
        // all of their pushed children have been popped from `visit` (O(1) push/pop,
        // no `Vec::insert`).
        let mut remaining = crate::limits::MODULO_EDGES
            .checked_sub(self.input_drvs.len())
            .ok_or("too many derivation inputs")?;
        let mut visiting: BTreeSet<StorePath> = BTreeSet::new();
        let mut visit: Vec<StorePath> = self.input_drvs.keys().cloned().collect();
        let mut finish: Vec<(StorePath, Derivation, usize)> = Vec::new();

        loop {
            while let Some(&(_, _, mark)) = finish.last() {
                if visit.len() > mark {
                    break;
                }
                let Some((path, drv, _)) = finish.pop() else {
                    unreachable!("unpaired derivation traversal")
                };
                visiting.remove(&path);
                let modulo = drv.hash_with_inputs(false, cache)?;
                // Never evict an input while another pending hash may still need it.
                if cache.len() >= crate::limits::MODULO_ENTRIES {
                    return Err("derivation hash cache limit exceeded".into());
                }
                cache.insert(path, modulo);
            }

            let Some(path) = visit.pop() else {
                break;
            };
            if cache.contains_key(&path) {
                continue;
            }
            if !visiting.insert(path.clone()) {
                return Err(format!("cyclic derivation input {path}"));
            }
            if finish.len() >= crate::limits::MODULO_ENTRIES {
                return Err("derivation depth limit exceeded".into());
            }
            let drv = load(&path)?;
            let mark = visit.len();
            if drv.needs_inputs() {
                remaining = remaining
                    .checked_sub(drv.input_drvs.len())
                    .ok_or("too many derivation inputs")?;
                visit.extend(drv.input_drvs.keys().cloned());
            }
            finish.push((path, drv, mark));
        }

        self.hash_with_inputs(mask_outputs, cache)
    }

    fn needs_inputs(&self) -> bool {
        self.outputs
            .values()
            .all(|o| matches!(o, Output::InputAddressed(_) | Output::Deferred))
            && self.input_drvs.values().all(|i| !i.has_dynamic_outputs())
    }

    fn hash_with_inputs(&self, mask: bool, cache: &HashModuloCache) -> Result<HashModulo, String> {
        let first = self
            .outputs
            .values()
            .next()
            .ok_or("no derivation outputs")?;
        if self
            .outputs
            .values()
            .any(|o| std::mem::discriminant(o) != std::mem::discriminant(first))
        {
            return Err("mixed derivation output types".into());
        }
        if let Output::Fixed(fixed) = first {
            if self.outputs.len() != 1 || !self.outputs.contains_key("out") {
                return Err("expected one fixed output named 'out'".into());
            }
            let mut hasher = Sha256::new();
            hasher.update(b"fixed:out:");
            let prefix = fixed.algo.method.aterm_prefix();
            if !prefix.is_empty() {
                hasher.update(prefix.as_bytes());
            }
            hasher.update(fixed.algo.algorithm.as_str().as_bytes());
            hasher.update(b":");
            let mut hex_buf = [0u8; 128];
            if fixed.digest.len() * 2 <= hex_buf.len() {
                hasher.update(encode_hex_buf(&fixed.digest, &mut hex_buf));
            } else {
                for chunk in fixed.digest.chunks(64) {
                    hasher.update(encode_hex_buf(chunk, &mut hex_buf));
                }
            }
            hasher.update(b":");
            hasher.update(fixed.path.as_str().as_bytes());
            return Ok(HashModulo::Fixed(BTreeMap::from([(
                "out".into(),
                Hash::Sha256(hasher.finalize().into()),
            )])));
        }
        if !self.needs_inputs() {
            return Ok(HashModulo::Deferred);
        }

        // Re-sort by SHA-256 digest (identical ordering to lowercase hex) and merge
        // output selections when two paths share the same modulo hash, with zero
        // 64-byte hex String key allocations.
        let mut inputs = BTreeMap::<Sha256Digest, OutputSet>::new();
        for (path, node) in &self.input_drvs {
            let entry = cache
                .get(path)
                .ok_or_else(|| format!("missing cached hash for derivation input {path}"))?;
            match entry {
                HashModulo::Deferred => return Ok(HashModulo::Deferred),
                HashModulo::Regular(hash) => {
                    let digest = hash
                        .sha256_digest()
                        .ok_or_else(|| format!("non-sha256 modulo hash for {path}"))?;
                    inputs
                        .entry(digest)
                        .and_modify(|existing| existing.extend_from(&node.outputs))
                        .or_insert_with(|| node.outputs.clone());
                }
                HashModulo::Fixed(hashes) => {
                    for name in &node.outputs {
                        let hash = hashes
                            .get(name)
                            .ok_or_else(|| format!("{path} has no output '{name}'"))?;
                        let digest = hash
                            .sha256_digest()
                            .ok_or_else(|| format!("non-sha256 modulo hash for {path}"))?;
                        inputs
                            .entry(digest)
                            .and_modify(|existing| {
                                existing.insert("out".to_owned());
                            })
                            .or_insert(OutputSet::Out);
                    }
                }
            }
        }

        let mut sink = Sha256Buf::new();
        self.encode_modulo_into(mask, &inputs, &mut sink)
            .unwrap_or_else(|_| unreachable!("hashing ATerm into Sha256 cannot fail"));
        Ok(HashModulo::Regular(Hash::Sha256(sink.finalize())))
    }
}

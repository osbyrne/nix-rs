use super::*;
use crate::Hash;

/// Ordinary outputs share a hash. Fixed outputs are identified independently
/// of their build recipes. Dynamic and floating inputs may need realization.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum HashModulo {
    Regular(Hash),
    Fixed(BTreeMap<String, Hash>),
    Deferred,
}

impl Derivation {
    /// Compute Nix's hashDerivationModulo. Mask the root's output paths and
    /// corresponding environment entries when calculating its output paths.
    /// Input derivations are always hashed unmasked, once per store path.
    pub fn hash_modulo(
        &self,
        mask_outputs: bool,
        mut load: impl FnMut(&StorePath) -> Result<Self, String>,
    ) -> Result<HashModulo, String> {
        // Use an explicit postorder traversal so deep graphs don't exhaust the stack.
        enum Work {
            Visit(StorePath),
            Finish(StorePath, Derivation),
        }
        let mut cache = BTreeMap::new();
        let mut visiting = BTreeSet::new();
        let mut work = Vec::new();
        let schedule = |drv: &Self, work: &mut Vec<Work>| {
            if drv.needs_inputs() {
                work.extend(drv.input_drvs.keys().cloned().map(Work::Visit));
            }
        };
        schedule(self, &mut work);
        while let Some(step) = work.pop() {
            match step {
                Work::Visit(path) => {
                    if cache.contains_key(&path) {
                        continue;
                    }
                    if !visiting.insert(path.clone()) {
                        return Err(format!("cyclic derivation input {path}"));
                    }
                    let drv = load(&path)?;
                    let start = work.len();
                    schedule(&drv, &mut work);
                    work.insert(start, Work::Finish(path, drv));
                }
                Work::Finish(path, drv) => {
                    visiting.remove(&path);
                    cache.insert(path, drv.hash_with_inputs(false, &cache)?);
                }
            }
        }
        self.hash_with_inputs(mask_outputs, &cache)
    }

    fn needs_inputs(&self) -> bool {
        self.outputs
            .values()
            .all(|o| matches!(o, Output::InputAddressed(_) | Output::Deferred))
            && self
                .input_drvs
                .values()
                .all(|i| i.dynamic_outputs.is_empty())
    }

    fn hash_with_inputs(
        &self,
        mask: bool,
        cache: &BTreeMap<StorePath, HashModulo>,
    ) -> Result<HashModulo, String> {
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
        if let Output::Fixed { path, algo, digest } = first {
            if self.outputs.len() != 1 || !self.outputs.contains_key("out") {
                return Err("expected one fixed output named 'out'".into());
            }
            let fingerprint = format!("fixed:out:{}:{}:{path}", algo.aterm(), hex(digest));
            return Ok(HashModulo::Fixed(BTreeMap::from([(
                "out".into(),
                Hash::sha256(fingerprint.as_bytes()),
            )])));
        }
        if !self.needs_inputs() {
            return Ok(HashModulo::Deferred);
        }

        // Re-sort by digest and merge selections when two paths have the same hash.
        let mut inputs = BTreeMap::<String, Input>::new();
        for (path, node) in &self.input_drvs {
            match &cache[path] {
                HashModulo::Deferred => return Ok(HashModulo::Deferred),
                HashModulo::Regular(hash) => {
                    inputs
                        .entry(hash.to_hex())
                        .or_default()
                        .outputs
                        .extend(node.outputs.iter().cloned());
                }
                HashModulo::Fixed(hashes) => {
                    for name in &node.outputs {
                        let hash = hashes
                            .get(name)
                            .ok_or_else(|| format!("{path} has no output '{name}'"))?;
                        inputs
                            .entry(hash.to_hex())
                            .or_default()
                            .outputs
                            .insert("out".into());
                    }
                }
            }
        }
        let bytes = self.encode(mask, inputs.iter().map(|(k, v)| (k.as_str(), v)));
        Ok(HashModulo::Regular(Hash::sha256(&bytes)))
    }
}

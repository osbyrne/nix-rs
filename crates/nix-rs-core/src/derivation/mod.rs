//! Nix store derivations. ATerm strings are bytes, including in arguments and
//! environment entries. Only store paths, output names and algorithms need text.

pub mod aterm;
mod modulo;

use crate::{HashAlgorithm, StorePath};
use base64::{engine::general_purpose::STANDARD, Engine};
use std::collections::{btree_set, BTreeMap, BTreeSet};
use std::fmt;

pub use modulo::{HashModulo, HashModuloCache};

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Derivation {
    pub outputs: BTreeMap<String, Output>,
    pub input_drvs: BTreeMap<StorePath, Input>,
    pub input_srcs: BTreeSet<StorePath>,
    pub platform: Vec<u8>,
    pub builder: Vec<u8>,
    pub args: Vec<Vec<u8>>,
    pub env: BTreeMap<Vec<u8>, Vec<u8>>,
}

/// Output selection for a single input derivation.
///
/// The overwhelming majority of derivation inputs select only `"out"`, which is
/// represented inline as [`OutputSet::Out`] with zero heap allocation (8 bytes total).
#[derive(Clone, Debug)]
pub enum OutputSet {
    /// The canonical single-output selection `["out"]`.
    Out,
    /// Any other output selection (empty, non-`"out"`, or multiple outputs).
    Custom(Box<BTreeSet<String>>),
}

impl OutputSet {
    /// Construct an empty output set.
    #[inline]
    pub fn empty() -> Self {
        Self::Custom(Box::new(BTreeSet::new()))
    }

    /// Construct the single-output `["out"]` selection without heap allocation.
    #[inline]
    pub const fn out() -> Self {
        Self::Out
    }

    /// Construct a single-output selection, using [`OutputSet::Out`] when `name == "out"`.
    #[inline]
    pub fn single(name: impl Into<String>) -> Self {
        let name = name.into();
        if name == "out" {
            Self::Out
        } else {
            let mut set = BTreeSet::new();
            set.insert(name);
            Self::Custom(Box::new(set))
        }
    }

    /// Construct from a `BTreeSet<String>`, normalizing `{"out"}` to [`OutputSet::Out`].
    #[inline]
    pub fn from_set(set: BTreeSet<String>) -> Self {
        if set.len() == 1 && set.contains("out") {
            Self::Out
        } else {
            Self::Custom(Box::new(set))
        }
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        match self {
            Self::Out => false,
            Self::Custom(set) => set.is_empty(),
        }
    }

    #[inline]
    pub fn len(&self) -> usize {
        match self {
            Self::Out => 1,
            Self::Custom(set) => set.len(),
        }
    }

    #[inline]
    pub fn contains(&self, name: &str) -> bool {
        match self {
            Self::Out => name == "out",
            Self::Custom(set) => set.contains(name),
        }
    }

    /// Insert an output name, returning `true` if it was newly added.
    pub fn insert(&mut self, name: String) -> bool {
        match self {
            Self::Out => {
                if name == "out" {
                    false
                } else {
                    let mut set = BTreeSet::new();
                    set.insert("out".to_owned());
                    set.insert(name);
                    *self = Self::Custom(Box::new(set));
                    true
                }
            }
            Self::Custom(set) => {
                if set.is_empty() && name == "out" {
                    *self = Self::Out;
                    true
                } else {
                    set.insert(name)
                }
            }
        }
    }

    /// Merge all output names from `other` into `self`.
    pub fn extend_from(&mut self, other: &Self) {
        match (&mut *self, other) {
            (Self::Out, Self::Out) => {}
            (Self::Custom(set), Self::Out) if set.is_empty() => {
                *self = Self::Out;
            }
            (_, Self::Out) => {
                self.insert("out".to_owned());
            }
            (Self::Custom(set), Self::Custom(other_set)) if set.is_empty() => {
                *set = other_set.clone();
            }
            (_, Self::Custom(other_set)) => {
                for name in other_set.iter() {
                    self.insert(name.clone());
                }
            }
        }
    }

    #[inline]
    pub fn iter(&self) -> OutputSetIter<'_> {
        match self {
            Self::Out => OutputSetIter::Out(true),
            Self::Custom(set) => OutputSetIter::Custom(set.iter()),
        }
    }

    pub fn to_btree_set(&self) -> BTreeSet<String> {
        match self {
            Self::Out => {
                let mut set = BTreeSet::new();
                set.insert("out".to_owned());
                set
            }
            Self::Custom(set) => (**set).clone(),
        }
    }
}

impl Default for OutputSet {
    #[inline]
    fn default() -> Self {
        Self::empty()
    }
}

impl PartialEq for OutputSet {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Out, Self::Out) => true,
            (Self::Custom(a), Self::Custom(b)) => a == b,
            (Self::Out, Self::Custom(set)) | (Self::Custom(set), Self::Out) => {
                set.len() == 1 && set.contains("out")
            }
        }
    }
}

impl Eq for OutputSet {}

impl From<BTreeSet<String>> for OutputSet {
    #[inline]
    fn from(set: BTreeSet<String>) -> Self {
        Self::from_set(set)
    }
}

impl FromIterator<String> for OutputSet {
    fn from_iter<I: IntoIterator<Item = String>>(iter: I) -> Self {
        let mut iter = iter.into_iter();
        let Some(first) = iter.next() else {
            return Self::empty();
        };
        let Some(second) = iter.next() else {
            return Self::single(first);
        };
        let mut set = BTreeSet::new();
        set.insert(first);
        set.insert(second);
        set.extend(iter);
        Self::from_set(set)
    }
}

impl Extend<String> for OutputSet {
    fn extend<I: IntoIterator<Item = String>>(&mut self, iter: I) {
        for item in iter {
            self.insert(item);
        }
    }
}

/// Iterator over output names in an [`OutputSet`] in canonical sorted order.
pub enum OutputSetIter<'a> {
    Out(bool),
    Custom(btree_set::Iter<'a, String>),
}

impl<'a> Iterator for OutputSetIter<'a> {
    type Item = &'a str;

    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        match self {
            Self::Out(rem) => {
                if *rem {
                    *rem = false;
                    Some("out")
                } else {
                    None
                }
            }
            Self::Custom(iter) => iter.next().map(String::as_str),
        }
    }

    #[inline]
    fn size_hint(&self) -> (usize, Option<usize>) {
        let len = self.len();
        (len, Some(len))
    }
}

impl ExactSizeIterator for OutputSetIter<'_> {
    #[inline]
    fn len(&self) -> usize {
        match self {
            Self::Out(rem) => usize::from(*rem),
            Self::Custom(iter) => iter.len(),
        }
    }
}

impl<'a> IntoIterator for &'a OutputSet {
    type Item = &'a str;
    type IntoIter = OutputSetIter<'a>;

    #[inline]
    fn into_iter(self) -> Self::IntoIter {
        self.iter()
    }
}

/// A dependency can select outputs of another derivation produced at build time.
#[derive(Clone, Debug, Default)]
pub struct Input {
    pub outputs: OutputSet,
    pub dynamic_outputs: Option<Box<BTreeMap<String, Input>>>,
}

impl Input {
    /// Construct an input selecting only `"out"` with no dynamic outputs (zero heap allocations).
    #[inline]
    pub const fn out() -> Self {
        Self {
            outputs: OutputSet::Out,
            dynamic_outputs: None,
        }
    }

    /// Construct an input selecting a single output name with no dynamic outputs.
    #[inline]
    pub fn single(name: impl Into<String>) -> Self {
        Self {
            outputs: OutputSet::single(name),
            dynamic_outputs: None,
        }
    }

    /// Returns `true` if this input has any nested dynamic outputs.
    #[inline]
    pub fn has_dynamic_outputs(&self) -> bool {
        self.dynamic_outputs.as_deref().is_some_and(|m| !m.is_empty())
    }

    /// Borrow the nested dynamic outputs map if non-empty.
    #[inline]
    pub fn dynamic_outputs_map(&self) -> Option<&BTreeMap<String, Input>> {
        self.dynamic_outputs.as_deref().filter(|m| !m.is_empty())
    }
}

impl PartialEq for Input {
    fn eq(&self, other: &Self) -> bool {
        if self.outputs != other.outputs {
            return false;
        }
        match (self.dynamic_outputs_map(), other.dynamic_outputs_map()) {
            (None, None) => true,
            (Some(a), Some(b)) => a == b,
            _ => false,
        }
    }
}

impl Eq for Input {}

/// Metadata for a fixed-output derivation output (boxed inside [`Output::Fixed`]).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FixedOutput {
    pub path: StorePath,
    pub algo: ContentAlgorithm,
    pub digest: Box<[u8]>,
}

impl FixedOutput {
    pub fn new(path: StorePath, algo: ContentAlgorithm, digest: impl Into<Box<[u8]>>) -> Self {
        Self {
            path,
            algo,
            digest: digest.into(),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Output {
    InputAddressed(StorePath),
    Deferred,
    Fixed(Box<FixedOutput>),
    Floating(ContentAlgorithm),
    Impure(ContentAlgorithm),
}

impl Output {
    /// Construct a boxed fixed output.
    pub fn fixed(path: StorePath, algo: ContentAlgorithm, digest: impl Into<Box<[u8]>>) -> Self {
        Self::Fixed(Box::new(FixedOutput::new(path, algo, digest)))
    }

    /// Return the predetermined output [`StorePath`] for input-addressed and
    /// fixed-output derivations, or `None` for deferred, floating, or impure outputs.
    #[inline]
    pub fn fixed_path(&self) -> Option<&StorePath> {
        match self {
            Self::InputAddressed(path) => Some(path),
            Self::Fixed(fixed) => Some(&fixed.path),
            Self::Deferred | Self::Floating(_) | Self::Impure(_) => None,
        }
    }
}

/// Content ingestion method encoded in ATerm derivation outputs.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum ContentIngestionMethod {
    Flat,
    Nar,
    Git,
    Text,
}

impl ContentIngestionMethod {
    #[inline]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Flat => "flat",
            Self::Nar => "nar",
            Self::Git => "git",
            Self::Text => "text",
        }
    }

    #[inline]
    pub const fn aterm_prefix(self) -> &'static str {
        match self {
            Self::Flat => "",
            Self::Nar => "r:",
            Self::Git => "git:",
            Self::Text => "text:",
        }
    }
}

impl fmt::Display for ContentIngestionMethod {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// The ATerm algorithm pair: content ingestion method + hash algorithm (2 bytes, `Copy`).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct ContentAlgorithm {
    pub method: ContentIngestionMethod,
    pub algorithm: HashAlgorithm,
}

impl ContentAlgorithm {
    #[inline]
    pub const fn new(method: ContentIngestionMethod, algorithm: HashAlgorithm) -> Self {
        Self { method, algorithm }
    }

    pub fn parse(value: &str) -> Result<Self, String> {
        let (method, name) = match value.split_once(':') {
            None => (ContentIngestionMethod::Flat, value),
            Some(("r", name)) => (ContentIngestionMethod::Nar, name),
            Some(("git", name)) => (ContentIngestionMethod::Git, name),
            Some(("text", name)) => (ContentIngestionMethod::Text, name),
            _ => return Err(format!("unknown ingestion method in '{value}'")),
        };
        let algorithm = HashAlgorithm::parse(name)?;
        Ok(Self { method, algorithm })
    }

    #[inline]
    pub const fn method_str(self) -> &'static str {
        self.method.as_str()
    }

    #[inline]
    pub const fn algorithm_str(self) -> &'static str {
        self.algorithm.as_str()
    }

    #[inline]
    pub const fn digest_len(self) -> usize {
        self.algorithm.digest_len()
    }

    pub fn aterm(self) -> String {
        let prefix = self.method.aterm_prefix();
        if prefix.is_empty() {
            self.algorithm.as_str().to_owned()
        } else {
            format!("{prefix}{}", self.algorithm.as_str())
        }
    }

    pub fn sri(self, digest: &[u8]) -> String {
        format!("{}-{}", self.algorithm.as_str(), STANDARD.encode(digest))
    }
}

#[cfg(test)]
mod size_tests {
    use super::*;

    #[test]
    fn compact_type_layouts() {
        assert_eq!(std::mem::size_of::<ContentIngestionMethod>(), 1);
        assert_eq!(std::mem::size_of::<HashAlgorithm>(), 1);
        assert_eq!(std::mem::size_of::<ContentAlgorithm>(), 2);
        assert!(
            std::mem::size_of::<Output>() <= 32,
            "Output grew to {} bytes",
            std::mem::size_of::<Output>()
        );
        assert_eq!(std::mem::size_of::<OutputSet>(), 8);
        assert_eq!(std::mem::size_of::<Input>(), 16);
    }
}

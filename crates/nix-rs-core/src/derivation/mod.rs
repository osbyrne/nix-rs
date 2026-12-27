//! Nix store derivations. ATerm strings are bytes, including in arguments and
//! environment entries. Only store paths, output names and algorithms need text.

mod aterm;
mod modulo;

use crate::StorePath;
use base64::{engine::general_purpose::STANDARD, Engine};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write;

pub use modulo::HashModulo;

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

/// A dependency can select outputs of another derivation produced at build time.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Input {
    pub outputs: BTreeSet<String>,
    pub dynamic_outputs: BTreeMap<String, Input>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Output {
    InputAddressed(StorePath),
    Deferred,
    Fixed {
        path: StorePath,
        algo: ContentAlgorithm,
        digest: Vec<u8>,
    },
    Floating(ContentAlgorithm),
    Impure(ContentAlgorithm),
}

/// The ATerm algorithm string includes the content ingestion method.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ContentAlgorithm {
    pub method: &'static str,
    pub algorithm: &'static str,
}

impl ContentAlgorithm {
    fn parse(value: &str) -> Result<(Self, usize), String> {
        let (method, name) = match value.split_once(':') {
            None => ("flat", value),
            Some(("r", name)) => ("nar", name),
            Some(("git", name)) => ("git", name),
            Some(("text", name)) => ("text", name),
            _ => return Err(format!("unknown ingestion method in '{value}'")),
        };
        let (algorithm, size) = match name {
            "md5" => ("md5", 16),
            "sha1" => ("sha1", 20),
            "sha256" => ("sha256", 32),
            "sha512" => ("sha512", 64),
            "blake3" => ("blake3", 32),
            _ => return Err(format!("unknown hash algorithm '{name}'")),
        };
        Ok((Self { method, algorithm }, size))
    }

    fn aterm(&self) -> String {
        match self.method {
            "flat" => self.algorithm.to_string(),
            "nar" => format!("r:{}", self.algorithm),
            method => format!("{method}:{}", self.algorithm),
        }
    }

    pub fn sri(&self, digest: &[u8]) -> String {
        format!("{}-{}", self.algorithm, STANDARD.encode(digest))
    }
}

fn hex(bytes: &[u8]) -> String {
    let mut result = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        write!(result, "{b:02x}").unwrap();
    }
    result
}

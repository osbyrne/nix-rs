//! Compile-time resource limits for input and working storage.

pub(crate) const DAG_NODES: usize = 1_000_000;
pub(crate) const DAG_EDGES: usize = 8_000_000;
pub(crate) const BUILD_JOBS: usize = 1024;
pub(crate) const TREE_DEPTH: usize = 1024;
pub(crate) const TREE_ITEMS: usize = 4_194_304;

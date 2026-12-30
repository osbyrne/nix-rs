//! Compile-time resource limits for input and working storage.

pub(crate) const CACHE_ENTRIES: usize = 16_384;
pub(crate) const WALK_DEPTH: usize = 1024;
pub(crate) const WALK_ENTRIES: usize = 4_194_304;
pub(crate) const LOCK_NODES: usize = 1_000_000;
pub(crate) const FILE_BYTES: u64 = 512 << 20;
pub(crate) const CHUNK: usize = 64 * 1024;
pub(crate) const PIPELINE_DEPTH: usize = 8;

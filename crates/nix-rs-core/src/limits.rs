//! Compile-time resource limits for input and working storage.

pub(crate) const MAX_NAME_LEN: usize = 211;
pub(crate) const NAR_DEPTH: usize = 1024;
pub(crate) const NAR_FIELD_BYTES: u64 = 4096;
pub(crate) const NAR_PENDING_NAMES: usize = 4_194_304;
pub(crate) const NAR_NAME_BYTES: usize = 256 << 20;
pub(crate) const DIRENT_BYTES: usize = 1 << 20;
pub(crate) const NAR_ITEMS: usize = 16_777_216;
pub(crate) const ATERM_DEPTH: usize = 64;
pub(crate) const MODULO_ENTRIES: usize = 1_000_000;
pub(crate) const MODULO_EDGES: usize = 8_000_000;

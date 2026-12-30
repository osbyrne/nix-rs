//! Compile-time resource limits for input and working storage.

pub(crate) const MAX_WORK: usize = 1_000_000;
pub(crate) const MAX_WORKERS: usize = 64;
pub(crate) const PARSE_DEPTH: usize = 128;
pub(crate) const PARSE_FRAMES: usize = 65_536;
pub(crate) const IMPORTS: usize = 16_384;
pub(crate) const MODULES: usize = 262_144;
pub(crate) const REGEXES: usize = 256;
pub(crate) const SOURCE_BYTES: usize = i32::MAX as usize;
pub(crate) const ARENA_ITEMS: usize = u32::MAX as usize;
pub(crate) const REGEX_BYTES: usize = 1 << 20;

/// AST and bytecode indices are packed as 32-bit offsets.
#[inline]
pub(crate) fn index32(index: usize) -> u32 {
    let Ok(value) = u32::try_from(index) else {
        panic!("evaluator index overflow")
    };
    value
}

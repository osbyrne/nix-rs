//! Pure-Rust FastCDC 2020 content-defined chunking (Gear hash + normalized chunking).
//!
//! Splits arbitrary byte streams into content-defined chunks whose boundaries
//! depend only on local content windows. Insertions, deletions, or edits shift
//! only the directly affected chunk(s), preserving chunk identity across the
//! rest of a modified file.

use std::io::{self, Read};

/// Default minimum chunk size (16 KiB).
pub const DEFAULT_MIN_CHUNK_SIZE: usize = 16 * 1024;
/// Default target average chunk size (64 KiB).
pub const DEFAULT_AVG_CHUNK_SIZE: usize = 64 * 1024;
/// Default maximum chunk size (256 KiB).
pub const DEFAULT_MAX_CHUNK_SIZE: usize = 256 * 1024;

/// Maximum supported chunk size (16 MiB) to bound streaming buffer memory.
pub const ABSOLUTE_MAX_CHUNK_SIZE: usize = crate::limits::CAS_CHUNK_BYTES;
/// Minimum supported chunk size (64 bytes).
pub const ABSOLUTE_MIN_CHUNK_SIZE: usize = 64;

/// Warmup window length before `min_size` so all 64 bits (including the most
/// significant masked bits) of the Gear fingerprint are fully mixed before the
/// first candidate cut byte.
const GEAR_WARMUP_BYTES: usize = 64;

/// Normalized chunking strength (FastCDC 2020 `NC` parameter).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum Normalization {
    /// Disable normalized chunking (single mask).
    None,
    /// Mild normalization (`bits +/- 1`).
    Level1,
    /// Standard FastCDC 2020 normalization (`bits +/- 2`).
    #[default]
    Level2,
    /// Aggressive normalization (`bits +/- 3`).
    Level3,
}

impl Normalization {
    const fn delta(self) -> u32 {
        match self {
            Self::None => 0,
            Self::Level1 => 1,
            Self::Level2 => 2,
            Self::Level3 => 3,
        }
    }
}

/// Deterministic FastCDC chunking configuration.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ChunkingConfig {
    min_size: usize,
    avg_size: usize,
    max_size: usize,
    normal_size: usize,
    normalization: Normalization,
    mask_s: u64,
    mask_l: u64,
}

impl Default for ChunkingConfig {
    fn default() -> Self {
        Self::new(
            DEFAULT_MIN_CHUNK_SIZE,
            DEFAULT_AVG_CHUNK_SIZE,
            DEFAULT_MAX_CHUNK_SIZE,
        )
        .unwrap_or_else(|_| unreachable!("default FastCDC config is valid"))
    }
}

impl ChunkingConfig {
    /// Create a FastCDC configuration with `Normalization::Level2`.
    pub fn new(min_size: usize, avg_size: usize, max_size: usize) -> Result<Self, String> {
        Self::with_normalization(min_size, avg_size, max_size, Normalization::Level2)
    }

    /// Create a FastCDC configuration with an explicit normalization level.
    pub fn with_normalization(
        min_size: usize,
        avg_size: usize,
        max_size: usize,
        normalization: Normalization,
    ) -> Result<Self, String> {
        if min_size < ABSOLUTE_MIN_CHUNK_SIZE {
            return Err(format!(
                "min_size ({min_size}) must be at least {ABSOLUTE_MIN_CHUNK_SIZE}"
            ));
        }
        if max_size > ABSOLUTE_MAX_CHUNK_SIZE {
            return Err(format!(
                "max_size ({max_size}) exceeds maximum {ABSOLUTE_MAX_CHUNK_SIZE}"
            ));
        }
        if !(min_size <= avg_size && avg_size <= max_size) {
            return Err(format!(
                "chunk sizes must satisfy min ({min_size}) <= avg ({avg_size}) <= max ({max_size})"
            ));
        }

        // Compute log2(avg_size) rounded to the nearest integer bit count.
        let bits = log2_rounded(avg_size).clamp(6, 24);
        let delta = normalization.delta();
        let bits_s = (bits + delta).min(30);
        let bits_l = bits.saturating_sub(delta).max(1);

        // Place mask bits in the most significant bit positions of the 64-bit
        // Gear fingerprint so every tested bit depends on a full 64-byte window.
        let mask_s = top_bit_mask(bits_s);
        let mask_l = top_bit_mask(bits_l);

        // FastCDC center point between min and max where mask switches from
        // tighter (mask_s) to looser (mask_l).
        let normal_size = avg_size.clamp(min_size, max_size);

        Ok(Self {
            min_size,
            avg_size,
            max_size,
            normal_size,
            normalization,
            mask_s,
            mask_l,
        })
    }

    pub const fn min_size(&self) -> usize {
        self.min_size
    }

    pub const fn avg_size(&self) -> usize {
        self.avg_size
    }

    pub const fn max_size(&self) -> usize {
        self.max_size
    }

    pub const fn normalization(&self) -> Normalization {
        self.normalization
    }

    /// Find the length of the next FastCDC chunk starting at `data[0]`.
    ///
    /// Returns `0` iff `data.is_empty()`. For non-empty input, returns a cut
    /// length in `1..=data.len().min(self.max_size)`.
    pub fn find_cut_point(&self, data: &[u8]) -> usize {
        let len = data.len();
        if len <= self.min_size {
            return len;
        }

        let max_len = len.min(self.max_size);
        let normal_end = max_len.min(self.normal_size);

        // Warm up the Gear rolling hash over the 64 bytes immediately preceding
        // `min_size` so every bit position (up to bit 63) is fully mixed.
        let warmup_start = self.min_size - GEAR_WARMUP_BYTES;
        let mut fp: u64 = 0;
        for &b in &data[warmup_start..self.min_size] {
            fp = (fp << 1).wrapping_add(GEAR_TABLE[b as usize]);
        }

        // Phase 1: [min_size, normal_end) with tighter mask_s to avoid tiny chunks.
        let mask_s = self.mask_s;
        for (offset, &b) in data[self.min_size..normal_end].iter().enumerate() {
            fp = (fp << 1).wrapping_add(GEAR_TABLE[b as usize]);
            if (fp & mask_s) == 0 {
                return self.min_size + offset + 1;
            }
        }

        // Phase 2: [normal_end, max_len) with looser mask_l to avoid oversized chunks.
        let mask_l = self.mask_l;
        for (offset, &b) in data[normal_end..max_len].iter().enumerate() {
            fp = (fp << 1).wrapping_add(GEAR_TABLE[b as usize]);
            if (fp & mask_l) == 0 {
                return normal_end + offset + 1;
            }
        }

        max_len
    }

    /// Iterate over all FastCDC chunk slices of an in-memory buffer.
    pub fn chunks<'a>(&self, data: &'a [u8]) -> SliceChunker<'a> {
        SliceChunker {
            data,
            config: *self,
        }
    }
}

/// Iterator yielding FastCDC chunk slices over an in-memory buffer.
pub struct SliceChunker<'a> {
    data: &'a [u8],
    config: ChunkingConfig,
}

impl<'a> Iterator for SliceChunker<'a> {
    type Item = &'a [u8];

    fn next(&mut self) -> Option<Self::Item> {
        if self.data.is_empty() {
            return None;
        }
        let cut = self.config.find_cut_point(self.data);
        let (chunk, rest) = self.data.split_at(cut);
        self.data = rest;
        Some(chunk)
    }
}

/// Zero-copy streaming FastCDC chunker backed by a `2 * max_size` sliding
/// window.
///
/// Produces exact chunk boundaries identical to [`ChunkingConfig::chunks`] on
/// the full concatenated stream regardless of read fragmentation, yielding
/// borrowed `&[u8]` slices directly from the sliding window without per-chunk
/// `Vec` copies or per-chunk `copy_within` shifts (compacting at most once per
/// `>= max_size` consumed bytes).
pub struct StreamingChunker<R> {
    reader: R,
    config: ChunkingConfig,
    buf: Vec<u8>,
    pos: usize,
    filled: usize,
    eof: bool,
}

impl<R: Read> StreamingChunker<R> {
    pub fn new(reader: R, config: ChunkingConfig) -> Self {
        Self::with_size_hint(reader, config, (config.max_size * 2) as u64)
    }

    /// Create a streaming chunker with an initial sliding-window capacity sized
    /// for `size_hint` (capped at `2 * config.max_size`) to avoid oversized
    /// allocations for small files. If the stream exceeds `size_hint`, the
    /// window automatically grows up to `2 * config.max_size`.
    pub fn with_size_hint(reader: R, config: ChunkingConfig, size_hint: u64) -> Self {
        let window_cap = config.max_size * 2;
        // Allocate `size_hint + 1` (capped at `window_cap`) so an exact-sized
        // small stream hits EOF without triggering a buffer resize.
        let cap = (size_hint.saturating_add(1).min(window_cap as u64) as usize).max(1);
        Self {
            reader,
            config,
            buf: vec![0u8; cap],
            pos: 0,
            filled: 0,
            eof: false,
        }
    }

    /// Advance to the next content-defined chunk, returning a zero-copy slice
    /// into the internal sliding window (`Ok(None)` on EOF).
    pub fn next_chunk(&mut self) -> io::Result<Option<&[u8]>> {
        let max_size = self.config.max_size;
        let window_cap = max_size * 2;

        while !self.eof && (self.filled - self.pos) < max_size {
            if self.pos == self.filled {
                self.pos = 0;
                self.filled = 0;
            } else if self.buf.len() == window_cap && self.pos >= max_size {
                // Shift remaining `< max_size` unread bytes back to offset 0 so
                // `read` always gets a large contiguous tail (`>= max_size`).
                let avail = self.filled - self.pos;
                self.buf.copy_within(self.pos..self.filled, 0);
                self.pos = 0;
                self.filled = avail;
            } else if self.filled == self.buf.len() {
                // `self.buf.len() < window_cap` is guaranteed here because when
                // `self.buf.len() == window_cap` and `self.filled == window_cap`,
                // `self.filled - self.pos < max_size` implies `self.pos > max_size`.
                let next_cap = self.buf.len().saturating_mul(2).min(window_cap);
                self.buf.resize(next_cap, 0);
            }

            match self.reader.read(&mut self.buf[self.filled..]) {
                Ok(0) => {
                    self.eof = true;
                }
                Ok(n) => {
                    self.filled += n;
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => return Err(e),
            }
        }

        if self.pos == self.filled {
            return Ok(None);
        }

        let start = self.pos;
        let cut = self.config.find_cut_point(&self.buf[start..self.filled]);
        self.pos = start + cut;
        Ok(Some(&self.buf[start..self.pos]))
    }
}

const fn top_bit_mask(bits: u32) -> u64 {
    if bits == 0 {
        0
    } else if bits >= 64 {
        u64::MAX
    } else {
        u64::MAX << (64 - bits)
    }
}

const fn log2_rounded(n: usize) -> u32 {
    let floor = n.ilog2();
    let lower = 1usize << floor;
    let upper = lower.saturating_mul(2);
    // Round up if n is closer to 2^(floor+1) than 2^floor (geometric midpoint approx).
    if n.saturating_sub(lower) > upper.saturating_sub(n) {
        floor + 1
    } else {
        floor
    }
}

/// Deterministic 256-entry 64-bit Gear lookup table generated via SplitMix64
/// from a fixed domain seed (`"NXCSGEAR"` = `0x4E58_4353_4745_4152`).
const GEAR_TABLE: [u64; 256] = generate_gear_table();

const fn generate_gear_table() -> [u64; 256] {
    let mut table = [0u64; 256];
    let mut state: u64 = 0x4E58_4353_4745_4152;
    let mut i = 0;
    while i < 256 {
        state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        table[i] = z ^ (z >> 31);
        i += 1;
    }
    table
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustc_hash::FxHashSet;

    fn pseudo_random_bytes(len: usize, seed: u64) -> Vec<u8> {
        let mut out = Vec::with_capacity(len);
        let mut s = seed;
        while out.len() < len {
            s = s.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            let bytes = s.to_le_bytes();
            let take = (len - out.len()).min(8);
            out.extend_from_slice(&bytes[..take]);
        }
        out
    }

    struct FragmentedReader<'a> {
        data: &'a [u8],
        step: usize,
    }

    impl Read for FragmentedReader<'_> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            let n = buf.len().min(self.step).min(self.data.len());
            buf[..n].copy_from_slice(&self.data[..n]);
            self.data = &self.data[n..];
            Ok(n)
        }
    }

    #[test]
    fn streaming_matches_slice_chunking_under_arbitrary_fragmentation() {
        let config = ChunkingConfig::new(2048, 8192, 32768).unwrap();
        let data = pseudo_random_bytes(256 * 1024 + 137, 0x1234_5678);

        let expected: Vec<Vec<u8>> = config.chunks(&data).map(|c| c.to_vec()).collect();
        let reconstructed: Vec<u8> = expected.iter().flatten().copied().collect();
        assert_eq!(reconstructed, data);

        for chunk in &expected[..expected.len() - 1] {
            assert!(chunk.len() >= config.min_size());
            assert!(chunk.len() <= config.max_size());
        }

        for step in [1, 7, 1023, 8192, 65536] {
            let mut stream = StreamingChunker::new(FragmentedReader { data: &data, step }, config);
            let mut got = Vec::new();
            while let Some(chunk) = stream.next_chunk().unwrap() {
                got.push(chunk.to_vec());
            }
            assert_eq!(got, expected, "streaming differed for read step={step}");
        }

        // Also test small / underestimated / exact size hints.
        for hint in [0u64, 17, 4096, 40000, data.len() as u64, u64::MAX] {
            let mut stream = StreamingChunker::with_size_hint(
                FragmentedReader {
                    data: &data,
                    step: 1337,
                },
                config,
                hint,
            );
            let mut got = Vec::new();
            while let Some(chunk) = stream.next_chunk().unwrap() {
                got.push(chunk.to_vec());
            }
            assert_eq!(got, expected, "streaming differed for size_hint={hint}");
        }
    }

    #[test]
    fn warmup_uses_full_64_byte_window_before_min_size() {
        // Modifying a byte at `min_size - 63` (outside the old 48-byte warmup
        // window) must affect the top bit of the Gear fingerprint at `min_size`.
        assert_eq!(GEAR_WARMUP_BYTES, 64);
        let config =
            ChunkingConfig::with_normalization(64, 64, 256, Normalization::None).unwrap();
        let base = pseudo_random_bytes(8192, 0x9E37_79B9);

        let mut saw_difference = false;
        for start in 0..4096 {
            let a = &base[start..start + 256];
            let mut b = a.to_vec();
            b[1] ^= 0xFF;
            if config.find_cut_point(a) != config.find_cut_point(&b) {
                saw_difference = true;
                break;
            }
        }
        assert!(
            saw_difference,
            "expected byte at min_size-63 to influence top-bit Gear mask at min_size"
        );
    }

    #[test]
    fn insertion_preserves_most_chunks_content_defined() {
        let config = ChunkingConfig::new(1024, 4096, 16384).unwrap();
        let base = pseudo_random_bytes(512 * 1024, 0xCAFE_BABE);

        // Insert 113 bytes near the beginning (which breaks fixed-size chunking 100%).
        let mut modified = Vec::with_capacity(base.len() + 113);
        modified.extend_from_slice(&base[..500]);
        modified.extend_from_slice(&[0xAA; 113]);
        modified.extend_from_slice(&base[500..]);

        let base_chunks: FxHashSet<Vec<u8>> = config.chunks(&base).map(|c| c.to_vec()).collect();
        let mod_chunks: Vec<Vec<u8>> = config.chunks(&modified).map(|c| c.to_vec()).collect();
        let reused_bytes: usize = mod_chunks
            .iter()
            .filter(|c| base_chunks.contains(*c))
            .map(|c| c.len())
            .sum();

        let reuse_ratio = reused_bytes as f64 / modified.len() as f64;
        assert!(
            reuse_ratio > 0.90,
            "expected >90% chunk reuse after small prefix insertion, got {:.2}%",
            reuse_ratio * 100.0
        );
    }

    #[test]
    fn rejects_invalid_chunk_configs() {
        assert!(ChunkingConfig::new(32, 128, 512).is_err());
        assert!(ChunkingConfig::new(4096, 2048, 8192).is_err());
        assert!(ChunkingConfig::new(1024, 8192, 4096).is_err());
        assert!(ChunkingConfig::new(1024, 4096, ABSOLUTE_MAX_CHUNK_SIZE + 1).is_err());
    }
}

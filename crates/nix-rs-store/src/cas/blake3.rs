//! SIMD-accelerated BLAKE3 cryptographic hash wrapper backed by the official
//! `blake3` crate (AVX2 / SSE4.1 / AVX-512 / NEON, zero C++).

use crate::util::hex_nibble;
use base64::{engine::general_purpose::STANDARD, Engine};
use std::fmt;
use std::io;

/// Length of a standard BLAKE3 digest in bytes.
pub const DIGEST_LEN: usize = 32;

const HEX_DIGITS: &[u8; 16] = b"0123456789abcdef";

/// A 256-bit BLAKE3 content digest.
#[derive(Clone, Copy, Default, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct Blake3Digest(pub [u8; DIGEST_LEN]);

impl Blake3Digest {
    pub const ZERO: Self = Self([0u8; DIGEST_LEN]);

    pub const fn from_bytes(bytes: [u8; DIGEST_LEN]) -> Self {
        Self(bytes)
    }

    pub const fn as_bytes(&self) -> &[u8; DIGEST_LEN] {
        &self.0
    }

    #[inline]
    pub(crate) fn write_hex_bytes(&self, out: &mut [u8; DIGEST_LEN * 2]) {
        for (i, &b) in self.0.iter().enumerate() {
            out[i * 2] = HEX_DIGITS[(b >> 4) as usize];
            out[i * 2 + 1] = HEX_DIGITS[(b & 0x0f) as usize];
        }
    }

    pub fn to_hex(&self) -> String {
        let mut buf = [0u8; DIGEST_LEN * 2];
        self.write_hex_bytes(&mut buf);
        // SAFETY-free: `buf` only contains ASCII hex digits.
        String::from_utf8(buf.to_vec())
            .unwrap_or_else(|_| unreachable!("hex digits are valid UTF-8"))
    }

    pub fn from_hex(hex: &str) -> Result<Self, String> {
        if hex.len() != DIGEST_LEN * 2 {
            return Err(format!(
                "invalid BLAKE3 hex length: expected {}, got {}",
                DIGEST_LEN * 2,
                hex.len()
            ));
        }
        let mut bytes = [0u8; DIGEST_LEN];
        let raw = hex.as_bytes();
        for (i, pair) in raw.as_chunks::<2>().0.iter().enumerate() {
            let hi = hex_nibble(pair[0])
                .ok_or_else(|| format!("invalid hex character in BLAKE3 digest '{hex}'"))?;
            let lo = hex_nibble(pair[1])
                .ok_or_else(|| format!("invalid hex character in BLAKE3 digest '{hex}'"))?;
            bytes[i] = (hi << 4) | lo;
        }
        Ok(Self(bytes))
    }

    /// Format as Nix SRI string (`blake3-<base64>`).
    pub fn to_sri(&self) -> String {
        format!("blake3-{}", STANDARD.encode(self.0))
    }

    /// First byte encoded as two lowercase hex digits for two-level sharding.
    pub fn shard_prefix(&self) -> String {
        let hi = HEX_DIGITS[(self.0[0] >> 4) as usize] as char;
        let lo = HEX_DIGITS[(self.0[0] & 0x0f) as usize] as char;
        let mut s = String::with_capacity(2);
        s.push(hi);
        s.push(lo);
        s
    }
}

impl From<::blake3::Hash> for Blake3Digest {
    #[inline]
    fn from(hash: ::blake3::Hash) -> Self {
        Self(*hash.as_bytes())
    }
}

impl fmt::Debug for Blake3Digest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut buf = [0u8; DIGEST_LEN * 2];
        self.write_hex_bytes(&mut buf);
        let hex =
            std::str::from_utf8(&buf).unwrap_or_else(|_| unreachable!("hex digits are ASCII"));
        write!(f, "Blake3Digest({hex})")
    }
}

impl fmt::Display for Blake3Digest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut buf = [0u8; DIGEST_LEN * 2];
        self.write_hex_bytes(&mut buf);
        let hex =
            std::str::from_utf8(&buf).unwrap_or_else(|_| unreachable!("hex digits are ASCII"));
        f.write_str(hex)
    }
}

/// Compute the BLAKE3 digest of a byte slice in one shot using SIMD kernels.
#[inline]
pub fn blake3_hash(data: &[u8]) -> Blake3Digest {
    Blake3Digest::from(::blake3::hash(data))
}

/// Streaming SIMD-accelerated BLAKE3 hasher.
#[derive(Clone, Default)]
pub struct Blake3Hasher {
    inner: ::blake3::Hasher,
}

impl Blake3Hasher {
    #[inline]
    pub fn new() -> Self {
        Self {
            inner: ::blake3::Hasher::new(),
        }
    }

    #[inline]
    pub fn update(&mut self, input: &[u8]) {
        self.inner.update(input);
    }

    #[inline]
    pub fn finalize(&self) -> Blake3Digest {
        Blake3Digest::from(self.inner.finalize())
    }
}

impl io::Write for Blake3Hasher {
    #[inline]
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.inner.update(buf);
        Ok(buf.len())
    }

    #[inline]
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_official_nix_blake3_test_vectors() {
        assert_eq!(
            blake3_hash(b"abc").to_hex(),
            "6437b3ac38465133ffb63b75273a8db548c558465d79db03fd359c6cd5bd9d85"
        );

        // Official BLAKE3 test vectors verified against `nix hash file --type blake3 --base16`.
        let vectors: &[(usize, &str)] = &[
            (
                0,
                "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262",
            ),
            (
                1,
                "2d3adedff11b61f14c886e35afa036736dcd87a74d27b5c1510225d0f592e213",
            ),
            (
                2,
                "7b7015bb92cf0b318037702a6cdd81dee41224f734684c2c122cd6359cb1ee63",
            ),
            (
                3,
                "e1be4d7a8ab5560aa4199eea339849ba8e293d55ca0a81006726d184519e647f",
            ),
            (
                63,
                "e9bc37a594daad83be9470df7f7b3798297c3d834ce80ba85d6e207627b7db7b",
            ),
            (
                64,
                "4eed7141ea4a5cd4b788606bd23f46e212af9cacebacdc7d1f4c6dc7f2511b98",
            ),
            (
                65,
                "de1e5fa0be70df6d2be8fffd0e99ceaa8eb6e8c93a63f2d8d1c30ecb6b263dee",
            ),
            (
                127,
                "d81293fda863f008c09e92fc382a81f5a0b4a1251cba1634016a0f86a6bd640d",
            ),
            (
                128,
                "f17e570564b26578c33bb7f44643f539624b05df1a76c81f30acd548c44b45ef",
            ),
            (
                1023,
                "10108970eeda3eb932baac1428c7a2163b0e924c9a9e25b35bba72b28f70bd11",
            ),
            (
                1024,
                "42214739f095a406f3fc83deb889744ac00df831c10daa55189b5d121c855af7",
            ),
            (
                1025,
                "d00278ae47eb27b34faecf67b4fe263f82d5412916c1ffd97c8cb7fb814b8444",
            ),
            (
                2048,
                "e776b6028c7cd22a4d0ba182a8bf62205d2ef576467e838ed6f2529b85fba24a",
            ),
            (
                2049,
                "5f4d72f40d7a5f82b15ca2b2e44b1de3c2ef86c426c95c1af0b6879522563030",
            ),
            (
                3072,
                "b98cb0ff3623be03326b373de6b9095218513e64f1ee2edd2525c7ad1e5cffd2",
            ),
            (
                4096,
                "015094013f57a5277b59d8475c0501042c0b642e531b0a1c8f58d2163229e969",
            ),
            (
                5120,
                "9cadc15fed8b5d854562b26a9536d9707cadeda9b143978f319ab34230535833",
            ),
            (
                8192,
                "aae792484c8efe4f19e2ca7d371d8c467ffb10748d8a5a1ae579948f718a2a63",
            ),
            (
                65536,
                "68d647e619a930e7b1082f74f334b0c65a315725569bdc123f0ee11881717bfe",
            ),
            (
                102400,
                "bc3e3d41a1146b069abffad3c0d44860cf664390afce4d9661f7902e7943e085",
            ),
        ];

        for &(len, expected) in vectors {
            let input: Vec<u8> = (0..len).map(|i| (i % 251) as u8).collect();
            let digest = blake3_hash(&input);
            assert_eq!(digest.to_hex(), expected, "one-shot mismatch for len={len}");
            assert_eq!(Blake3Digest::from_hex(expected).unwrap(), digest);

            // Verify incremental streaming across uneven chunk boundaries.
            let mut hasher = Blake3Hasher::new();
            for piece in input.chunks(37) {
                hasher.update(piece);
            }
            assert_eq!(
                hasher.finalize(),
                digest,
                "streaming mismatch for len={len}"
            );
        }
    }
}

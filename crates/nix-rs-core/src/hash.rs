//! Cryptographic digests (MD5, SHA-1, SHA-256, SHA-512, BLAKE3) and their Nix encodings.

use crate::blake3::Blake3;
use crate::legacy_hash::{Md5, Sha1};
use crate::{nar, nixbase32};
use base64::{engine::general_purpose::STANDARD, Engine};
use sha2::{Digest, Sha256, Sha512};
use std::fmt;
use std::io;
use std::path::Path;
use std::str::FromStr;

const HEX_LOWER: &[u8; 16] = b"0123456789abcdef";
const HEX_INVALID: u8 = 0xFF;

const HEX_DECODE: [u8; 256] = {
    let mut table = [HEX_INVALID; 256];
    let mut b = b'0';
    while b <= b'9' {
        table[b as usize] = b - b'0';
        b += 1;
    }
    let mut b = b'a';
    while b <= b'f' {
        table[b as usize] = b - b'a' + 10;
        b += 1;
    }
    let mut b = b'A';
    while b <= b'F' {
        table[b as usize] = b - b'A' + 10;
        b += 1;
    }
    table
};

/// Encode `bytes` as lowercase ASCII hex into `out[..bytes.len() * 2]`.
#[inline]
pub(crate) fn encode_hex_buf<'a>(bytes: &[u8], out: &'a mut [u8]) -> &'a [u8] {
    let len = bytes.len() * 2;
    debug_assert!(out.len() >= len);
    for (i, &b) in bytes.iter().enumerate() {
        out[i * 2] = HEX_LOWER[(b >> 4) as usize];
        out[i * 2 + 1] = HEX_LOWER[(b & 0x0f) as usize];
    }
    &out[..len]
}

/// Encode `bytes` as a lowercase hex `String`.
#[inline]
pub(crate) fn encode_hex_string(bytes: &[u8]) -> String {
    let mut buf = vec![0u8; bytes.len() * 2];
    encode_hex_buf(bytes, &mut buf);
    String::from_utf8(buf).unwrap_or_else(|_| unreachable!("hex digits are ASCII"))
}

/// Strictly decode ASCII hex digits (no leading `+`/`-`, no whitespace) into `out`.
pub(crate) fn decode_hex_into(input: &str, out: &mut [u8]) -> Result<(), String> {
    let raw = input.as_bytes();
    if raw.len() != out.len() * 2 {
        return Err(format!(
            "invalid hex length: expected {}, got {}",
            out.len() * 2,
            raw.len()
        ));
    }
    for (dst, pair) in out.iter_mut().zip(raw.as_chunks::<2>().0) {
        let hi = HEX_DECODE[pair[0] as usize];
        let lo = HEX_DECODE[pair[1] as usize];
        if ((hi | lo) & 0xF0) != 0 {
            return Err(format!("invalid hex digit in '{input}'"));
        }
        *dst = (hi << 4) | lo;
    }
    Ok(())
}

/// Strictly decode an even-length ASCII hex string into a `Vec<u8>`.
pub(crate) fn decode_hex(input: &str) -> Result<Vec<u8>, String> {
    if input.len() % 2 != 0 {
        return Err(format!("odd hex length: {}", input.len()));
    }
    let mut out = vec![0u8; input.len() / 2];
    decode_hex_into(input, &mut out)?;
    Ok(out)
}

/// A 256-bit SHA-256 digest stored inline.
///
/// Byte-lexicographical ordering of `[u8; 32]` is identical to the
/// lexicographical ordering of its 64-byte lowercase hexadecimal encoding.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct Sha256Digest(pub [u8; 32]);

impl Sha256Digest {
    #[inline]
    pub fn digest(data: &[u8]) -> Self {
        Self(Sha256::digest(data).into())
    }

    #[inline]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    #[inline]
    pub fn to_hex_bytes(&self) -> [u8; 64] {
        let mut buf = [0u8; 64];
        encode_hex_buf(&self.0, &mut buf);
        buf
    }

    #[inline]
    pub fn to_hex(&self) -> String {
        encode_hex_string(&self.0)
    }

    #[inline]
    pub const fn into_hash(self) -> Hash {
        Hash::Sha256(self.0)
    }
}

impl From<[u8; 32]> for Sha256Digest {
    #[inline]
    fn from(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }
}

impl From<Sha256Digest> for Hash {
    #[inline]
    fn from(digest: Sha256Digest) -> Self {
        Hash::Sha256(digest.0)
    }
}

impl AsRef<[u8]> for Sha256Digest {
    #[inline]
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl fmt::Display for Sha256Digest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let hex = self.to_hex_bytes();
        let s = std::str::from_utf8(&hex).unwrap_or_else(|_| unreachable!("hex digits are ASCII"));
        f.write_str(s)
    }
}

/// A streaming digest algorithm for flat files and serialized data such as NARs.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum HashAlgorithm {
    Md5,
    Sha1,
    Sha256,
    Sha512,
    Blake3,
}

impl HashAlgorithm {
    pub fn parse(name: &str) -> Result<Self, String> {
        match name {
            "md5" => Ok(Self::Md5),
            "sha1" => Ok(Self::Sha1),
            "sha256" => Ok(Self::Sha256),
            "sha512" => Ok(Self::Sha512),
            "blake3" => Ok(Self::Blake3),
            _ => Err(format!("unknown hash algorithm '{name}'")),
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Md5 => "md5",
            Self::Sha1 => "sha1",
            Self::Sha256 => "sha256",
            Self::Sha512 => "sha512",
            Self::Blake3 => "blake3",
        }
    }

    pub const fn digest_len(self) -> usize {
        match self {
            Self::Md5 => 16,
            Self::Sha1 => 20,
            Self::Sha256 => 32,
            Self::Sha512 => 64,
            Self::Blake3 => 32,
        }
    }

    pub fn hash_bytes(self, data: &[u8]) -> Hash {
        match self {
            Self::Md5 => Hash::md5(data),
            Self::Sha1 => Hash::sha1(data),
            Self::Sha256 => Hash::sha256(data),
            Self::Sha512 => Hash::sha512(data),
            Self::Blake3 => Hash::blake3(data),
        }
    }

    pub fn hash_with(
        self,
        write: impl FnOnce(&mut dyn io::Write) -> io::Result<()>,
    ) -> io::Result<Hash> {
        match self {
            Self::Md5 => {
                let mut sink = Md5::new();
                write(&mut sink)?;
                Ok(Hash::Md5(sink.finalize()))
            }
            Self::Sha1 => {
                let mut sink = Sha1::new();
                write(&mut sink)?;
                Ok(Hash::Sha1(sink.finalize()))
            }
            Self::Sha256 => {
                let mut sink = Sha256::new();
                write(&mut sink)?;
                Ok(Hash::Sha256(sink.finalize().into()))
            }
            Self::Sha512 => {
                let mut sink = Sha512::new();
                write(&mut sink)?;
                Ok(Hash::Sha512(sink.finalize().into()))
            }
            Self::Blake3 => {
                let mut sink = Blake3::new();
                write(&mut sink)?;
                Ok(Hash::Blake3(sink.finalize()))
            }
        }
    }

    /// Hash the canonical NAR serialization of `path` using a monomorphized writer.
    pub fn hash_nar(self, path: &Path) -> io::Result<Hash> {
        match self {
            Self::Md5 => {
                let mut sink = Md5::new();
                nar::encode(path, &mut sink)?;
                Ok(Hash::Md5(sink.finalize()))
            }
            Self::Sha1 => {
                let mut sink = Sha1::new();
                nar::encode(path, &mut sink)?;
                Ok(Hash::Sha1(sink.finalize()))
            }
            Self::Sha256 => {
                let mut sink = Sha256::new();
                nar::encode(path, &mut sink)?;
                Ok(Hash::Sha256(sink.finalize().into()))
            }
            Self::Sha512 => {
                let mut sink = Sha512::new();
                nar::encode(path, &mut sink)?;
                Ok(Hash::Sha512(sink.finalize().into()))
            }
            Self::Blake3 => {
                let mut sink = Blake3::new();
                nar::encode(path, &mut sink)?;
                Ok(Hash::Blake3(sink.finalize()))
            }
        }
    }
}

impl fmt::Display for HashAlgorithm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for HashAlgorithm {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

/// A digest with its algorithm and byte length tied together.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum Hash {
    Md5([u8; 16]),
    Sha1([u8; 20]),
    Sha256([u8; 32]),
    Sha512([u8; 64]),
    Blake3([u8; 32]),
}

impl Hash {
    pub fn md5(data: &[u8]) -> Self {
        let mut h = Md5::new();
        h.update(data);
        Self::Md5(h.finalize())
    }

    pub fn sha1(data: &[u8]) -> Self {
        let mut h = Sha1::new();
        h.update(data);
        Self::Sha1(h.finalize())
    }

    pub fn sha256(data: &[u8]) -> Self {
        Self::Sha256(Sha256::digest(data).into())
    }

    pub fn sha512(data: &[u8]) -> Self {
        Self::Sha512(Sha512::digest(data).into())
    }

    pub fn blake3(data: &[u8]) -> Self {
        Self::Blake3(Blake3::digest(data))
    }

    pub fn from_bytes(algo: HashAlgorithm, bytes: &[u8]) -> Result<Self, String> {
        if bytes.len() != algo.digest_len() {
            return Err(format!(
                "wrong digest length for {}: expected {}, got {}",
                algo.as_str(),
                algo.digest_len(),
                bytes.len()
            ));
        }
        Ok(match algo {
            HashAlgorithm::Md5 => Self::Md5(bytes.try_into().map_err(|_| "invalid digest size")?),
            HashAlgorithm::Sha1 => Self::Sha1(bytes.try_into().map_err(|_| "invalid digest size")?),
            HashAlgorithm::Sha256 => {
                Self::Sha256(bytes.try_into().map_err(|_| "invalid digest size")?)
            }
            HashAlgorithm::Sha512 => {
                Self::Sha512(bytes.try_into().map_err(|_| "invalid digest size")?)
            }
            HashAlgorithm::Blake3 => {
                Self::Blake3(bytes.try_into().map_err(|_| "invalid digest size")?)
            }
        })
    }

    /// Parse a Nix hash string in SRI (`algo-b64`), `algo:<hex|nix32|b64>`,
    /// or bare `<hex|nix32|b64>` (when `algo_hint` is provided).
    pub fn parse_nix(algo_hint: Option<HashAlgorithm>, input: &str) -> Result<Self, String> {
        // Distinguish SRI (`algo-b64`) from `algo:rest` by whichever separator comes first.
        // Never fall through when an SRI prefix contains an unknown algorithm.
        let dash = input.find('-');
        let colon = input.find(':');
        let is_sri = match (dash, colon) {
            (Some(d), Some(c)) => d < c,
            (Some(_), None) => true,
            _ => false,
        };
        if is_sri {
            let (prefix, rest) = input.split_once('-').ok_or("missing SRI separator")?;
            let algo = HashAlgorithm::parse(prefix)?;
            if let Some(hint) = algo_hint {
                if hint != algo {
                    return Err(format!(
                        "hash algorithm mismatch: expected {}, got {}",
                        hint.as_str(),
                        algo.as_str()
                    ));
                }
            }
            let bytes = STANDARD
                .decode(rest)
                .map_err(|e| format!("invalid base64 SRI hash: {e}"))?;
            return Self::from_bytes(algo, &bytes);
        }

        let (algo, raw) = if let Some((prefix, rest)) = input.split_once(':') {
            let algo = HashAlgorithm::parse(prefix)?;
            if let Some(hint) = algo_hint {
                if hint != algo {
                    return Err(format!(
                        "hash algorithm mismatch: expected {}, got {}",
                        hint.as_str(),
                        algo.as_str()
                    ));
                }
            }
            (algo, rest)
        } else {
            let algo = algo_hint.ok_or_else(|| format!("missing hash algorithm in '{input}'"))?;
            (algo, input)
        };
        let size = algo.digest_len();
        let bytes = if raw.len() == size * 2 && raw.is_ascii() {
            decode_hex(raw)?
        } else if raw.len() == (size * 8).div_ceil(5) {
            nixbase32::decode(raw).map_err(|e| e.to_string())?
        } else {
            STANDARD
                .decode(raw)
                .map_err(|e| format!("invalid hash '{input}': {e}"))?
        };
        Self::from_bytes(algo, &bytes)
    }

    pub const fn algorithm_kind(&self) -> HashAlgorithm {
        match self {
            Self::Md5(_) => HashAlgorithm::Md5,
            Self::Sha1(_) => HashAlgorithm::Sha1,
            Self::Sha256(_) => HashAlgorithm::Sha256,
            Self::Sha512(_) => HashAlgorithm::Sha512,
            Self::Blake3(_) => HashAlgorithm::Blake3,
        }
    }

    pub const fn algorithm(&self) -> &'static str {
        self.algorithm_kind().as_str()
    }

    pub const fn sha256_digest(&self) -> Option<Sha256Digest> {
        match self {
            Self::Sha256(bytes) => Some(Sha256Digest(*bytes)),
            _ => None,
        }
    }

    pub fn as_bytes(&self) -> &[u8] {
        match self {
            Self::Md5(bytes) => bytes,
            Self::Sha1(bytes) => bytes,
            Self::Sha256(bytes) => bytes,
            Self::Sha512(bytes) => bytes,
            Self::Blake3(bytes) => bytes,
        }
    }

    pub fn to_sri(&self) -> String {
        format!("{}-{}", self.algorithm(), self.to_base64())
    }

    pub fn to_base64(&self) -> String {
        STANDARD.encode(self.as_bytes())
    }

    pub fn to_base32(&self) -> String {
        nixbase32::encode(self.as_bytes())
    }

    pub fn to_hex(&self) -> String {
        encode_hex_string(self.as_bytes())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nix_hash_file_vectors() {
        // nix hash file --type <algo> --sri / --base32 on the exact bytes.
        for (hash, sri, base32) in [
            (Hash::sha256(b""),
             "sha256-47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=",
             "0mdqa9w1p6cmli6976v4wi0sw9r4p5prkj7lzfd1877wk11c9c73"),
            (Hash::sha256(b"abc"),
             "sha256-ungWv48Bz+pBQUDeXa4iI7ADYaOWF3qctBD/YfIAFa0=",
             "1b8m03r63zqhnjf7l5wnldhh7c134ap5vpj0850ymkq1iyzicy5s"),
            (Hash::sha512(b""),
             "sha512-z4PhNX7vuL3xVChQ1m2AB9Yg5AULVxXcg/SpIdNs6c5H0NE8XYXysP+DGNKHfuwvY7kxvUdBeoGlODJ6+SfaPg==",
             "0zdl9zrg8r3i9c1g90lgg9ip5ijzv3yhz91i0zzn3r8ap9ws784gkp9dk9j3aglhgf1amqb0pj21mh7h1nxcl18akqvvf7ggqsy30yg"),
            (Hash::sha512(b"abc"),
             "sha512-3a81oZNherrMQXNJriBBMRLm+k6JqX6iCp7u5ktV05ohkpkqJ0/BqDa6PCOj/uu9RU1EI2Q86A4qmslPpUyknw==",
             "2gs8k559z4rlahfx0y688s49m2vvszylcikrfinm30ly9rak69236nkam5ydvly1ai7xac99vxfc4ii84hawjbk876blyk1jfhkbbyx"),
        ] {
            assert_eq!(hash.to_sri(), sri);
            assert_eq!(hash.to_base32(), base32);
            assert_eq!(nixbase32::decode(base32).unwrap(), hash.as_bytes());
        }
    }

    #[test]
    fn blake3_vectors_and_algorithm_traits() {
        assert_eq!(
            Hash::blake3(b"").to_hex(),
            "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262"
        );
        assert_eq!(
            Hash::blake3(b"abc").to_hex(),
            "6437b3ac38465133ffb63b75273a8db548c558465d79db03fd359c6cd5bd9d85"
        );
        let big: Vec<u8> = (0..102400).map(|i| (i % 251) as u8).collect();
        assert_eq!(
            Hash::blake3(&big).to_hex(),
            "bc3e3d41a1146b069abffad3c0d44860cf664390afce4d9661f7902e7943e085"
        );
        let streamed = HashAlgorithm::Blake3
            .hash_with(|w| {
                for chunk in big.chunks(37) {
                    w.write_all(chunk)?;
                }
                Ok(())
            })
            .unwrap();
        assert_eq!(streamed, Hash::blake3(&big));
        assert_eq!(streamed.algorithm_kind(), HashAlgorithm::Blake3);
        assert_eq!(HashAlgorithm::from_str("blake3").unwrap(), HashAlgorithm::Blake3);
        assert_eq!(HashAlgorithm::Blake3.to_string(), "blake3");

        let b3 = Hash::blake3(b"abc");
        assert_eq!(Hash::parse_nix(None, &b3.to_sri()).unwrap(), b3);
        assert_eq!(
            Hash::parse_nix(None, &format!("blake3:{}", b3.to_hex())).unwrap(),
            b3
        );
        assert_eq!(
            Hash::parse_nix(Some(HashAlgorithm::Blake3), &b3.to_base32()).unwrap(),
            b3
        );
    }

    #[test]
    fn nix_hash_string_long_vectors() {
        assert_eq!(
            Hash::sha256(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq").to_hex(),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );
        assert_eq!(
            Hash::sha512(
                b"abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmn\
                         hijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu"
            )
            .to_hex(),
            "8e959b75dae313da8cf4f72814fc143f8f7779c6eb9f7fa17299aeadb6889018\
             501d289e4900f7e4331b99dec4b5433ac7d329eeb6dd26545e96e55b874be909"
        );
        assert_eq!(Hash::md5(b"").to_hex(), "d41d8cd98f00b204e9800998ecf8427e");
        assert_eq!(
            Hash::md5(b"abc").to_hex(),
            "900150983cd24fb0d6963f7d28e17f72"
        );
        assert_eq!(
            Hash::md5(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq").to_hex(),
            "8215ef0796a20bcaaae116d3876c664a"
        );
        assert_eq!(
            Hash::sha1(b"").to_hex(),
            "da39a3ee5e6b4b0d3255bfef95601890afd80709"
        );
        assert_eq!(
            Hash::sha1(b"abc").to_hex(),
            "a9993e364706816aba3e25717850c26c9cd0d89d"
        );
        assert_eq!(
            Hash::sha1(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq").to_hex(),
            "84983e441c3bd26ebaae4aa1f95129e5e54670f1"
        );
        // Streaming boundary test across 64-byte block size
        let msg = b"0123456789abcdef".repeat(10);
        let streamed_md5 = HashAlgorithm::Md5
            .hash_with(|w| {
                for chunk in msg.chunks(7) {
                    w.write_all(chunk)?;
                }
                Ok(())
            })
            .unwrap();
        assert_eq!(streamed_md5, Hash::md5(&msg));
        let streamed_sha1 = HashAlgorithm::Sha1
            .hash_with(|w| {
                for chunk in msg.chunks(13) {
                    w.write_all(chunk)?;
                }
                Ok(())
            })
            .unwrap();
        assert_eq!(streamed_sha1, Hash::sha1(&msg));
    }

    #[test]
    fn parses_nix_hash_formats() {
        let h = Hash::sha256(b"abc");
        assert_eq!(Hash::parse_nix(None, &h.to_sri()).unwrap(), h);
        assert_eq!(
            Hash::parse_nix(Some(HashAlgorithm::Sha256), &h.to_sri()).unwrap(),
            h
        );
        assert!(Hash::parse_nix(Some(HashAlgorithm::Sha512), &h.to_sri()).is_err());
        assert_eq!(
            Hash::parse_nix(None, &format!("sha256:{}", h.to_hex())).unwrap(),
            h
        );
        assert_eq!(
            Hash::parse_nix(Some(HashAlgorithm::Sha256), &h.to_base32()).unwrap(),
            h
        );
        assert_eq!(
            Hash::parse_nix(Some(HashAlgorithm::Sha256), &h.to_base64()).unwrap(),
            h
        );
        assert!(Hash::parse_nix(None, &h.to_hex()).is_err());
    }

    #[test]
    fn rejects_plus_in_hex_and_unknown_sri_algorithm() {
        // Previously `u8::from_str_radix("+a", 16)` accepted `"+a"` as `0x0a`.
        let signed_hex = format!("+a{}", "00".repeat(31));
        assert!(Hash::parse_nix(Some(HashAlgorithm::Sha256), &signed_hex).is_err());
        assert!(Hash::parse_nix(None, &format!("sha256:{signed_hex}")).is_err());

        // Unknown SRI algorithm must report unknown algorithm instead of falling through.
        let err = Hash::parse_nix(
            Some(HashAlgorithm::Sha256),
            "unknown-47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=",
        )
        .unwrap_err();
        assert!(err.contains("unknown hash algorithm 'unknown'"), "{err}");

        let err2 = Hash::parse_nix(
            None,
            "sha3-47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=",
        )
        .unwrap_err();
        assert!(err2.contains("unknown hash algorithm 'sha3'"), "{err2}");
    }

    #[test]
    fn sha256_digest_order_matches_hex_order() {
        let a = Sha256Digest::digest(b"alpha");
        let b = Sha256Digest::digest(b"beta");
        assert_eq!(a.cmp(&b), a.to_hex().cmp(&b.to_hex()));
        assert_eq!(a.to_string(), a.to_hex());
        assert_eq!(Hash::from(a).sha256_digest(), Some(a));
    }
}

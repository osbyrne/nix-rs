//! Cryptographic digests (MD5, SHA-1, SHA-256, SHA-512) and their Nix encodings.

use crate::legacy_hash::{Md5, Sha1};
use crate::nixbase32;
use base64::{engine::general_purpose::STANDARD, Engine};
use sha2::{Digest, Sha256, Sha512};
use std::fmt::Write;
use std::io;

/// A streaming digest sink for flat files and serialized data such as NARs.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HashAlgorithm {
    Md5,
    Sha1,
    Sha256,
    Sha512,
}

impl HashAlgorithm {
    pub fn parse(name: &str) -> Result<Self, String> {
        match name {
            "md5" => Ok(Self::Md5),
            "sha1" => Ok(Self::Sha1),
            "sha256" => Ok(Self::Sha256),
            "sha512" => Ok(Self::Sha512),
            _ => Err(format!("unknown hash algorithm '{name}'")),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Md5 => "md5",
            Self::Sha1 => "sha1",
            Self::Sha256 => "sha256",
            Self::Sha512 => "sha512",
        }
    }

    pub fn digest_len(self) -> usize {
        match self {
            Self::Md5 => 16,
            Self::Sha1 => 20,
            Self::Sha256 => 32,
            Self::Sha512 => 64,
        }
    }

    pub fn hash_bytes(self, data: &[u8]) -> Hash {
        match self {
            Self::Md5 => Hash::md5(data),
            Self::Sha1 => Hash::sha1(data),
            Self::Sha256 => Hash::sha256(data),
            Self::Sha512 => Hash::sha512(data),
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
        }
    }
}

/// A digest with its algorithm and byte length tied together.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum Hash {
    Md5([u8; 16]),
    Sha1([u8; 20]),
    Sha256([u8; 32]),
    Sha512([u8; 64]),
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
            HashAlgorithm::Md5 => Self::Md5(bytes.try_into().unwrap()),
            HashAlgorithm::Sha1 => Self::Sha1(bytes.try_into().unwrap()),
            HashAlgorithm::Sha256 => Self::Sha256(bytes.try_into().unwrap()),
            HashAlgorithm::Sha512 => Self::Sha512(bytes.try_into().unwrap()),
        })
    }

    /// Parse a Nix hash string in SRI (`algo-b64`), `algo:<hex|nix32|b64>`,
    /// or bare `<hex|nix32|b64>` (when `algo_hint` is provided).
    pub fn parse_nix(algo_hint: Option<HashAlgorithm>, input: &str) -> Result<Self, String> {
        if let Some((prefix, rest)) = input.split_once('-') {
            if let Ok(algo) = HashAlgorithm::parse(prefix) {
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
            (0..raw.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(&raw[i..i + 2], 16).map_err(|e| e.to_string()))
                .collect::<Result<Vec<_>, _>>()?
        } else if raw.len() == (size * 8).div_ceil(5) {
            nixbase32::decode(raw).map_err(|e| e.to_string())?
        } else {
            STANDARD
                .decode(raw)
                .map_err(|e| format!("invalid hash '{input}': {e}"))?
        };
        Self::from_bytes(algo, &bytes)
    }

    pub fn algorithm(&self) -> &'static str {
        match self {
            Self::Md5(_) => "md5",
            Self::Sha1(_) => "sha1",
            Self::Sha256(_) => "sha256",
            Self::Sha512(_) => "sha512",
        }
    }

    pub fn as_bytes(&self) -> &[u8] {
        match self {
            Self::Md5(bytes) => bytes,
            Self::Sha1(bytes) => bytes,
            Self::Sha256(bytes) => bytes,
            Self::Sha512(bytes) => bytes,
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
        let mut hex = String::with_capacity(self.as_bytes().len() * 2);
        for byte in self.as_bytes() {
            write!(hex, "{byte:02x}").unwrap();
        }
        hex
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
}

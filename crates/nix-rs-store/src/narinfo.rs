//! Parsing and detached Ed25519 verification of Nix binary cache metadata.

use crate::{ContentAddress, StoreHash};
use base64::{engine::general_purpose::STANDARD, Engine};
use nix_rs_core::StorePath;
use ring::signature::{Ed25519KeyPair, KeyPair, UnparsedPublicKey, ED25519};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

/// Default trusted-public-keys entry from the Nix configuration manual.
pub const NIXOS_CACHE_KEY: &str = "cache.nixos.org-1:6NCHdD59X431o0gWypbMrAURkbJ16ZPMQFGspcDShjY=";

#[derive(Clone, Debug)]
pub struct TrustedKey {
    name: String,
    bytes: [u8; 32],
}

impl TrustedKey {
    /// Parse a Nix `name:base64` public key, never a secret key.
    pub fn parse(key: &str) -> Result<Self, String> {
        let (name, data) = key
            .split_once(':')
            .filter(|(name, _)| !name.is_empty() && !name.contains(char::is_whitespace))
            .ok_or("expected a named public key")?;
        let bytes = STANDARD
            .decode(data)
            .map_err(|_| "invalid public key encoding")?
            .try_into()
            .map_err(|_| "expected a 32-byte Ed25519 public key")?;
        Ok(Self {
            name: name.into(),
            bytes,
        })
    }

    pub fn name(&self) -> &str {
        &self.name
    }
}

/// A Nix Ed25519 signing key (`<name>:<base64(64 bytes)>`) used to sign
/// binary cache `.narinfo` records on push.
pub struct SecretKey {
    name: String,
    keypair: Ed25519KeyPair,
}

impl SecretKey {
    /// Parse a Nix secret key string (`<name>:<base64(64-byte seed+pubkey)>`).
    pub fn parse(key: &str) -> Result<Self, String> {
        let key = key.trim();
        let (name, data) = key
            .split_once(':')
            .filter(|(name, _)| !name.is_empty() && !name.contains(char::is_whitespace))
            .ok_or("expected a named secret key")?;
        let raw = STANDARD
            .decode(data)
            .map_err(|_| "invalid secret key base64 encoding")?;
        let keypair = match raw.len() {
            64 => Ed25519KeyPair::from_seed_and_public_key(&raw[..32], &raw[32..64])
                .map_err(|_| "invalid Ed25519 secret/public key bytes")?,
            32 => Ed25519KeyPair::from_seed_unchecked(&raw[..32])
                .map_err(|_| "invalid Ed25519 seed bytes")?,
            _ => return Err("expected a 64-byte Nix Ed25519 secret key".into()),
        };
        Ok(Self {
            name: name.into(),
            keypair,
        })
    }

    /// Load a Nix secret key from a file on disk.
    pub fn from_file(path: &Path) -> Result<Self, String> {
        let text = fs::read_to_string(path)
            .map_err(|e| format!("reading secret key '{}': {e}", path.display()))?;
        Self::parse(&text)
    }

    /// Sign a canonical Nix store path fingerprint and return `<name>:<base64>`.
    pub fn sign_fingerprint(&self, fingerprint: &str) -> String {
        let sig = self.keypair.sign(fingerprint.as_bytes());
        format!("{}:{}", self.name, STANDARD.encode(sig.as_ref()))
    }

    /// Return the corresponding Nix public key string (`<name>:<base64>`).
    pub fn public_key_string(&self) -> String {
        format!(
            "{}:{}",
            self.name,
            STANDARD.encode(self.keypair.public_key().as_ref())
        )
    }
}

/// Compute the canonical Nix `ValidPathInfo::fingerprint` string.
pub fn compute_fingerprint(
    path: &StorePath,
    nar_hash: &StoreHash,
    nar_size: u64,
    references: &BTreeSet<StorePath>,
) -> String {
    let refs = references
        .iter()
        .map(StorePath::as_str)
        .collect::<Vec<_>>()
        .join(",");
    format!(
        "1;{path};{}:{};{nar_size};{refs}",
        nar_hash.algorithm(),
        nar_hash.to_base32()
    )
}

/// A verified Nix fingerprint and associated transport metadata.
///
/// Only `path`, `nar_hash`, `nar_size` and `references` are signed. Treat the
/// URL and other fields as untrusted. Check the uncompressed NAR against
/// the signed hash and size before importing it into a store.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NarInfo {
    pub path: StorePath,
    pub nar_hash: StoreHash,
    pub nar_size: u64,
    pub references: BTreeSet<StorePath>,
    pub url: String,
    pub compression: String,
    pub file_hash: Option<StoreHash>,
    pub file_size: Option<u64>,
    pub deriver: Option<StorePath>,
    pub ca: Option<ContentAddress>,
    /// The first signature that verified under a trusted key.
    pub signature: String,
}

impl NarInfo {
    /// Compute the canonical Nix fingerprint string for this `NarInfo`.
    pub fn fingerprint(&self) -> String {
        compute_fingerprint(&self.path, &self.nar_hash, self.nar_size, &self.references)
    }

    /// Format this record as canonical Nix `.narinfo` text.
    pub fn to_narinfo_string(&self, extra_sigs: &[String]) -> String {
        let mut out = String::new();
        out.push_str(&format!("StorePath: {}\n", self.path.as_str()));
        out.push_str(&format!("URL: {}\n", self.url));
        out.push_str(&format!("Compression: {}\n", self.compression));
        if let Some(fh) = &self.file_hash {
            out.push_str(&format!("FileHash: {}:{}\n", fh.algorithm(), fh.to_base32()));
        }
        if let Some(fs) = self.file_size {
            out.push_str(&format!("FileSize: {fs}\n"));
        }
        out.push_str(&format!(
            "NarHash: {}:{}\n",
            self.nar_hash.algorithm(),
            self.nar_hash.to_base32()
        ));
        out.push_str(&format!("NarSize: {}\n", self.nar_size));
        if !self.references.is_empty() {
            let refs = self
                .references
                .iter()
                .map(StorePath::base_name)
                .collect::<Vec<_>>()
                .join(" ");
            out.push_str(&format!("References: {refs}\n"));
        }
        if let Some(drv) = &self.deriver {
            out.push_str(&format!("Deriver: {}\n", drv.base_name()));
        }
        if let Some(ca) = &self.ca {
            out.push_str(&format!("CA: {}\n", ca.as_raw()));
        }
        let mut emitted = BTreeSet::new();
        if !self.signature.is_empty() && emitted.insert(self.signature.as_str()) {
            out.push_str(&format!("Sig: {}\n", self.signature));
        }
        for sig in extra_sigs {
            if !sig.is_empty() && emitted.insert(sig.as_str()) {
                out.push_str(&format!("Sig: {sig}\n"));
            }
        }
        out
    }

    /// Parse a `.narinfo` record without verifying Ed25519 signatures.
    /// Only call this when the user explicitly requests `--no-check-sigs`.
    pub fn parse_unverified(input: &str, expected: &StorePath) -> Result<Self, String> {
        Self::parse_inner(input, expected, None)
    }

    /// Check the full requested path, including the name omitted from the
    /// request URL. At least one signature must verify, even for CA paths.
    pub fn parse_and_verify(
        input: &str,
        expected: &StorePath,
        keys: &[TrustedKey],
    ) -> Result<Self, String> {
        Self::parse_inner(input, expected, Some(keys))
    }

    fn parse_inner(
        input: &str,
        expected: &StorePath,
        keys: Option<&[TrustedKey]>,
    ) -> Result<Self, String> {
        let mut fields = BTreeMap::new();
        let mut signatures = Vec::new();
        for line in input.lines() {
            let line = line.trim_end_matches('\r');
            if line.is_empty() {
                continue;
            }
            let (field, value) = line.split_once(':').ok_or("malformed narinfo line")?;
            let value = value.trim();
            if field == "Sig" {
                // Bound verification work even if a peer fills a response
                // with thousands of bogus signatures for a trusted name.
                if signatures.len() >= 64 {
                    return Err("too many narinfo signatures".into());
                }
                signatures.push(value);
            } else if fields.insert(field, value).is_some() {
                return Err(format!("duplicate narinfo field '{field}'"));
            }
        }
        let required = |field: &str| {
            fields
                .get(field)
                .copied()
                .filter(|v| !v.is_empty())
                .ok_or_else(|| format!("missing narinfo field '{field}'"))
        };
        if required("StorePath")? != expected.as_str() {
            return Err("unexpected StorePath".into());
        }
        let parse_base = |base: &str| {
            let dir = expected.store_dir();
            StorePath::parse_in(dir, &format!("{dir}/{base}")).map_err(|err| err.to_string())
        };
        let references = fields
            .get("References")
            .copied()
            .unwrap_or_default()
            .split_ascii_whitespace()
            .map(parse_base)
            .collect::<Result<BTreeSet<_>, _>>()?;
        let nar_hash = StoreHash::parse(required("NarHash")?)?;
        let nar_size = required("NarSize")?
            .parse::<u64>()
            .map_err(|_| "invalid NarSize")?;
        if nar_size == 0 {
            return Err("zero NarSize".into());
        }

        let signature = if let Some(keys) = keys {
            let fingerprint = compute_fingerprint(expected, &nar_hash, nar_size, &references);
            signatures
                .into_iter()
                .find(|sig| {
                    let Some((name, data)) = sig.split_once(':') else {
                        return false;
                    };
                    let Ok(bytes) = STANDARD.decode(data) else {
                        return false;
                    };
                    keys.iter().any(|key| {
                        key.name == name
                            && UnparsedPublicKey::new(&ED25519, key.bytes)
                                .verify(fingerprint.as_bytes(), &bytes)
                                .is_ok()
                    })
                })
                .ok_or("no valid trusted narinfo signature")?
                .to_owned()
        } else {
            signatures.into_iter().next().unwrap_or_default().to_owned()
        };

        Ok(Self {
            path: expected.clone(),
            nar_hash,
            nar_size,
            references,
            url: required("URL")?.into(),
            compression: fields.get("Compression").copied().unwrap_or("bzip2").into(),
            file_hash: fields
                .get("FileHash")
                .map(|v| StoreHash::parse(v))
                .transpose()?,
            file_size: fields
                .get("FileSize")
                .map(|v| v.parse().map_err(|_| "invalid FileSize"))
                .transpose()?,
            deriver: fields
                .get("Deriver")
                .copied()
                .filter(|v| *v != "unknown-deriver")
                .map(parse_base)
                .transpose()?,
            ca: fields
                .get("CA")
                .map(|v| ContentAddress::parse(v))
                .transpose()?,
            signature,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // https://cache.nixos.org/2lgm4lkhnszawf9p3z1hpzzayczhv0ns.narinfo
    const BASH: &str = include_str!("../tests/fixtures/bash.narinfo");

    fn parse(input: &str) -> Result<NarInfo, String> {
        let path =
            StorePath::parse("/nix/store/2lgm4lkhnszawf9p3z1hpzzayczhv0ns-bash-5.3").unwrap();
        NarInfo::parse_and_verify(input, &path, &[TrustedKey::parse(NIXOS_CACHE_KEY).unwrap()])
    }

    #[test]
    fn verifies_real_signature_and_canonicalizes_references() {
        let info = parse(BASH).unwrap();
        assert_eq!(info.references.len(), 3);
        assert!(info.references.contains(&info.path));
        assert_eq!(info.nar_size, 15967464);
        assert_eq!(info.file_size, Some(3231795));
        assert_eq!(info.compression, "zstd");
        assert_eq!(info.deriver.as_ref().unwrap().name(), "bash-5.3.drv");
        let reversed = info
            .references
            .iter()
            .rev()
            .map(StorePath::base_name)
            .collect::<Vec<_>>()
            .join(" ");
        let mut reordered = String::from("Sig: unknown:AA==\n");
        for line in BASH.lines() {
            if line.starts_with("References:") {
                reordered.push_str(&format!("References: {reversed}"));
            } else {
                reordered.push_str(line);
            }
            reordered.push_str("\r\n");
        }
        assert_eq!(parse(&reordered).unwrap(), info);
    }

    #[test]
    fn rejects_tampering_ambiguous_fields_and_untrusted_signers() {
        for input in [
            BASH.replacen("bash-5.3", "bash-5.4", 1),
            BASH.replace("15967464", "15967465"),
            BASH.replace("musl-1.2.6", "musl-1.2.7"),
            BASH.replace("NarHash: sha256:0", "NarHash: sha256:1"),
            BASH.replace("A9y2", "B9y2"),
            BASH.replace("cache.nixos.org-1:", "unknown:"),
            BASH.split_once("Sig:").unwrap().0.to_owned(),
            format!("{BASH}NarSize: 15967464\n"),
        ] {
            assert!(parse(&input).is_err(), "{input}");
        }
        assert!(TrustedKey::parse("test:AA==").is_err());
        assert!(TrustedKey::parse("invalid").is_err());
    }
}

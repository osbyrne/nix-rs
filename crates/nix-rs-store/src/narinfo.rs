//! Parsing, URL validation, and detached Ed25519 verification of Nix binary
//! cache metadata.

use crate::ContentAddress;
use base64::{engine::general_purpose::STANDARD, Engine};
use hyper::Uri;
use nix_rs_core::{Hash, StorePath};
use ring::signature::{Ed25519KeyPair, KeyPair, UnparsedPublicKey, ED25519};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Component, Path, PathBuf};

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
    nar_hash: &Hash,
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
    pub nar_hash: Hash,
    pub nar_size: u64,
    pub references: BTreeSet<StorePath>,
    pub url: String,
    pub compression: String,
    pub file_hash: Option<Hash>,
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

    /// Validate that an unsigned `NarInfo.url` is a safe relative path inside a
    /// `file://` binary cache directory.
    ///
    /// Rejects empty strings, NUL bytes, absolute paths (`/…`), URL schemes
    /// (`://`), backslashes, and any `..` traversal component.
    pub fn validate_file_cache_url(&self) -> Result<PathBuf, String> {
        validate_file_cache_rel_url(&self.url)
    }

    /// Resolve and validate an unsigned `NarInfo.url` against an HTTP(S)
    /// `substituter_base` URL, rejecting SSRF targets (non-same-origin URLs,
    /// non-HTTP(S) schemes, credentials/`@`, protocol-relative `//`, fragments,
    /// NUL/control characters, and `..` path traversal).
    pub fn resolve_http_url(&self, substituter_base: &str) -> Result<Uri, String> {
        resolve_same_origin_http_url(substituter_base, &self.url)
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
            out.push_str(&format!("CA: {ca}\n"));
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
        let nar_hash = Hash::parse_nix(None, required("NarHash")?)?;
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
                .map(|v| Hash::parse_nix(None, v))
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

/// Validate a relative `NarInfo.url` for a `file://` binary cache.
pub(crate) fn validate_file_cache_rel_url(url: &str) -> Result<PathBuf, String> {
    if url.is_empty() {
        return Err("invalid narinfo URL: empty path".into());
    }
    if url.contains('\0') {
        return Err("invalid narinfo URL: contains NUL byte".into());
    }
    if url.starts_with('/') || url.starts_with('\\') {
        return Err(format!(
            "invalid file cache narinfo URL '{url}': absolute path rejected"
        ));
    }
    if url.contains("://") || url.contains('\\') {
        return Err(format!(
            "invalid file cache narinfo URL '{url}': scheme or backslash rejected"
        ));
    }

    let mut clean = PathBuf::new();
    let mut has_normal = false;
    for comp in Path::new(url).components() {
        match comp {
            Component::Normal(seg) => {
                if seg.is_empty() {
                    return Err(format!("invalid file cache narinfo URL '{url}'"));
                }
                has_normal = true;
                clean.push(seg);
            }
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(format!(
                    "invalid file cache narinfo URL '{url}': path traversal rejected"
                ));
            }
        }
    }
    if !has_normal {
        return Err(format!("invalid file cache narinfo URL '{url}'"));
    }
    Ok(clean)
}

fn origin_of_uri(uri: &Uri) -> Result<(&str, String, u16), String> {
    let scheme = uri
        .scheme_str()
        .ok_or_else(|| format!("URI '{uri}' missing scheme"))?;
    let default_port = match scheme {
        "http" => 80u16,
        "https" => 443u16,
        other => {
            return Err(format!(
                "unsupported URI scheme '{other}' in '{uri}' (expected http or https)"
            ));
        }
    };
    let authority = uri
        .authority()
        .ok_or_else(|| format!("URI '{uri}' missing authority"))?;
    if authority.as_str().contains('@') {
        return Err(format!("URI '{uri}' must not contain credentials"));
    }
    let host = uri
        .host()
        .ok_or_else(|| format!("URI '{uri}' missing host"))?
        .to_ascii_lowercase();
    let port = uri.port_u16().unwrap_or(default_port);
    Ok((scheme, host, port))
}

fn path_has_dotdot(path: &str) -> bool {
    let path_only = path.split(['?', '#']).next().unwrap_or(path);
    path_only.split('/').any(|seg| {
        seg == ".."
            || seg.eq_ignore_ascii_case("%2e%2e")
            || seg.eq_ignore_ascii_case(".%2e")
            || seg.eq_ignore_ascii_case("%2e.")
    })
}

/// Resolve an untrusted `NarInfo.url` against `substituter_base` and enforce
/// strict same-origin and path-traversal invariants.
pub(crate) fn resolve_same_origin_http_url(
    substituter_base: &str,
    nar_url: &str,
) -> Result<Uri, String> {
    if nar_url.is_empty() {
        return Err("invalid narinfo URL: empty".into());
    }
    if nar_url
        .bytes()
        .any(|b| b == 0 || b < 0x20 || b == 0x7f || b == b'\\')
    {
        return Err(format!(
            "invalid narinfo URL '{nar_url}': control byte, NUL, or backslash rejected"
        ));
    }
    if nar_url.contains('#') {
        return Err(format!(
            "invalid narinfo URL '{nar_url}': fragment rejected"
        ));
    }
    if nar_url.starts_with("//") {
        return Err(format!(
            "invalid narinfo URL '{nar_url}': protocol-relative URL rejected"
        ));
    }

    let base_trimmed = substituter_base.trim_end_matches('/');
    let base_uri: Uri = base_trimmed
        .parse()
        .map_err(|e| format!("invalid substituter base URL '{substituter_base}': {e}"))?;
    let base_origin = origin_of_uri(&base_uri)?;

    // Determine whether `nar_url` contains a scheme (`<scheme>:` before any `/` or `?`).
    let first_delim = nar_url.find(['/', '?', ':']);
    let has_scheme = matches!(first_delim.map(|i| nar_url.as_bytes()[i]), Some(b':'));

    let resolved_str = if has_scheme {
        nar_url.to_owned()
    } else {
        if path_has_dotdot(nar_url) {
            return Err(format!(
                "invalid narinfo URL '{nar_url}': path traversal rejected"
            ));
        }
        format!("{base_trimmed}/{}", nar_url.trim_start_matches('/'))
    };

    let resolved_uri: Uri = resolved_str
        .parse()
        .map_err(|e| format!("invalid NAR URL '{resolved_str}': {e}"))?;
    let resolved_origin = origin_of_uri(&resolved_uri)?;
    if resolved_origin != base_origin {
        return Err(format!(
            "rejected non-same-origin narinfo URL '{nar_url}' (expected {}://{}:{}, got {}://{}:{})",
            base_origin.0,
            base_origin.1,
            base_origin.2,
            resolved_origin.0,
            resolved_origin.1,
            resolved_origin.2
        ));
    }
    if path_has_dotdot(resolved_uri.path()) {
        return Err(format!(
            "invalid narinfo URL '{nar_url}': path traversal rejected"
        ));
    }
    Ok(resolved_uri)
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

    #[test]
    fn validates_file_and_http_narinfo_urls_against_traversal_and_ssrf() {
        // Safe file:// relative URLs
        assert_eq!(
            validate_file_cache_rel_url("nar/abc123.nar.zst").unwrap(),
            PathBuf::from("nar/abc123.nar.zst")
        );

        // Malicious file:// URLs
        for bad in [
            "",
            "/etc/passwd",
            "../secret.nar",
            "nar/../../etc/passwd",
            "nar/abc\0def.nar",
            "file:///etc/passwd",
            "http://evil.example/nar/a",
            "nar\\..\\secret",
        ] {
            assert!(
                validate_file_cache_rel_url(bad).is_err(),
                "file cache URL should be rejected: {bad:?}"
            );
        }

        // Safe HTTP(S) same-origin URLs
        assert_eq!(
            resolve_same_origin_http_url("https://cache.nixos.org", "nar/abc.nar.zst")
                .unwrap()
                .to_string(),
            "https://cache.nixos.org/nar/abc.nar.zst"
        );
        assert_eq!(
            resolve_same_origin_http_url(
                "https://cache.nixos.org",
                "https://cache.nixos.org:443/nar/abc.nar.zst"
            )
            .unwrap()
            .to_string(),
            "https://cache.nixos.org:443/nar/abc.nar.zst"
        );

        // Malicious SSRF / cross-origin / traversal HTTP URLs
        for bad in [
            "",
            "http://cache.nixos.org/nar/abc.nar.zst", // scheme downgrade
            "https://169.254.169.254/latest/meta-data/",
            "http://127.0.0.1:8080/admin",
            "https://cache.nixos.org:8443/nar/abc.nar.zst", // different port
            "https://user:pass@cache.nixos.org/nar/abc.nar.zst",
            "//evil.example/nar/abc.nar.zst",
            "file:///etc/passwd",
            "gopher://127.0.0.1:6379/_INFO",
            "nar/../../admin",
            "nar/%2e%2e/admin",
            "nar/abc\0def",
            "nar/abc#frag",
        ] {
            assert!(
                resolve_same_origin_http_url("https://cache.nixos.org", bad).is_err(),
                "HTTP URL should be rejected: {bad:?}"
            );
        }
    }
}

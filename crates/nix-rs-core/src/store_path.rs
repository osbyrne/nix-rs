//! Validated absolute store paths and Nix store path fingerprints.
//! See <https://nix.dev/manual/nix/stable/protocols/store-path>.

use crate::hash::encode_hex_buf;
use crate::{nixbase32, Hash, DEFAULT_STORE_DIR};
use sha2::{Digest, Sha256};
use std::cmp::Ordering;
use std::hash::{Hash as StdHash, Hasher};
use std::sync::Arc;
use std::{fmt, str::FromStr};

const HASH_LEN: usize = 32;
use crate::limits::MAX_NAME_LEN;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StorePathError {
    InvalidStoreDir,
    WrongStore,
    InvalidHash,
    InvalidName,
}

impl fmt::Display for StorePathError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::InvalidStoreDir => "expected a canonical absolute store directory",
            Self::WrongStore => "path is not directly in the specified store directory",
            Self::InvalidHash => "expected 32 Nix32 digits followed by a dash",
            Self::InvalidName => "invalid Nix store object name",
        })
    }
}

impl std::error::Error for StorePathError {}

fn check_store_dir(dir: &str) -> Result<(), StorePathError> {
    let Some(rest) = dir.strip_prefix('/') else {
        return Err(StorePathError::InvalidStoreDir);
    };
    if dir.len() >= u16::MAX as usize
        || rest.contains('\0')
        || rest.split('/').any(|part| matches!(part, "" | "." | ".."))
    {
        return Err(StorePathError::InvalidStoreDir);
    }
    Ok(())
}

/// A complete path to one store object. Parsing never accesses the filesystem.
///
/// Backed by `Arc<str>` + `base_offset: u16` for O(1) cloning and O(1) slicing
/// of `store_dir()`, `base_name()`, `hash_part()`, and `name()`.
#[derive(Clone, Debug)]
pub struct StorePath {
    full: Arc<str>,
    base_offset: u16,
}

impl StorePath {
    fn offset(dir: &str) -> u16 {
        let Ok(offset) = u16::try_from(dir.len() + 1) else {
            unreachable!("validated store directory exceeds u16");
        };
        assert_eq!(usize::from(offset), dir.len() + 1);
        offset
    }

    #[inline]
    fn base_start(&self) -> usize {
        let start = usize::from(self.base_offset);
        assert_eq!(self.full.as_bytes()[start - 1], b'/');
        assert_eq!(self.full.as_bytes()[start + HASH_LEN], b'-');
        start
    }

    /// Validate a Nix store object name (the suffix after `<32-char-hash>-`).
    pub fn validate_name(name: &str) -> Result<(), StorePathError> {
        if name.is_empty()
            || name.len() > MAX_NAME_LEN
            || matches!(name.split('-').next(), Some("." | ".."))
            || !name
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || b"+-._?=".contains(&c))
        {
            return Err(StorePathError::InvalidName);
        }
        Ok(())
    }

    /// Parse a path in the default store.
    pub fn parse(path: &str) -> Result<Self, StorePathError> {
        Self::parse_in(DEFAULT_STORE_DIR, path)
    }

    /// Require an exact store directory match, without normalizing the path.
    pub fn parse_in(store_dir: &str, path: &str) -> Result<Self, StorePathError> {
        check_store_dir(store_dir)?;
        let (dir, base) = path.rsplit_once('/').ok_or(StorePathError::WrongStore)?;
        if dir != store_dir {
            return Err(StorePathError::WrongStore);
        }
        let (hash, name) = base.split_once('-').ok_or(StorePathError::InvalidHash)?;
        if hash.len() != HASH_LEN || !hash.bytes().all(nixbase32::is_digit) {
            return Err(StorePathError::InvalidHash);
        }
        Self::validate_name(name)?;
        Ok(Self {
            full: Arc::from(path),
            base_offset: Self::offset(store_dir),
        })
    }

    fn from_parts(store_dir: &str, hash_part: &str, name: &str) -> Self {
        assert_eq!(hash_part.len(), HASH_LEN);
        assert!(store_dir.len() < u16::MAX as usize);
        let mut full = String::with_capacity(store_dir.len() + 1 + HASH_LEN + 1 + name.len());
        full.push_str(store_dir);
        full.push('/');
        full.push_str(hash_part);
        full.push('-');
        full.push_str(name);
        Self {
            full: Arc::from(full),
            base_offset: Self::offset(store_dir),
        }
    }

    #[inline]
    pub fn as_str(&self) -> &str {
        &self.full
    }

    #[inline]
    pub fn store_dir(&self) -> &str {
        &self.full[..self.base_start() - 1]
    }

    #[inline]
    pub fn base_name(&self) -> &str {
        &self.full[self.base_start()..]
    }

    #[inline]
    pub fn hash_part(&self) -> &str {
        let start = self.base_start();
        &self.full[start..start + HASH_LEN]
    }

    #[inline]
    pub fn name(&self) -> &str {
        &self.full[self.base_start() + HASH_LEN + 1..]
    }
}

impl PartialEq for StorePath {
    #[inline]
    fn eq(&self, other: &Self) -> bool {
        *self.full == *other.full
    }
}

impl Eq for StorePath {}

impl PartialOrd for StorePath {
    #[inline]
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for StorePath {
    #[inline]
    fn cmp(&self, other: &Self) -> Ordering {
        self.full.cmp(&other.full)
    }
}

impl StdHash for StorePath {
    #[inline]
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.full.hash(state);
    }
}

impl AsRef<str> for StorePath {
    #[inline]
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

impl FromStr for StorePath {
    type Err = StorePathError;

    fn from_str(path: &str) -> Result<Self, Self::Err> {
        Self::parse(path)
    }
}

impl fmt::Display for StorePath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

fn finish_store_path(store_dir: &str, digest: [u8; 32], name: &str) -> StorePath {
    // Nix compressHash folds the last 12 bytes into the first 12 by XOR.
    let mut compressed = [0u8; 20];
    for (i, byte) in digest.iter().enumerate() {
        compressed[i % 20] ^= byte;
    }
    let mut part_buf = [0u8; HASH_LEN];
    let part = nixbase32::encode_into(&compressed, &mut part_buf);
    StorePath::from_parts(store_dir, part, name)
}

/// Compute a store path from a complete Nix type string (e.g. `text`,
/// `source` or `output:out`) and the digest of the inner fingerprint.
pub fn make_store_path(
    store_dir: &str,
    path_type: &str,
    hash: &Hash,
    name: &str,
) -> Result<StorePath, StorePathError> {
    check_store_dir(store_dir)?;
    StorePath::validate_name(name)?;
    let mut hasher = Sha256::new();
    hasher.update(path_type.as_bytes());
    hasher.update(b":");
    hasher.update(hash.algorithm().as_bytes());
    hasher.update(b":");
    let mut hex_buf = [0u8; 128];
    let hex = encode_hex_buf(hash.as_bytes(), &mut hex_buf);
    hasher.update(hex);
    hasher.update(b":");
    hasher.update(store_dir.as_bytes());
    hasher.update(b":");
    hasher.update(name.as_bytes());
    Ok(finish_store_path(store_dir, hasher.finalize().into(), name))
}

/// Compute a `builtins.toFile` path. The content already includes any
/// interpolated paths. Its references are a sorted set in the fingerprint.
pub fn make_text_path(
    store_dir: &str,
    name: &str,
    content: &[u8],
    references: &[StorePath],
) -> Result<StorePath, StorePathError> {
    check_store_dir(store_dir)?;
    StorePath::validate_name(name)?;
    for reference in references {
        if reference.store_dir() != store_dir {
            return Err(StorePathError::WrongStore);
        }
    }

    let content_digest: [u8; 32] = Sha256::digest(content).into();
    let mut hasher = Sha256::new();
    hasher.update(b"text");

    match references {
        [] => {}
        [only] => {
            hasher.update(b":");
            hasher.update(only.as_str().as_bytes());
        }
        many if many.len() <= 16 => {
            let mut stack_refs = [""; 16];
            let slice = &mut stack_refs[..many.len()];
            for (dst, r) in slice.iter_mut().zip(many.iter()) {
                *dst = r.as_str();
            }
            slice.sort_unstable();
            let mut prev: Option<&str> = None;
            for &r in slice.iter() {
                if prev != Some(r) {
                    hasher.update(b":");
                    hasher.update(r.as_bytes());
                    prev = Some(r);
                }
            }
        }
        many => {
            let mut refs: Vec<&str> = many.iter().map(StorePath::as_str).collect();
            refs.sort_unstable();
            refs.dedup();
            for r in refs {
                hasher.update(b":");
                hasher.update(r.as_bytes());
            }
        }
    }

    hasher.update(b":sha256:");
    let mut hex_buf = [0u8; 64];
    let hex = encode_hex_buf(&content_digest, &mut hex_buf);
    hasher.update(hex);
    hasher.update(b":");
    hasher.update(store_dir.as_bytes());
    hasher.update(b":");
    hasher.update(name.as_bytes());
    Ok(finish_store_path(store_dir, hasher.finalize().into(), name))
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FileIngestionMethod {
    /// Hash the file contents.
    Flat,
    /// Hash the NAR serialization of the object.
    Recursive,
}

/// Compute the store path for a fixed-output derivation from its declared hash.
pub fn make_fixed_output_path(
    store_dir: &str,
    name: &str,
    method: FileIngestionMethod,
    hash: &Hash,
) -> Result<StorePath, StorePathError> {
    // A SHA-256 NAR uses the source path scheme, without the fixed:out layer.
    let prefix = match (method, hash) {
        (FileIngestionMethod::Recursive, Hash::Sha256(_)) => {
            return make_store_path(store_dir, "source", hash, name);
        }
        (FileIngestionMethod::Recursive, _) => "r:",
        (FileIngestionMethod::Flat, _) => "",
    };
    let mut inner = Sha256::new();
    inner.update(b"fixed:out:");
    inner.update(prefix.as_bytes());
    inner.update(hash.algorithm().as_bytes());
    inner.update(b":");
    let mut hex_buf = [0u8; 128];
    let hex = encode_hex_buf(hash.as_bytes(), &mut hex_buf);
    inner.update(hex);
    inner.update(b":");
    let inner_hash = Hash::Sha256(inner.finalize().into());
    make_store_path(store_dir, "output:out", &inner_hash, name)
}

/// Compute `builtins.placeholder` for a derivation output name.
pub fn placeholder(output: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"nix-output:");
    hasher.update(output.as_bytes());
    let digest: [u8; 32] = hasher.finalize().into();
    let mut b32 = [0u8; 52];
    let encoded = nixbase32::encode_into(&digest, &mut b32);
    let mut out = String::with_capacity(1 + encoded.len());
    out.push('/');
    out.push_str(encoded);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use FileIngestionMethod::{Flat, Recursive};

    const STORE: &str = DEFAULT_STORE_DIR;
    const PART: &str = "0123456789abcdfghijklmnpqrsvwxyz";

    #[test]
    fn parses_complete_paths() {
        for name in ["pkg-1.0+X_?=.drv", ".hidden", "...", "-", &"a".repeat(211)] {
            let base = format!("{PART}-{name}");
            let full = format!("{STORE}/{base}");
            let path: StorePath = full.parse().unwrap();
            assert_eq!(path.to_string(), full);
            assert_eq!(path.store_dir(), STORE);
            assert_eq!(path.base_name(), base);
            assert_eq!(path.hash_part(), PART);
            assert_eq!(path.name(), name);
            assert!(StorePath::validate_name(name).is_ok());
            // O(1) clone shares the underlying Arc<str> allocation.
            let cloned = path.clone();
            assert!(Arc::ptr_eq(&path.full, &cloned.full));
        }
    }

    #[test]
    fn requires_exact_prefix_and_single_component() {
        let base = format!("{PART}-pkg");
        for bad in [
            base.clone(),
            format!("/nix/store2/{base}"),
            format!("/nix/store//{base}"),
            format!("/nix/store/subdir/{base}"),
            format!("/nix/store/{base}/bin"),
            format!("/nix/store/{base}/"),
        ] {
            assert_eq!(StorePath::parse(&bad), Err(StorePathError::WrongStore));
        }
        for dir in [
            "", "relative", "/store/", "/a/../b", "/a/./b", "/a//b", "/a\0b",
        ] {
            assert_eq!(
                StorePath::parse_in(dir, &format!("{dir}/{base}")),
                Err(StorePathError::InvalidStoreDir)
            );
            assert_eq!(
                make_text_path(dir, "x", b"", &[]),
                Err(StorePathError::InvalidStoreDir)
            );
        }
    }

    #[test]
    fn rejects_bad_hash_or_separator() {
        for base in [
            format!("{}-pkg", &PART[1..]),
            format!("{PART}0-pkg"),
            format!("{PART}_pkg"),
            format!("{}e-pkg", &PART[1..]),
            format!("{}A-pkg", &PART[1..]),
            format!("{}é-pkg", &PART[2..]),
            format!("{}é-pkg", &PART[1..]),
        ] {
            assert_eq!(
                StorePath::parse(&format!("{STORE}/{base}")),
                Err(StorePathError::InvalidHash)
            );
        }
    }

    #[test]
    fn validates_names_on_parse_and_creation() {
        for name in [
            "",
            ".",
            "..",
            ".-x",
            "..-x",
            "a b",
            "a:b",
            "@",
            "x\0",
            "é",
            &"x".repeat(212),
        ] {
            assert_eq!(StorePath::validate_name(name), Err(StorePathError::InvalidName));
            assert_eq!(
                StorePath::parse(&format!("{STORE}/{PART}-{name}")),
                Err(StorePathError::InvalidName)
            );
            assert_eq!(
                make_text_path(STORE, name, b"", &[]),
                Err(StorePathError::InvalidName)
            );
        }
        assert_eq!(
            make_fixed_output_path(STORE, "a/b", Flat, &Hash::sha256(b"")),
            Err(StorePathError::InvalidName)
        );
    }

    #[test]
    fn upstream_text_paths() {
        // nix eval --raw --expr 'builtins.toFile "example" "abc"'
        let expected = "/nix/store/sih7c4kjwk38n8d79qfxpiacv9jsh165-example";
        assert_eq!(
            make_store_path(STORE, "text", &Hash::sha256(b"abc"), "example")
                .unwrap()
                .as_str(),
            expected
        );
        assert_eq!(
            make_text_path(STORE, "example", b"abc", &[])
                .unwrap()
                .as_str(),
            expected
        );
        assert_eq!(
            make_text_path(STORE, "empty", b"", &[]).unwrap().as_str(),
            "/nix/store/wflv0hgb0qb1ddc5nxmsg0y9zjjhfvmh-empty"
        );
    }

    #[test]
    fn upstream_text_reference_set() {
        // builtins.toFile "with-refs" "${a} ${b} ${a}" with a and b from toFile.
        let a = make_text_path(STORE, "a", b"first", &[]).unwrap();
        let b = make_text_path(STORE, "b", b"second", &[]).unwrap();
        let contents = format!("{a} {b} {a}");
        let path =
            make_text_path(STORE, "with-refs", contents.as_bytes(), &[a.clone(), b, a]).unwrap();
        assert_eq!(
            path.as_str(),
            "/nix/store/5g238wghsbqa98avf4bnkbd871vzvxlv-with-refs"
        );
        assert_eq!(
            make_text_path("/other", "x", b"", &[path]),
            Err(StorePathError::WrongStore)
        );
    }

    #[test]
    fn upstream_text_reference_set_many() {
        // Exercises the >16 references heap-sorted path and matches manual make_store_path.
        let refs: Vec<StorePath> = (0..25)
            .rev()
            .map(|i| make_text_path(STORE, &format!("ref-{i}"), format!("v{i}").as_bytes(), &[]).unwrap())
            .collect();
        let mut with_dups = refs.clone();
        with_dups.push(refs[0].clone());
        let p = make_text_path(STORE, "many-refs", b"body", &with_dups).unwrap();

        let mut sorted: Vec<&str> = refs.iter().map(StorePath::as_str).collect();
        sorted.sort();
        let mut path_type = String::from("text");
        for r in sorted {
            path_type.push(':');
            path_type.push_str(r);
        }
        let expected = make_store_path(STORE, &path_type, &Hash::sha256(b"body"), "many-refs").unwrap();
        assert_eq!(p, expected);
    }

    #[test]
    fn upstream_fixed_output_paths() {
        // nix-store --print-fixed-path [--recursive] <algo> <hex hash of abc> example
        let sha256 = Hash::sha256(b"abc");
        let sha512 = Hash::sha512(b"abc");
        for (method, hash, expected) in [
            (
                Flat,
                sha256,
                "/nix/store/rvs02v8isz3jrc8azjmi0wxi05gp616r-example",
            ),
            (
                Recursive,
                sha256,
                "/nix/store/6x3mp07kdv3z4dkrxwyxd1bwd0kl7j8g-example",
            ),
            (
                Flat,
                sha512,
                "/nix/store/migrg79lmlmnvqq4qxis3f8z85gpsd61-example",
            ),
            (
                Recursive,
                sha512,
                "/nix/store/iw6w541558hd0h19i2qjvnj7925fb5s3-example",
            ),
        ] {
            let path = make_fixed_output_path(STORE, "example", method, &hash).unwrap();
            assert_eq!(path.as_str(), expected);
            assert_eq!(StorePath::parse(expected).unwrap(), path);
        }
    }

    #[test]
    fn store_directory_is_part_of_fingerprint() {
        // Same upstream commands with --store 'dummy://?store=/custom/store'.
        let dir = "/custom/store";
        let expected = "/custom/store/0iqlq7s5n7fd2xzysbahpd4l4x7nwcfm-example";
        assert_eq!(
            make_text_path(dir, "example", b"abc", &[]).unwrap(),
            StorePath::parse_in(dir, expected).unwrap()
        );
        assert_eq!(StorePath::parse(expected), Err(StorePathError::WrongStore));
        assert_eq!(
            make_fixed_output_path(dir, "example", Flat, &Hash::sha256(b"abc"))
                .unwrap()
                .as_str(),
            "/custom/store/5zwxd8hcc9pyz8rz26n6z6phifwp25kp-example"
        );
    }

    #[test]
    fn upstream_placeholders() {
        assert_eq!(
            placeholder("out"),
            "/1rz4g4znpzjwh1xymhjpm42vipw92pr73vdgl6xs1hycac8kf2n9"
        );
        assert_eq!(
            placeholder("dev"),
            "/02qcpld1y6xhs5gz9bchpxaw0xdhmsp5dv88lh25r2ss44kh8dxz"
        );
    }
}

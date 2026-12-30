//! Shared low-level helpers deduplicated across `nix-rs-store`: hex nibble
//! decoding, lexical path normalization, SQL placeholder generation,
//! streaming SHA-256 wrappers, on-disk NAR verification, and atomic no-clobber
//! publication.

use nix_rs_core::{nar, Hash, HashAlgorithm};
use ring::digest::{Context, SHA256};
use rustix::fs::{renameat_with, RenameFlags, CWD};
use std::fs;
use std::io::{self, Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::{Component, Path, PathBuf};

/// Decode a single ASCII hexadecimal nibble.
#[inline]
pub(crate) fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Lexically normalize an absolute path without touching the filesystem.
pub(crate) fn lexical_normalize(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::Prefix(p) => out.push(p.as_os_str()),
            Component::RootDir => out.push(comp.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                if out.file_name().is_some() {
                    out.pop();
                }
            }
            Component::Normal(part) => out.push(part),
        }
    }
    if out.as_os_str().is_empty() {
        PathBuf::from("/")
    } else {
        out
    }
}

/// Format `n` comma-separated SQLite positional placeholders (`?,?,...`).
pub(crate) fn sql_placeholders(n: usize) -> String {
    let mut s = String::with_capacity(n.saturating_mul(2));
    for i in 0..n {
        if i > 0 {
            s.push(',');
        }
        s.push('?');
    }
    s
}

/// Streaming writer that forwards every byte to `inner` while computing a
/// SHA-256 digest and exact byte count.
pub(crate) struct Sha256Writer<W> {
    inner: W,
    hash: Context,
    bytes: u64,
}

impl<W> Sha256Writer<W> {
    pub(crate) fn new(inner: W) -> Self {
        Self {
            inner,
            hash: Context::new(&SHA256),
            bytes: 0,
        }
    }

    pub(crate) fn finish(self) -> (Hash, u64) {
        let digest = self.hash.finish();
        let bytes: [u8; 32] = digest
            .as_ref()
            .try_into()
            .unwrap_or_else(|_| unreachable!("SHA-256 is 32 bytes"));
        (Hash::Sha256(bytes), self.bytes)
    }
}

impl<W: Write> Write for Sha256Writer<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.inner.write_all(buf)?;
        self.hash.update(buf);
        self.bytes = self.bytes.saturating_add(buf.len() as u64);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

/// Streaming reader that hashes every byte read with SHA-256, tracks exact
/// bytes read, and enforces an optional upper byte limit.
pub(crate) struct Sha256BoundedReader<'a, R: ?Sized> {
    inner: &'a mut R,
    hash: Context,
    bytes: u64,
    max_bytes: u64,
}

impl<'a, R: Read + ?Sized> Sha256BoundedReader<'a, R> {
    pub(crate) fn new(inner: &'a mut R, max_bytes: u64) -> Self {
        Self {
            inner,
            hash: Context::new(&SHA256),
            bytes: 0,
            max_bytes,
        }
    }

    pub(crate) fn finish(self) -> (Hash, u64) {
        let digest = self.hash.finish();
        let bytes: [u8; 32] = digest
            .as_ref()
            .try_into()
            .unwrap_or_else(|_| unreachable!("SHA-256 is 32 bytes"));
        (Hash::Sha256(bytes), self.bytes)
    }
}

impl<R: Read + ?Sized> Read for Sha256BoundedReader<'_, R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(buf)?;
        if n > 0 {
            let next = self.bytes.saturating_add(n as u64);
            if next > self.max_bytes {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!(
                        "NAR stream exceeds maximum allowed size ({} bytes)",
                        self.max_bytes
                    ),
                ));
            }
            self.hash.update(&buf[..n]);
            self.bytes = next;
        }
        Ok(n)
    }
}

/// Compute the canonical NAR hash and byte size of `path` in O(1) memory.
pub(crate) fn hash_on_disk_nar(path: &Path, algo: HashAlgorithm) -> Result<(Hash, u64), String> {
    struct CountingSink<'a> {
        inner: &'a mut dyn Write,
        bytes: u64,
    }
    impl Write for CountingSink<'_> {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.inner.write_all(buf)?;
            self.bytes = self.bytes.saturating_add(buf.len() as u64);
            Ok(buf.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            self.inner.flush()
        }
    }

    let mut total_bytes = 0u64;
    let hash = algo
        .hash_with(|w| {
            let mut counter = CountingSink {
                inner: w,
                bytes: 0,
            };
            nar::encode(path, &mut counter)?;
            total_bytes = counter.bytes;
            Ok(())
        })
        .map_err(|e| format!("hashing on-disk store path '{}': {e}", path.display()))?;
    Ok((hash, total_bytes))
}

/// Verify that an already-present on-disk store path matches the expected
/// `nar_hash` (when non-zero) and `nar_size` (when non-zero). Returns the
/// actual `(Hash, nar_size)`.
pub(crate) fn verify_on_disk_nar(
    path: &Path,
    expected_hash: Option<Hash>,
    expected_size: Option<u64>,
) -> Result<(Hash, u64), String> {
    let algo = expected_hash
        .map(|h| h.algorithm_kind())
        .unwrap_or(HashAlgorithm::Sha256);
    let (actual_hash, actual_size) = hash_on_disk_nar(path, algo)?;
    if let Some(exp_size) = expected_size.filter(|&s| s > 0) {
        if actual_size != exp_size {
            return Err(format!(
                "existing store path '{}' has conflicting NAR size: expected {exp_size}, got {actual_size}",
                path.display()
            ));
        }
    }
    if let Some(exp_hash) = expected_hash {
        // Legacy serve protocol versions (< 0x0204) may omit narHash (all-zero sentinel).
        let is_placeholder_zero = exp_hash.as_bytes().iter().all(|&b| b == 0);
        if !is_placeholder_zero && actual_hash != exp_hash {
            return Err(format!(
                "existing store path '{}' has conflicting NAR hash: expected {}, got {}",
                path.display(),
                exp_hash.to_sri(),
                actual_hash.to_sri(),
            ));
        }
    }
    Ok((actual_hash, actual_size))
}

/// Atomically publish `src` to `dst` without ever replacing an existing entry.
/// Returns `Ok(true)` if published, `Ok(false)` if `dst` already existed.
///
/// When `src` is a read-only (`0o555`) directory being moved across parents on
/// Linux, temporarily restores `0o755` on the top-level directory so updating
/// its `..` entry succeeds, then seals `dst` back to `0o555`.
pub(crate) fn publish_noclobber(src: &Path, dst: &Path) -> io::Result<bool> {
    let is_dir = fs::symlink_metadata(src)?.file_type().is_dir();
    if is_dir {
        fs::set_permissions(src, fs::Permissions::from_mode(0o755))?;
    }
    match renameat_with(CWD, src, CWD, dst, RenameFlags::NOREPLACE) {
        Ok(()) => {
            if is_dir {
                fs::set_permissions(dst, fs::Permissions::from_mode(0o555))?;
            }
            Ok(true)
        }
        Err(err) => {
            let io_err = io::Error::from(err);
            if io_err.kind() == io::ErrorKind::AlreadyExists {
                Ok(false)
            } else {
                Err(io_err)
            }
        }
    }
}

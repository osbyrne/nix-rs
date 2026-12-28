//! Output verification, canonicalization, reference scanning, fixed-output hash
//! checking, and atomic publication into the local Nix store.

use crate::error::{BuildError, BuildResult};
use crate::store::{remove_dir_all_force, BuiltPathInfo, LocalBuildStore};
use nix_rs_core::{
    derivation::{Derivation, Output as DrvOutput},
    hash::HashAlgorithm,
    nar, Hash, StorePath,
};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::ffi::CString;
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{symlink, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

/// Result of verifying a single declared derivation output before publication.
#[derive(Clone, Debug)]
pub struct VerifiedOutput {
    pub name: String,
    pub staged_path: PathBuf,
    pub info: BuiltPathInfo,
}

/// Counting wrapper around an `io::Write` sink for computing NAR byte sizes while hashing.
struct CountingWriter<'a> {
    inner: &'a mut dyn Write,
    written: u64,
}

impl Write for CountingWriter<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let n = self.inner.write(buf)?;
        self.written += n as u64;
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

/// Verify all outputs produced by a builder in `sandbox_store_dir`, canonicalize
/// metadata, check fixed-output hashes and reference restrictions, then atomically
/// publish and register all outputs into `store`.
pub fn verify_and_publish_outputs(
    drv_path: &StorePath,
    drv: &Derivation,
    sandbox_store_dir: &Path,
    input_closure: &BTreeSet<StorePath>,
    store: &LocalBuildStore,
) -> BuildResult<BTreeMap<String, BuiltPathInfo>> {
    // 1. Collect all declared output paths and candidate references.
    let mut output_specs: Vec<(String, StorePath, &DrvOutput)> =
        Vec::with_capacity(drv.outputs.len());
    let mut candidate_refs: BTreeSet<StorePath> = input_closure.clone();

    for (name, output) in &drv.outputs {
        let store_path = match output {
            DrvOutput::InputAddressed(p) => p.clone(),
            DrvOutput::Fixed { path, .. } => path.clone(),
            DrvOutput::Deferred | DrvOutput::Floating(_) | DrvOutput::Impure(_) => {
                return Err(BuildError::UnsupportedDerivation {
                    drv_path: drv_path.clone(),
                    reason: format!(
                        "output '{name}' does not have a predetermined store path (deferred/floating/impure CA outputs are not yet supported)"
                    ),
                });
            }
        };
        candidate_refs.insert(store_path.clone());
        output_specs.push((name.clone(), store_path, output));
    }

    // Parse optional reference policy attributes from drv.env.
    let allowed_refs = parse_ref_policy(drv, b"allowedReferences", store.store_dir(), drv_path)?;
    let disallowed_refs =
        parse_ref_policy(drv, b"disallowedReferences", store.store_dir(), drv_path)?;

    let scanner = ReferenceScanner::new(store.store_dir(), &candidate_refs);

    // 2. Verify and stage every output BEFORE publishing any output (all-or-nothing).
    let mut staged_outputs: Vec<VerifiedOutput> = Vec::with_capacity(output_specs.len());
    let result: BuildResult<()> = (|| {
        for (out_name, out_store_path, out_spec) in &output_specs {
            let produced = sandbox_store_dir.join(out_store_path.base_name());
            if fs::symlink_metadata(&produced).is_err() {
                return Err(BuildError::MissingOutput {
                    drv_path: drv_path.clone(),
                    output: out_name.clone(),
                    path: out_store_path.clone(),
                });
            }

            // Stage into a hidden temporary entry inside the target physical store dir
            // so final publication is an atomic same-filesystem renameat2(RENAME_NOREPLACE).
            let staged = stage_into_store_dir(&produced, store.physical_store_dir(), out_store_path)?;

            // Validate tree (reject special files, check permissions) and scan references
            // BEFORE making directories read-only.
            let mut references = BTreeSet::new();
            validate_and_scan_tree(&staged, &scanner, &mut references, drv_path, out_name)?;

            // Enforce allowedReferences / disallowedReferences if declared.
            if let Some(disallowed) = &disallowed_refs {
                for r in &references {
                    if disallowed.contains(r) {
                        let _ = remove_dir_all_force(&staged);
                        return Err(BuildError::DisallowedReference {
                            drv_path: drv_path.clone(),
                            output: out_name.clone(),
                            reference: r.clone(),
                        });
                    }
                }
            }
            if let Some(allowed) = &allowed_refs {
                for r in &references {
                    if !allowed.contains(r) {
                        let _ = remove_dir_all_force(&staged);
                        return Err(BuildError::DisallowedReference {
                            drv_path: drv_path.clone(),
                            output: out_name.clone(),
                            reference: r.clone(),
                        });
                    }
                }
            }

            // Canonicalize permissions (0o555/0o444) and mtime (1).
            canonicalize_tree(&staged).map_err(|e| BuildError::InvalidOutput {
                drv_path: drv_path.clone(),
                output: out_name.clone(),
                reason: format!("failed to canonicalize output metadata: {e}"),
            })?;

            // Compute canonical NAR SHA-256 and NAR size in a single streaming pass.
            let (nar_hash, nar_size) = hash_nar_with_size(&staged).map_err(|e| {
                BuildError::io(
                    format!("hashing NAR for output '{out_name}' of '{drv_path}'"),
                    e,
                )
            })?;

            // Check fixed-output hash if this is a fixed-output derivation.
            let mut ca_string = None;
            if let DrvOutput::Fixed { algo, digest, .. } = out_spec {
                let hash_algo = HashAlgorithm::parse(algo.algorithm).map_err(|reason| {
                    BuildError::UnsupportedDerivation {
                        drv_path: drv_path.clone(),
                        reason,
                    }
                })?;
                let actual = match algo.method {
                    "nar" => {
                        if hash_algo == HashAlgorithm::Sha256 {
                            nar_hash
                        } else {
                            hash_algo
                                .hash_with(|sink| nar::encode(&staged, sink))
                                .map_err(|e| BuildError::io("hashing fixed NAR output", e))?
                        }
                    }
                    "flat" => {
                        let meta = fs::symlink_metadata(&staged).map_err(|e| {
                            BuildError::io("stat fixed flat output", e)
                        })?;
                        if !meta.file_type().is_file() {
                            return Err(BuildError::InvalidOutput {
                                drv_path: drv_path.clone(),
                                output: out_name.clone(),
                                reason: "flat fixed-output derivation must produce a single regular file".into(),
                            });
                        }
                        hash_algo
                            .hash_with(|sink| {
                                let mut f = File::open(&staged)?;
                                io::copy(&mut f, sink)?;
                                Ok(())
                            })
                            .map_err(|e| BuildError::io("hashing fixed flat output", e))?
                    }
                    other => {
                        return Err(BuildError::UnsupportedDerivation {
                            drv_path: drv_path.clone(),
                            reason: format!("unsupported fixed-output ingestion method '{other}'"),
                        });
                    }
                };
                let expected = Hash::from_bytes(hash_algo, digest).map_err(|reason| {
                    BuildError::InvalidOutput {
                        drv_path: drv_path.clone(),
                        output: out_name.clone(),
                        reason,
                    }
                })?;
                if actual != expected {
                    let _ = remove_dir_all_force(&staged);
                    return Err(BuildError::OutputHashMismatch {
                        drv_path: drv_path.clone(),
                        output: out_name.clone(),
                        expected: expected.to_sri(),
                        actual: actual.to_sri(),
                    });
                }
                let prefix = if algo.method == "nar" { "r:" } else { "" };
                ca_string = Some(format!(
                    "fixed:{prefix}{}:{}",
                    expected.algorithm(),
                    expected.to_base32()
                ));
            }

            staged_outputs.push(VerifiedOutput {
                name: out_name.clone(),
                staged_path: staged,
                info: BuiltPathInfo {
                    path: out_store_path.clone(),
                    nar_hash,
                    nar_size,
                    references,
                    deriver: Some(drv_path.clone()),
                    ca: ca_string,
                },
            });
        }
        Ok(())
    })();

    if let Err(err) = result {
        for staged in staged_outputs {
            let _ = remove_dir_all_force(&staged.staged_path);
        }
        return Err(err);
    }

    // 3. Atomically publish every verified output and register in the store.
    let mut published = BTreeMap::new();
    for out in staged_outputs {
        let dest = store.local_physical_path(&out.info.path);
        publish_atomic(&out.staged_path, &dest)?;
        store.register_output(out.info.clone())?;
        published.insert(out.name, out.info);
    }
    Ok(published)
}

/// Compute the canonical NAR SHA-256 hash and exact NAR byte length for `path`.
pub fn hash_nar_with_size(path: &Path) -> io::Result<(Hash, u64)> {
    let mut size = 0u64;
    let hash = HashAlgorithm::Sha256.hash_with(|sink| {
        let mut cw = CountingWriter {
            inner: sink,
            written: 0,
        };
        nar::encode(path, &mut cw)?;
        size = cw.written;
        Ok(())
    })?;
    Ok((hash, size))
}

fn parse_ref_policy(
    drv: &Derivation,
    key: &[u8],
    store_dir: &str,
    drv_path: &StorePath,
) -> BuildResult<Option<BTreeSet<StorePath>>> {
    let Some(raw) = drv.env.get(key) else {
        return Ok(None);
    };
    let text = std::str::from_utf8(raw).map_err(|_| BuildError::UnsupportedDerivation {
        drv_path: drv_path.clone(),
        reason: format!("non-UTF-8 value in {}", String::from_utf8_lossy(key)),
    })?;
    let mut set = BTreeSet::new();
    for token in text.split_ascii_whitespace() {
        // Policy entries can be either a full store path or an output name of this derivation.
        if let Ok(sp) = StorePath::parse_in(store_dir, token) {
            set.insert(sp);
        } else if let Some(out) = drv.outputs.get(token) {
            match out {
                DrvOutput::InputAddressed(p) | DrvOutput::Fixed { path: p, .. } => {
                    set.insert(p.clone());
                }
                _ => {}
            }
        }
    }
    Ok(Some(set))
}

fn stage_into_store_dir(
    src: &Path,
    physical_store_dir: &Path,
    store_path: &StorePath,
) -> BuildResult<PathBuf> {
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let seq = SEQ.fetch_add(1, Ordering::Relaxed);
    let staged = physical_store_dir.join(format!(
        ".nix-rs-stage-{}-{seq}-{}",
        std::process::id(),
        store_path.base_name()
    ));

    // Fast path: O(1) rename if sandbox and store share a filesystem.
    match fs::rename(src, &staged) {
        Ok(()) => return Ok(staged),
        Err(e) if e.raw_os_error() == Some(libc::EXDEV) => {}
        Err(e) => {
            return Err(BuildError::io(
                format!(
                    "staging output '{}' to '{}'",
                    src.display(),
                    staged.display()
                ),
                e,
            ));
        }
    }

    // Cross-filesystem fallback: recursive copy preserving files, exec bits, and symlinks.
    if let Err(e) = copy_tree_no_follow(src, &staged) {
        let _ = remove_dir_all_force(&staged);
        return Err(BuildError::io(
            format!(
                "copying output '{}' into store staging '{}'",
                src.display(),
                staged.display()
            ),
            e,
        ));
    }
    Ok(staged)
}

fn copy_tree_no_follow(src: &Path, dst: &Path) -> io::Result<()> {
    let meta = fs::symlink_metadata(src)?;
    let ft = meta.file_type();
    if ft.is_symlink() {
        let target = fs::read_link(src)?;
        symlink(&target, dst)?;
    } else if ft.is_file() {
        let mut reader = File::open(src)?;
        let mut writer = File::create(dst)?;
        io::copy(&mut reader, &mut writer)?;
        let mode = if meta.mode() & 0o111 != 0 { 0o755 } else { 0o644 };
        fs::set_permissions(dst, fs::Permissions::from_mode(mode))?;
    } else if ft.is_dir() {
        fs::create_dir(dst)?;
        fs::set_permissions(dst, fs::Permissions::from_mode(0o755))?;
        for entry in fs::read_dir(src)? {
            let entry = entry?;
            copy_tree_no_follow(&entry.path(), &dst.join(entry.file_name()))?;
        }
    } else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("special file not allowed in Nix output: '{}'", src.display()),
        ));
    }
    Ok(())
}

/// Atomically publish `staged` to `dest` using `renameat2(..., RENAME_NOREPLACE)`.
/// If `dest` already exists (e.g. a concurrent build or rebuild race), clean up
/// `staged` and succeed cleanly.
fn publish_atomic(staged: &Path, dest: &Path) -> BuildResult<()> {
    let src_c = CString::new(staged.as_os_str().as_bytes())
        .map_err(|_| BuildError::Store("staged path contains NUL".into()))?;
    let dst_c = CString::new(dest.as_os_str().as_bytes())
        .map_err(|_| BuildError::Store("destination path contains NUL".into()))?;

    #[cfg(target_os = "linux")]
    {
        const RENAME_NOREPLACE: libc::c_uint = 1;
        // SAFETY: Valid NUL-terminated paths passed to Linux renameat2 syscall.
        let rc = unsafe {
            libc::syscall(
                libc::SYS_renameat2,
                libc::AT_FDCWD,
                src_c.as_ptr(),
                libc::AT_FDCWD,
                dst_c.as_ptr(),
                RENAME_NOREPLACE,
            )
        };
        if rc == 0 {
            return Ok(());
        }
        let err = io::Error::last_os_error();
        match err.raw_os_error() {
            Some(libc::EEXIST) => {
                let _ = remove_dir_all_force(staged);
                return Ok(());
            }
            Some(libc::ENOSYS | libc::EINVAL) => {
                // Fallback for filesystems without RENAME_NOREPLACE.
            }
            _ => {
                let _ = remove_dir_all_force(staged);
                return Err(BuildError::io(
                    format!("publishing store path '{}'", dest.display()),
                    err,
                ));
            }
        }
    }

    if fs::symlink_metadata(dest).is_ok() {
        let _ = remove_dir_all_force(staged);
        return Ok(());
    }
    fs::rename(staged, dest).map_err(|e| {
        let _ = remove_dir_all_force(staged);
        BuildError::io(format!("publishing store path '{}'", dest.display()), e)
    })
}

/// Validate every entry in `root` (regular file, symlink, or directory only) and
/// scan all file contents and symlink targets for Nix store path references.
fn validate_and_scan_tree(
    root: &Path,
    scanner: &ReferenceScanner,
    found: &mut BTreeSet<StorePath>,
    drv_path: &StorePath,
    out_name: &str,
) -> BuildResult<()> {
    let mut stack = vec![root.to_path_buf()];
    let mut buf = vec![0u8; 64 * 1024];

    while let Some(path) = stack.pop() {
        let meta = fs::symlink_metadata(&path).map_err(|e| {
            BuildError::io(format!("reading metadata for '{}'", path.display()), e)
        })?;
        let ft = meta.file_type();
        if ft.is_symlink() {
            let target = fs::read_link(&path).map_err(|e| {
                BuildError::io(format!("reading symlink '{}'", path.display()), e)
            })?;
            scanner.scan_bytes(target.as_os_str().as_bytes(), found);
        } else if ft.is_file() {
            if !scanner.is_empty() {
                // Ensure we can read the file even if builder chmod'd it to 0o000.
                let mode = meta.mode();
                if mode & 0o400 == 0 {
                    let _ = fs::set_permissions(&path, fs::Permissions::from_mode(mode | 0o400));
                }
                let mut f = File::open(&path).map_err(|e| {
                    BuildError::io(format!("opening '{}' for reference scan", path.display()), e)
                })?;
                scanner.scan_reader(&mut f, &mut buf, found).map_err(|e| {
                    BuildError::io(format!("scanning '{}' for references", path.display()), e)
                })?;
            }
        } else if ft.is_dir() {
            let mode = meta.mode();
            if mode & 0o500 != 0o500 {
                let _ = fs::set_permissions(&path, fs::Permissions::from_mode(mode | 0o700));
            }
            let entries = fs::read_dir(&path).map_err(|e| {
                BuildError::io(format!("reading directory '{}'", path.display()), e)
            })?;
            for entry in entries {
                let entry = entry.map_err(|e| {
                    BuildError::io(format!("iterating directory '{}'", path.display()), e)
                })?;
                stack.push(entry.path());
            }
        } else {
            return Err(BuildError::InvalidOutput {
                drv_path: drv_path.clone(),
                output: out_name.to_owned(),
                reason: format!(
                    "disallowed special file type (FIFO/socket/device) at '{}'",
                    path.display()
                ),
            });
        }
    }
    Ok(())
}

/// Canonicalize permissions (`0o444`/`0o555`, stripping SUID/SGID/write bits) and
/// set mtime to Unix epoch `1` (`1970-01-01T00:00:01Z`) bottom-up so directories
/// are locked read-only only after all descendants are canonicalized.
pub fn canonicalize_tree(root: &Path) -> io::Result<()> {
    let mut dirs_postorder: Vec<PathBuf> = Vec::new();
    let mut stack = vec![root.to_path_buf()];

    while let Some(path) = stack.pop() {
        let meta = fs::symlink_metadata(&path)?;
        let ft = meta.file_type();
        if ft.is_symlink() {
            set_mtime_one(&path)?;
        } else if ft.is_file() {
            let new_mode = if meta.mode() & 0o111 != 0 {
                0o555
            } else {
                0o444
            };
            fs::set_permissions(&path, fs::Permissions::from_mode(new_mode))?;
            set_mtime_one(&path)?;
        } else if ft.is_dir() {
            // Ensure readable/traversable while collecting children.
            if meta.mode() & 0o700 != 0o700 {
                let _ = fs::set_permissions(&path, fs::Permissions::from_mode(0o755));
            }
            dirs_postorder.push(path.clone());
            for entry in fs::read_dir(&path)? {
                let entry = entry?;
                stack.push(entry.path());
            }
        }
    }

    // Lock directories bottom-up so parent chmod(0o555) doesn't block child updates.
    for dir in dirs_postorder.into_iter().rev() {
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o555))?;
        set_mtime_one(&dir)?;
    }
    Ok(())
}

fn set_mtime_one(path: &Path) -> io::Result<()> {
    let c_path = CString::new(path.as_os_str().as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "path contains NUL"))?;
    let times = [
        libc::timespec {
            tv_sec: 1,
            tv_nsec: 0,
        },
        libc::timespec {
            tv_sec: 1,
            tv_nsec: 0,
        },
    ];
    // SAFETY: Valid C path and 2-element timespec array; AT_SYMLINK_NOFOLLOW never follows symlinks.
    let rc = unsafe {
        libc::utimensat(
            libc::AT_FDCWD,
            c_path.as_ptr(),
            times.as_ptr(),
            libc::AT_SYMLINK_NOFOLLOW,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Fast single-pass streaming scanner for Nix store path hashes (`<store_dir>/<32-nix32>`).
///
/// Matches upstream Nix's reference scanning semantics: any occurrence of the 32-byte
/// Nix32 hash part of a candidate path (preceded by `<store_dir>/` or standalone hash
/// match after store-dir prefix) marks that candidate store path as referenced.
pub struct ReferenceScanner {
    prefix: Vec<u8>,
    /// Map from 32-byte nixbase32 hash slice to its full StorePath.
    hashes: HashMap<[u8; 32], StorePath>,
}

impl ReferenceScanner {
    pub fn new(store_dir: &str, candidates: &BTreeSet<StorePath>) -> Self {
        let mut prefix = Vec::with_capacity(store_dir.len() + 1);
        prefix.extend_from_slice(store_dir.as_bytes());
        prefix.push(b'/');

        let mut hashes = HashMap::with_capacity(candidates.len());
        for path in candidates {
            if let Ok(key) = <[u8; 32]>::try_from(path.hash_part().as_bytes()) {
                hashes.insert(key, path.clone());
            }
        }
        Self { prefix, hashes }
    }

    pub fn is_empty(&self) -> bool {
        self.hashes.is_empty()
    }

    /// Scan an in-memory byte slice for store path references.
    pub fn scan_bytes(&self, data: &[u8], found: &mut BTreeSet<StorePath>) {
        if self.hashes.is_empty() || data.len() < self.prefix.len() + 32 {
            return;
        }
        let p_len = self.prefix.len();
        let needle_first = self.prefix[0];
        let mut i = 0;
        let limit = data.len() - (p_len + 32);
        while i <= limit {
            if data[i] == needle_first && &data[i..i + p_len] == self.prefix.as_slice() {
                let hash_slice = &data[i + p_len..i + p_len + 32];
                if hash_slice.iter().all(|&b| is_nixbase32_digit(b)) {
                    let key: [u8; 32] = hash_slice.try_into().unwrap();
                    if let Some(sp) = self.hashes.get(&key) {
                        found.insert(sp.clone());
                    }
                    i += p_len + 32;
                    continue;
                }
            }
            i += 1;
        }
    }

    /// Stream-scan a file with overlap preservation across chunk boundaries so
    /// store paths straddling buffer reads are never missed.
    pub fn scan_reader(
        &self,
        reader: &mut dyn Read,
        buf: &mut [u8],
        found: &mut BTreeSet<StorePath>,
    ) -> io::Result<()> {
        if self.hashes.is_empty() {
            return Ok(());
        }
        let overlap = self.prefix.len() + 31;
        assert!(buf.len() > overlap + 64);

        let mut carry = 0usize;
        loop {
            let n = reader.read(&mut buf[carry..])?;
            if n == 0 {
                break;
            }
            let total = carry + n;
            self.scan_bytes(&buf[..total], found);
            if total > overlap {
                buf.copy_within(total - overlap..total, 0);
                carry = overlap;
            } else {
                carry = total;
            }
        }
        Ok(())
    }
}

fn is_nixbase32_digit(b: u8) -> bool {
    b.is_ascii_digit() || (b.is_ascii_lowercase() && !matches!(b, b'e' | b'o' | b't' | b'u'))
}

#[cfg(test)]
mod tests {
    use super::*;
    use nix_rs_core::make_text_path;

    #[test]
    fn reference_scanner_finds_refs_across_chunk_boundaries() {
        let a = make_text_path("/nix/store", "alpha", b"a", &[]).unwrap();
        let b = make_text_path("/nix/store", "beta", b"b", &[]).unwrap();
        let unused = make_text_path("/nix/store", "gamma", b"c", &[]).unwrap();
        let candidates = BTreeSet::from([a.clone(), b.clone(), unused]);
        let scanner = ReferenceScanner::new("/nix/store", &candidates);

        // Place `b` directly across a small streaming buffer boundary.
        let mut payload = Vec::new();
        payload.extend_from_slice(b"prefix ");
        payload.extend_from_slice(a.as_str().as_bytes());
        payload.extend_from_slice(&vec![b'x'; 80]);
        payload.extend_from_slice(b.as_str().as_bytes());
        payload.extend_from_slice(b" suffix");

        let mut cursor = io::Cursor::new(payload);
        let mut buf = vec![0u8; 128];
        let mut found = BTreeSet::new();
        scanner.scan_reader(&mut cursor, &mut buf, &mut found).unwrap();
        assert_eq!(found, BTreeSet::from([a, b]));
    }
}

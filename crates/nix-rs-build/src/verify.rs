//! Output verification, canonicalization, reference scanning, fixed-output hash
//! checking, and atomic publication into the local Nix store.

use crate::error::{BuildError, BuildResult};
use crate::sandbox::SandboxTempDir;
use crate::store::{BuiltPathInfo, LocalBuildStore};
use nix_rs_core::{
    derivation::{ContentIngestionMethod, Derivation, Output as DrvOutput},
    hash::HashAlgorithm,
    nar, Hash, StorePath,
};
use rustc_hash::FxHashMap;
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::{self, Write};
use std::ops::Range;
use std::os::unix::fs::{symlink, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};

/// Result of verifying a single declared derivation output before publication.
#[derive(Clone, Debug)]
pub struct VerifiedOutput {
    pub name: String,
    pub staged_path: PathBuf,
    pub info: BuiltPathInfo,
}

/// Scan the same bytes consumed by the NAR hash. Keep at most 31 bytes
/// across writes, including short writes for entry names and symlinks.
pub struct RefScanSink<'a, 'b> {
    inner: &'a mut dyn Write,
    secondary: Option<(&'b mut dyn Write, Range<u64>)>,
    written: u64,
    remaining: FxHashMap<[u8; 32], Vec<StorePath>>,
    tail: [u8; 31],
    tail_len: usize,
    found: BTreeSet<StorePath>,
}

impl<'a, 'b> RefScanSink<'a, 'b> {
    pub fn new(inner: &'a mut dyn Write, candidates: &BTreeSet<StorePath>) -> Self {
        let mut remaining =
            FxHashMap::with_capacity_and_hasher(candidates.len(), Default::default());
        for path in candidates {
            let hash = path
                .hash_part()
                .as_bytes()
                .try_into()
                .unwrap_or_else(|_| unreachable!("store hash length"));
            remaining
                .entry(hash)
                .or_insert_with(Vec::new)
                .push(path.clone());
        }
        Self {
            inner,
            secondary: None,
            written: 0,
            remaining,
            tail: [0; 31],
            tail_len: 0,
            found: BTreeSet::new(),
        }
    }

    pub fn references(&self) -> &BTreeSet<StorePath> {
        &self.found
    }

    fn scan(&mut self, mut bytes: &[u8]) {
        let mut valid = 0;
        while bytes.len() >= 32 && !self.remaining.is_empty() {
            // An invalid byte rules out every window through that byte.
            if let Some(i) = bytes[valid..32]
                .iter()
                .rposition(|&b| !nix_rs_core::nixbase32::is_digit(b))
            {
                bytes = &bytes[valid + i + 1..];
                valid = 0;
                continue;
            }
            if let Some(paths) = self.remaining.remove(&bytes[..32]) {
                self.found.extend(paths);
            }
            bytes = &bytes[1..];
            valid = 31;
        }
    }

    fn observe(&mut self, bytes: &[u8]) {
        if self.remaining.is_empty() {
            return;
        }
        let mut bridge = [0; 62];
        let n = self.tail_len;
        let head = bytes.len().min(31);
        bridge[..n].copy_from_slice(&self.tail[..n]);
        bridge[n..n + head].copy_from_slice(&bytes[..head]);
        self.scan(&bridge[..n + head]);
        self.scan(bytes);
        if bytes.len() >= 31 {
            self.tail.copy_from_slice(&bytes[bytes.len() - 31..]);
            self.tail_len = 31;
        } else {
            self.tail_len = (n + head).min(31);
            self.tail[..self.tail_len].copy_from_slice(&bridge[n + head - self.tail_len..n + head]);
        }
    }
}

impl Write for RefScanSink<'_, '_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.inner.write_all(buf)?;
        let end = self.written + buf.len() as u64;
        if let Some((sink, range)) = &mut self.secondary {
            let from = range.start.max(self.written);
            let to = range.end.min(end);
            if from < to {
                sink.write_all(&buf[(from - self.written) as usize..(to - self.written) as usize])?;
            }
        }
        self.observe(buf);
        self.written = end;
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        if let Some((sink, _)) = &mut self.secondary {
            sink.flush()?;
        }
        self.inner.flush()
    }
}

#[derive(Default)]
struct ScanResult {
    size: u64,
    references: BTreeSet<StorePath>,
    fixed_hash: Option<Hash>,
}

fn scan_nar(
    path: &Path,
    candidates: &BTreeSet<StorePath>,
    extra: Option<(HashAlgorithm, Range<u64>)>,
) -> io::Result<(Hash, ScanResult)> {
    let mut result = ScanResult::default();
    let hash = HashAlgorithm::Sha256.hash_with(|primary| {
        let mut encode = |secondary: Option<(&mut dyn Write, Range<u64>)>| {
            let mut sink = RefScanSink::new(primary, candidates);
            sink.secondary = secondary;
            nar::encode(path, &mut sink)?;
            result.size = sink.written;
            result.references = sink.found;
            Ok(())
        };
        if let Some((algorithm, range)) = extra {
            result.fixed_hash = Some(algorithm.hash_with(|w| encode(Some((w, range))))?);
            Ok(())
        } else {
            encode(None)
        }
    })?;
    Ok((hash, result))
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
        let Some(store_path) = output.fixed_path().cloned() else {
            return Err(Box::new(BuildError::UnsupportedDerivation {
                drv_path: drv_path.clone(),
                reason: format!(
                    "output '{name}' does not have a predetermined store path (deferred/floating/impure CA outputs are not yet supported)"
                ),
            }));
        };
        candidate_refs.insert(store_path.clone());
        output_specs.push((name.clone(), store_path, output));
    }

    // Parse optional reference policy attributes from drv.env.
    let allowed_refs = parse_ref_policy(drv, b"allowedReferences", store.store_dir(), drv_path)?;
    let disallowed_refs =
        parse_ref_policy(drv, b"disallowedReferences", store.store_dir(), drv_path)?;

    let mut guards = Vec::with_capacity(output_specs.len());
    let mut staged_outputs = Vec::with_capacity(output_specs.len());
    for (out_name, out_store_path, out_spec) in &output_specs {
        let produced = sandbox_store_dir.join(out_store_path.base_name());
        let meta = fs::symlink_metadata(&produced).map_err(|e| {
            if e.kind() == io::ErrorKind::NotFound {
                BuildError::MissingOutput {
                    drv_path: drv_path.clone(),
                    output: out_name.clone(),
                    path: out_store_path.clone(),
                }
            } else {
                BuildError::io("inspecting produced output", e)
            }
        })?;
        // Directory publication must be a same-parent rename. Linux requires
        // write permission to change '..' and the verified tree is read-only.
        let guard = SandboxTempDir::private_in(store.physical_store_dir(), ".nix-rs-stage-")?;
        let staged = if meta.is_dir() {
            fs::set_permissions(&produced, fs::Permissions::from_mode(0o700))
                .map_err(|e| BuildError::io("opening produced directory", e))?;
            guard.path().to_owned()
        } else {
            guard.path().join("output")
        };
        guards.push(guard);
        match fs::rename(&produced, &staged) {
            Ok(()) => {}
            Err(e) if e.raw_os_error() == Some(libc::EXDEV) => {
                copy_tree_no_follow(&produced, &staged)
                    .map_err(|e| BuildError::io("copying staged output", e))?;
            }
            Err(e) => return Err(Box::new(BuildError::io("staging output", e))),
        }

        // Canonicalize permissions (0o555/0o444) and mtime (1).
        canonicalize_tree(&staged).map_err(|e| BuildError::InvalidOutput {
            drv_path: drv_path.clone(),
            output: out_name.clone(),
            reason: format!("failed to canonicalize output metadata: {e}"),
        })?;

        let extra = if let DrvOutput::Fixed(fixed) = out_spec {
            let algorithm = fixed.algo.algorithm;
            match fixed.algo.method {
                ContentIngestionMethod::Nar if algorithm == HashAlgorithm::Sha256 => None,
                ContentIngestionMethod::Nar => Some((algorithm, 0..u64::MAX)),
                ContentIngestionMethod::Flat => {
                    let meta = fs::symlink_metadata(&staged)
                        .map_err(|e| BuildError::io("stat flat output", e))?;
                    if !meta.is_file() || meta.mode() & 0o100 != 0 {
                        return Err(Box::new(BuildError::InvalidOutput {
                            drv_path: drv_path.clone(),
                            output: out_name.clone(),
                            reason: "flat output must be a non-executable regular file".into(),
                        }));
                    }
                    let start = nar::FLAT_CONTENTS_OFFSET;
                    Some((algorithm, start..start + meta.len()))
                }
                other => {
                    return Err(Box::new(BuildError::UnsupportedDerivation {
                        drv_path: drv_path.clone(),
                        reason: format!("unsupported fixed-output ingestion method '{other}'"),
                    }))
                }
            }
        } else {
            None
        };
        let (nar_hash, scan) = scan_nar(&staged, &candidate_refs, extra).map_err(|e| {
            BuildError::io(format!("hashing output '{out_name}' of '{drv_path}'"), e)
        })?;
        let nar_size = scan.size;
        let references = scan.references;
        for r in &references {
            // A fixed-output path is computed without any references.
            if matches!(out_spec, DrvOutput::Fixed(_))
                || disallowed_refs.as_ref().is_some_and(|set| set.contains(r))
                || allowed_refs.as_ref().is_some_and(|set| !set.contains(r))
            {
                return Err(Box::new(BuildError::DisallowedReference {
                    drv_path: drv_path.clone(),
                    output: out_name.clone(),
                    reference: r.clone(),
                }));
            }
        }
        let mut ca = None;
        if let DrvOutput::Fixed(fixed) = out_spec {
            let hash_algo = fixed.algo.algorithm;
            let actual = scan.fixed_hash.unwrap_or(nar_hash);
            let expected = Hash::from_bytes(hash_algo, &fixed.digest).map_err(|reason| {
                BuildError::InvalidOutput {
                    drv_path: drv_path.clone(),
                    output: out_name.clone(),
                    reason,
                }
            })?;
            if actual != expected {
                return Err(Box::new(BuildError::OutputHashMismatch {
                    drv_path: drv_path.clone(),
                    output: out_name.clone(),
                    expected: expected.to_sri(),
                    actual: actual.to_sri(),
                }));
            }
            ca = Some(nix_rs_store::ContentAddress::new(
                fixed.algo.method,
                expected,
            ));
        }

        staged_outputs.push(VerifiedOutput {
            name: out_name.clone(),
            staged_path: staged,
            info: BuiltPathInfo {
                references,
                deriver: Some(drv_path.clone()),
                ca,
                ..BuiltPathInfo::local(out_store_path.clone(), nar_hash, nar_size)
            },
        });
    }
    // 3. Atomically publish every verified output and register all outputs in one transaction
    //    so cross-output references (e.g. `out` referencing `lib`) resolve cleanly.
    let mut published = BTreeMap::new();
    let mut to_register = Vec::with_capacity(staged_outputs.len());
    for out in staged_outputs {
        let dest = store.local_physical_path(&out.info.path);
        if !publish_atomic(&out.staged_path, &dest)? {
            // A rebuild or competing writer won. Never register the losing
            // tree's hash against different bytes or replace winner metadata.
            let existing = hash_nar_with_size(&dest)
                .map_err(|e| BuildError::io("checking existing store output", e))?;
            if existing != (out.info.nar_hash, out.info.nar_size) {
                return Err(Box::new(BuildError::InvalidOutput {
                    drv_path: drv_path.clone(),
                    output: out.name,
                    reason: format!("rebuilt output differs from existing '{}'", dest.display()),
                }));
            }
            if let Some(info) = store.query_built_info(&out.info.path) {
                if (info.nar_hash, info.nar_size) == existing {
                    published.insert(out.name, info);
                    continue;
                }
            }
        }
        to_register.push(out.info.clone());
        published.insert(out.name, out.info);
    }
    // Only this operation's private paths belong to us. Other builds may
    // be publishing into the same store concurrently.
    while let Some(guard) = guards.pop() {
        guard
            .close()
            .map_err(|e| BuildError::io("removing build stage", e))?;
    }
    assert!(guards.is_empty());
    store.register_outputs(&to_register)?;
    Ok(published)
}

/// Compute the canonical NAR SHA-256 hash and exact NAR byte length for `path`.
pub fn hash_nar_with_size(path: &Path) -> io::Result<(Hash, u64)> {
    let (hash, scan) = scan_nar(path, &BTreeSet::new(), None)?;
    Ok((hash, scan.size))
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
        } else if let Some(p) = drv.outputs.get(token).and_then(DrvOutput::fixed_path) {
            set.insert(p.clone());
        } else {
            return Err(Box::new(BuildError::UnsupportedDerivation {
                drv_path: drv_path.clone(),
                reason: format!("unknown {} entry '{token}'", String::from_utf8_lossy(key)),
            }));
        }
    }
    Ok(Some(set))
}

fn check_tree_budget(depth: usize, remaining: &mut usize) -> io::Result<()> {
    if depth >= crate::limits::TREE_DEPTH || *remaining == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "build output tree limit exceeded",
        ));
    }
    *remaining -= 1;
    Ok(())
}

fn copy_tree_no_follow(src: &Path, dst: &Path) -> io::Result<()> {
    let root = dst;
    let mut stack = vec![(src.to_owned(), dst.to_owned(), 0usize)];
    let mut remaining = crate::limits::TREE_ITEMS - 1;
    while let Some((src, dst, depth)) = stack.pop() {
        let meta = fs::symlink_metadata(&src)?;
        if meta.is_symlink() {
            symlink(fs::read_link(&src)?, dst)?;
        } else if meta.is_file() {
            let mode = if meta.mode() & 0o100 != 0 {
                0o755
            } else {
                0o644
            };
            if meta.mode() & 0o400 == 0 {
                fs::set_permissions(&src, fs::Permissions::from_mode(mode))?;
            }
            let mut file = File::create_new(&dst)?;
            io::copy(&mut File::open(src)?, &mut file)?;
            file.set_permissions(fs::Permissions::from_mode(mode))?;
        } else if meta.is_dir() {
            if meta.mode() & 0o500 != 0o500 {
                fs::set_permissions(&src, fs::Permissions::from_mode(0o700))?;
            }
            if dst != root {
                fs::create_dir(&dst)?;
            }
            for entry in fs::read_dir(src)? {
                let entry = entry?;
                check_tree_budget(depth, &mut remaining)?;
                stack.push((entry.path(), dst.join(entry.file_name()), depth + 1));
            }
        } else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "special file in Nix output",
            ));
        }
    }
    Ok(())
}

/// Never fall back to a check-then-rename that can overwrite a concurrent winner.
pub fn publish_atomic(staged: &Path, dest: &Path) -> BuildResult<bool> {
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    {
        use rustix::fs::{renameat_with, RenameFlags, CWD};
        match renameat_with(CWD, staged, CWD, dest, RenameFlags::NOREPLACE) {
            Ok(()) => Ok(true),
            Err(rustix::io::Errno::EXIST) => Ok(false),
            Err(err) => Err(Box::new(BuildError::io(
                format!("publishing '{}'", dest.display()),
                err.into(),
            ))),
        }
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    Err(Box::new(BuildError::Store(
        "exclusive rename unavailable on this platform".into(),
    )))
}

/// Canonicalize permissions (`0o444`/`0o555`, stripping SUID/SGID/write bits) and
/// set mtime to Unix epoch `1` (`1970-01-01T00:00:01Z`) bottom-up so directories
/// are locked read-only only after all descendants are canonicalized.
pub fn canonicalize_tree(root: &Path) -> io::Result<()> {
    let mut dirs_postorder: Vec<PathBuf> = Vec::new();
    let mut stack = vec![(root.to_path_buf(), 0usize)];
    let mut remaining = crate::limits::TREE_ITEMS - 1;

    while let Some((path, depth)) = stack.pop() {
        let meta = fs::symlink_metadata(&path)?;
        let ft = meta.file_type();
        if ft.is_symlink() {
            set_mtime_one(&path)?;
        } else if ft.is_file() {
            let new_mode = if meta.mode() & 0o100 != 0 {
                0o555
            } else {
                0o444
            };
            fs::set_permissions(&path, fs::Permissions::from_mode(new_mode))?;
            set_mtime_one(&path)?;
        } else if ft.is_dir() {
            // Ensure readable/traversable while collecting children.
            if meta.mode() & 0o700 != 0o700 {
                fs::set_permissions(&path, fs::Permissions::from_mode(0o700))?;
            }
            dirs_postorder.push(path.clone());
            for entry in fs::read_dir(&path)? {
                let entry = entry?;
                check_tree_budget(depth, &mut remaining)?;
                stack.push((entry.path(), depth + 1));
            }
        } else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("special file in Nix output: {}", path.display()),
            ));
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
    use rustix::fs::{utimensat, AtFlags, Timespec, Timestamps, CWD};

    let ts = Timespec {
        tv_sec: 1,
        tv_nsec: 0,
    };
    let times = Timestamps {
        last_access: ts,
        last_modification: ts,
    };
    utimensat(CWD, path, &times, AtFlags::SYMLINK_NOFOLLOW).map_err(io::Error::from)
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
        let mut bytes = Vec::new();
        let mut scanner = RefScanSink::new(&mut bytes, &candidates);

        // Place `b` directly across a small streaming buffer boundary.
        let mut payload = Vec::new();
        payload.extend_from_slice(b"prefix ");
        payload.extend_from_slice(a.as_str().as_bytes());
        payload.extend_from_slice(&[b'x'; 80]);
        payload.extend_from_slice(b.as_str().as_bytes());
        payload.extend_from_slice(b" suffix");

        for chunk in payload.chunks(128) {
            scanner.write_all(chunk).unwrap();
        }
        let found = scanner.found;
        assert_eq!(payload, bytes);
        assert_eq!(found, BTreeSet::from([a, b]));
    }

    #[test]
    fn bare_hashes_in_names_and_links_and_all_chunk_sizes() {
        let dir = tempfile::tempdir().unwrap();
        let a = make_text_path("/nix/store", "alpha", b"a", &[]).unwrap();
        let b = make_text_path("/nix/store", "beta", b"b", &[]).unwrap();
        symlink(b.hash_part(), dir.path().join(a.hash_part())).unwrap();
        let refs = BTreeSet::from([a, b]);
        let mut bytes = vec![];
        nar::encode(dir.path(), &mut bytes).unwrap();
        let (hash, result) = scan_nar(
            dir.path(),
            &refs,
            Some((HashAlgorithm::Sha512, 0..u64::MAX)),
        )
        .unwrap();
        assert_eq!(hash, Hash::sha256(&bytes));
        assert_eq!(
            result.fixed_hash,
            Some(HashAlgorithm::Sha512.hash_bytes(&bytes))
        );
        assert_eq!(result.size, bytes.len() as u64);
        assert_eq!(result.references, refs);
        for size in 1..=64 {
            let mut out = io::sink();
            let mut scan = RefScanSink::new(&mut out, &refs);
            for chunk in bytes.chunks(size) {
                scan.write_all(chunk).unwrap();
            }
            assert_eq!(scan.references(), &refs);
            assert!(scan.remaining.is_empty());
        }
    }

    #[test]
    fn unreadable_trees_preserve_only_owner_execute() {
        let src = SandboxTempDir::create(None, "src").unwrap();
        let dst = SandboxTempDir::create(None, "dst").unwrap();
        let sub = src.path().join("sub");
        fs::create_dir(&sub).unwrap();
        for (name, mode) in [("none", 0), ("group", 0o010), ("owner", 0o100)] {
            let path = sub.join(name);
            fs::write(&path, "data").unwrap();
            fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
        }
        fs::set_permissions(&sub, fs::Permissions::from_mode(0o0)).unwrap();
        copy_tree_no_follow(src.path(), dst.path()).unwrap();
        fs::set_permissions(&sub, fs::Permissions::from_mode(0o0)).unwrap();
        for tree in [src.path(), dst.path()] {
            canonicalize_tree(tree).unwrap();
            for (name, mode) in [("none", 0o444), ("group", 0o444), ("owner", 0o555)] {
                assert_eq!(
                    fs::metadata(tree.join("sub").join(name)).unwrap().mode() & 0o777,
                    mode
                );
            }
        }
    }
}

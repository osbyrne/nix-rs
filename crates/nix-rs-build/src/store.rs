//! Local build store: physical output storage, host backing-store resolution,
//! transitive closure lookup, and Nix-compatible SQLite registration backed by
//! `nix_rs_store::{StoreLayout, StoreDbWriter}`.

use crate::error::{BuildError, BuildResult};
use nix_rs_core::{derivation::Derivation, Hash, StorePath, DEFAULT_STORE_DIR};
use nix_rs_store::{
    ContentAddress, LocalStoreReader, StoreConfig, StoreDbWriter, StoreLayout, ValidPathInfo,
};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, RwLock};

/// Verified metadata for a realized output store path.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BuiltPathInfo {
    pub path: StorePath,
    pub nar_hash: Hash,
    pub nar_size: u64,
    pub references: BTreeSet<StorePath>,
    pub deriver: Option<StorePath>,
    pub ca: Option<String>,
}

/// Read-only backing store (such as the host `/nix/store` on NixOS) used to
/// locate pre-existing inputs and expand their transitive runtime closures.
pub struct BackingStore {
    pub physical_store_dir: PathBuf,
    pub reader: Option<LocalStoreReader>,
}

/// Thread-safe store handle used by the DAG scheduler and Linux sandbox.
///
/// Supports:
/// - Writing built outputs into a local physical store directory (e.g. `<root>/nix/store`).
/// - Registering outputs into a Nix-compatible SQLite DB (`<root>/nix/var/nix/db/db.sqlite`)
///   when `state_dir` is configured, via `nix_rs_store::StoreDbWriter`.
/// - Resolving inputs and transitive closures across newly built paths, local store paths,
///   in-memory derivations, and read-only backing stores (such as the host NixOS `/nix/store`).
pub struct LocalBuildStore {
    store_dir: String,
    physical_store_dir: PathBuf,
    state_dir: Option<PathBuf>,
    db_lock: Mutex<Option<StoreDbWriter>>,
    backing_stores: Vec<BackingStore>,
    in_memory_drvs: RwLock<BTreeMap<StorePath, Derivation>>,
    registered: RwLock<BTreeMap<StorePath, BuiltPathInfo>>,
}

impl LocalBuildStore {
    /// Open or create a chroot-style local store rooted at `root`:
    /// - Logical store dir: `/nix/store` (or `store_dir` override)
    /// - Physical store dir: `<root>/nix/store`
    /// - State DB: `<root>/nix/var/nix/db/db.sqlite`
    pub fn open_local_root(root: impl AsRef<Path>) -> BuildResult<Self> {
        Self::open_local_root_in(root, DEFAULT_STORE_DIR)
    }

    /// Open or create a chroot-style local store rooted at `root` with a custom logical `store_dir`.
    pub fn open_local_root_in(
        root: impl AsRef<Path>,
        store_dir: impl Into<String>,
    ) -> BuildResult<Self> {
        let layout = StoreLayout::with_root(root.as_ref(), Some(store_dir.into()));

        fs::create_dir_all(&layout.physical_store_dir).map_err(|e| {
            BuildError::io(
                format!(
                    "failed to create local store directory '{}'",
                    layout.physical_store_dir.display()
                ),
                e,
            )
        })?;

        let writer = layout
            .open_writer()
            .map_err(|e| BuildError::Store(e.to_string()))?;

        let mut store = Self {
            store_dir: layout.store_dir,
            physical_store_dir: layout.physical_store_dir,
            state_dir: Some(layout.state_dir),
            db_lock: Mutex::new(Some(writer)),
            backing_stores: Vec::new(),
            in_memory_drvs: RwLock::new(BTreeMap::new()),
            registered: RwLock::new(BTreeMap::new()),
        };
        store.load_existing_registrations()?;
        Ok(store)
    }

    /// Open a direct physical store directory without initializing a SQLite DB
    /// (useful for lightweight unit tests or standalone physical store roots).
    pub fn open_directory(
        physical_store_dir: impl AsRef<Path>,
        store_dir: impl Into<String>,
    ) -> BuildResult<Self> {
        let physical_store_dir = physical_store_dir.as_ref().to_path_buf();
        fs::create_dir_all(&physical_store_dir).map_err(|e| {
            BuildError::io(
                format!(
                    "failed to create store directory '{}'",
                    physical_store_dir.display()
                ),
                e,
            )
        })?;
        Ok(Self {
            store_dir: store_dir.into(),
            physical_store_dir,
            state_dir: None,
            db_lock: Mutex::new(None),
            backing_stores: Vec::new(),
            in_memory_drvs: RwLock::new(BTreeMap::new()),
            registered: RwLock::new(BTreeMap::new()),
        })
    }

    /// Attach the host Nix store (`/nix/store` + read-only `/nix/var/nix/db/db.sqlite`
    /// if available) as a read-only backing store for input path resolution and
    /// transitive runtime closure expansion.
    pub fn with_host_backing_store(mut self) -> Self {
        let host_store_dir = PathBuf::from(&self.store_dir);
        if host_store_dir.is_dir() && host_store_dir != self.physical_store_dir {
            let reader = LocalStoreReader::open(StoreConfig::from_env()).ok();
            self.backing_stores.push(BackingStore {
                physical_store_dir: host_store_dir,
                reader,
            });
        }
        self
    }

    /// Attach an explicit read-only backing store directory (with optional `LocalStoreReader`).
    pub fn with_backing_store(
        mut self,
        physical_store_dir: impl Into<PathBuf>,
        reader: Option<LocalStoreReader>,
    ) -> Self {
        self.backing_stores.push(BackingStore {
            physical_store_dir: physical_store_dir.into(),
            reader,
        });
        self
    }

    pub fn store_dir(&self) -> &str {
        &self.store_dir
    }

    pub fn physical_store_dir(&self) -> &Path {
        &self.physical_store_dir
    }

    pub fn state_dir(&self) -> Option<&Path> {
        self.state_dir.as_deref()
    }

    /// Map a logical `StorePath` to its destination path inside this store's physical directory.
    pub fn local_physical_path(&self, path: &StorePath) -> PathBuf {
        self.physical_store_dir.join(path.base_name())
    }

    /// Resolve a `StorePath` to an existing physical path on disk, checking the
    /// writable local store first, then any attached read-only backing stores.
    pub fn resolve_physical_path(&self, path: &StorePath) -> Option<PathBuf> {
        let local = self.local_physical_path(path);
        if fs::symlink_metadata(&local).is_ok() {
            return Some(local);
        }
        for backing in &self.backing_stores {
            let candidate = backing.physical_store_dir.join(path.base_name());
            if fs::symlink_metadata(&candidate).is_ok() {
                return Some(candidate);
            }
        }
        None
    }

    /// Insert an in-memory derivation so it can be scheduled without writing a `.drv`
    /// file to disk first.
    pub fn insert_derivation(&self, path: StorePath, drv: Derivation) {
        self.in_memory_drvs
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .insert(path, drv);
    }

    /// Write a derivation ATerm into the local physical store and register it in memory.
    pub fn write_derivation(&self, path: &StorePath, drv: &Derivation) -> BuildResult<PathBuf> {
        let dest = self.local_physical_path(path);
        if fs::symlink_metadata(&dest).is_err() {
            // Concurrent evaluations can publish the same .drv. Never expose
            // a partially written file or overwrite another publisher's result.
            let publish = || -> std::io::Result<()> {
                use std::io::Write;
                let mut tmp = tempfile::NamedTempFile::new_in(&self.physical_store_dir)?;
                tmp.write_all(&drv.serialize())?;
                tmp.as_file()
                    .set_permissions(fs::Permissions::from_mode(0o444))?;
                match tmp.persist_noclobber(&dest) {
                    Ok(_) => Ok(()),
                    Err(e) if e.error.kind() == std::io::ErrorKind::AlreadyExists => Ok(()),
                    Err(e) => Err(e.error),
                }
            };
            publish().map_err(|e| BuildError::io(format!("publishing '{}'", dest.display()), e))?;
        }
        self.insert_derivation(path.clone(), drv.clone());
        Ok(dest)
    }

    /// Load a derivation by its store path (in-memory cache -> local store -> backing stores).
    pub fn load_derivation(&self, path: &StorePath) -> BuildResult<Derivation> {
        if let Some(drv) = self
            .in_memory_drvs
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(path)
            .cloned()
        {
            return Ok(drv);
        }
        let phys = self.resolve_physical_path(path).ok_or_else(|| {
            BuildError::DerivationLoad {
                path: path.clone(),
                reason: "derivation file not found in local or backing stores".into(),
            }
        })?;
        let bytes = fs::read(&phys).map_err(|e| BuildError::DerivationLoad {
            path: path.clone(),
            reason: e.to_string(),
        })?;
        let drv = Derivation::parse_in(&self.store_dir, &bytes).map_err(|reason| {
            BuildError::DerivationLoad {
                path: path.clone(),
                reason,
            }
        })?;
        self.in_memory_drvs
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .insert(path.clone(), drv.clone());
        Ok(drv)
    }

    /// Check whether a store path is already valid and present on disk.
    pub fn is_valid_path(&self, path: &StorePath) -> bool {
        if self
            .registered
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .contains_key(path)
            && fs::symlink_metadata(self.local_physical_path(path)).is_ok()
        {
            return true;
        }
        for backing in &self.backing_stores {
            let phys = backing.physical_store_dir.join(path.base_name());
            if fs::symlink_metadata(&phys).is_err() {
                continue;
            }
            if let Some(reader) = &backing.reader {
                if reader.is_valid_path(path).unwrap_or(false) {
                    return true;
                }
            } else {
                return true;
            }
        }
        // If no SQLite DB is attached, treat existing physical paths in the local store as valid.
        if self.state_dir.is_none() && fs::symlink_metadata(self.local_physical_path(path)).is_ok()
        {
            return true;
        }
        false
    }

    /// Query verified metadata for a locally built/registered store path.
    pub fn query_built_info(&self, path: &StorePath) -> Option<BuiltPathInfo> {
        self.registered
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(path)
            .cloned()
    }

    /// Register a verified output in memory and (if configured) in the local SQLite store DB.
    pub fn register_output(&self, info: BuiltPathInfo) -> BuildResult<()> {
        self.register_outputs_with_meta(&[(info, true, None)])
    }

    /// Register a batch of verified local outputs in a single SQLite transaction,
    /// handling arbitrary reference graphs (including self-references and
    /// references to backing-store paths) cleanly.
    pub fn register_outputs(&self, infos: &[BuiltPathInfo]) -> BuildResult<()> {
        let entries: Vec<(BuiltPathInfo, bool, Option<String>)> = infos
            .iter()
            .cloned()
            .map(|info| (info, true, None))
            .collect();
        self.register_outputs_with_meta(&entries)
    }

    /// Register verified binary-cache-substituted store paths (including their
    /// signed `NarHash`, `NarSize`, `References`, `Deriver`, `CA`, and `Sig`)
    /// in a single SQLite transaction and in memory.
    pub fn register_substituted_from_narinfo(
        &self,
        narinfos: &[nix_rs_store::NarInfo],
    ) -> BuildResult<()> {
        if narinfos.is_empty() {
            return Ok(());
        }
        let mut entries = Vec::with_capacity(narinfos.len());
        for ni in narinfos {
            let info = BuiltPathInfo {
                path: ni.path.clone(),
                nar_hash: ni.nar_hash,
                nar_size: ni.nar_size,
                references: ni.references.clone(),
                deriver: ni.deriver.clone(),
                ca: ni.ca.map(|c| c.to_nix_string()),
            };
            let sig = if ni.signature.is_empty() {
                None
            } else {
                Some(ni.signature.clone())
            };
            entries.push((info, false, sig));
        }
        self.register_outputs_with_meta(&entries)
    }

    fn register_outputs_with_meta(
        &self,
        entries: &[(BuiltPathInfo, bool, Option<String>)],
    ) -> BuildResult<()> {
        if entries.is_empty() {
            return Ok(());
        }

        let mut valid_entries: Vec<ValidPathInfo> = Vec::with_capacity(entries.len());
        for (info, ultimate, sig) in entries {
            let mut signatures = BTreeSet::new();
            if let Some(s) = sig {
                if !s.is_empty() {
                    signatures.insert(s.clone());
                }
            }
            let ca = match info.ca.as_deref() {
                Some(raw) if !raw.is_empty() => {
                    Some(ContentAddress::parse(raw).map_err(BuildError::Store)?)
                }
                _ => None,
            };
            valid_entries.push(ValidPathInfo {
                path: info.path.clone(),
                nar_hash: info.nar_hash,
                nar_size: info.nar_size,
                registration_time: 0,
                deriver: info.deriver.clone(),
                references: info.references.clone(),
                ultimate: *ultimate,
                signatures,
                ca,
                provenance: None,
                has_provenance_field: false,
            });
        }

        {
            let _gc_lock = match &self.state_dir {
                Some(sd) => {
                    let layout = StoreLayout::new(
                        self.store_dir.clone(),
                        self.physical_store_dir.clone(),
                        sd.clone(),
                    );
                    Some(
                        layout
                            .lock_shared()
                            .map_err(|e| BuildError::Store(e.to_string()))?,
                    )
                }
                None => None,
            };
            let mut db_guard = self.db_lock.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(writer) = db_guard.as_mut() {
                writer
                    .register_valid_paths(&valid_entries)
                    .map_err(|e| BuildError::Store(e.to_string()))?;
            }
        }
        let mut reg = self.registered.write().unwrap_or_else(|e| e.into_inner());
        for (info, _, _) in entries {
            reg.insert(info.path.clone(), info.clone());
        }
        Ok(())
    }

    /// Compute the complete transitive runtime closure of `roots` across both
    /// locally built/registered paths and read-only backing stores.
    ///
    /// Returns every reachable `StorePath` that exists on disk, mapped to its
    /// resolved host physical path.
    pub fn compute_closure(
        &self,
        roots: impl IntoIterator<Item = StorePath>,
    ) -> BuildResult<BTreeMap<StorePath, PathBuf>> {
        let mut visited: BTreeMap<StorePath, PathBuf> = BTreeMap::new();
        let mut queue: VecDeque<StorePath> = VecDeque::new();
        for root in roots {
            queue.push_back(root);
        }

        // Batch-expand backing store queries whenever we encounter paths not in our local registry.
        while !queue.is_empty() {
            let mut backing_query: Vec<StorePath> = Vec::new();
            while let Some(path) = queue.pop_front() {
                if visited.contains_key(&path) {
                    continue;
                }
                if let Some(phys) = self.resolve_physical_path(&path) {
                    visited.insert(path.clone(), phys);
                } else {
                    // Caller validates required inputs separately; skip unknown paths here.
                    continue;
                }

                // Check locally registered references first.
                let local_refs = self
                    .registered
                    .read()
                    .unwrap_or_else(|e| e.into_inner())
                    .get(&path)
                    .map(|info| info.references.clone());

                if let Some(refs) = local_refs {
                    for r in refs {
                        if !visited.contains_key(&r) {
                            queue.push_back(r);
                        }
                    }
                } else {
                    backing_query.push(path);
                }
            }

            if !backing_query.is_empty() {
                for backing in &self.backing_stores {
                    let Some(reader) = &backing.reader else {
                        continue;
                    };
                    if let Ok(closure) = reader.query_closure(&backing_query) {
                        for (p, info) in closure {
                            if !visited.contains_key(&p) {
                                if let Some(phys) = self.resolve_physical_path(&p) {
                                    visited.insert(p.clone(), phys);
                                }
                            }
                            for r in info.references {
                                if !visited.contains_key(&r) {
                                    queue.push_back(r);
                                }
                            }
                        }
                    }
                }
            }
        }

        Ok(visited)
    }

    fn load_existing_registrations(&mut self) -> BuildResult<()> {
        let db_guard = self.db_lock.lock().unwrap_or_else(|e| e.into_inner());
        let Some(writer) = db_guard.as_ref() else {
            return Ok(());
        };
        let loaded = writer
            .load_all_valid_paths(&self.store_dir)
            .map_err(|e| BuildError::Store(e.to_string()))?;

        let mut reg = self.registered.write().unwrap_or_else(|e| e.into_inner());
        for (path, info) in loaded {
            reg.insert(
                path.clone(),
                BuiltPathInfo {
                    path,
                    nar_hash: info.nar_hash,
                    nar_size: info.nar_size,
                    references: info.references,
                    deriver: info.deriver,
                    ca: info.ca.map(|c| c.to_nix_string()),
                },
            );
        }
        Ok(())
    }
}

/// Shared handle to a `LocalBuildStore`.
pub type SharedBuildStore = Arc<LocalBuildStore>;

/// Recursively remove a directory tree even if it contains read-only
/// subdirectories or files (e.g., canonicalized `0o555` / `0o444` store outputs
/// or builder-created read-only artifacts).
pub fn remove_dir_all_force(path: &Path) -> std::io::Result<()> {
    nix_rs_store::remove_path_force(path)
}

#[cfg(test)]
mod tests {
    use super::*;
    use nix_rs_core::make_text_path;
    use nix_rs_store::NarInfo;

    #[test]
    fn batch_substituted_registration_preserves_internal_and_external_refs_across_reopen() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("store-root");
        let backing_dir = tmp.path().join("backing-store");
        fs::create_dir_all(&backing_dir).unwrap();

        let ext_sp = make_text_path(DEFAULT_STORE_DIR, "host-lib", b"host", &[]).unwrap();
        fs::write(backing_dir.join(ext_sp.base_name()), b"host").unwrap();

        let dep_sp = make_text_path(DEFAULT_STORE_DIR, "sub-dep", b"dep", &[]).unwrap();
        let top_sp = make_text_path(DEFAULT_STORE_DIR, "sub-top", b"top", &[]).unwrap();

        let nar_hash = Hash::parse_nix(
            None,
            "sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        )
        .unwrap();

        let top_ni = NarInfo {
            path: top_sp.clone(),
            nar_hash,
            nar_size: 128,
            references: BTreeSet::from([dep_sp.clone(), ext_sp.clone(), top_sp.clone()]),
            url: "nar/top.nar.zst".into(),
            compression: "zstd".into(),
            file_hash: None,
            file_size: None,
            deriver: None,
            ca: None,
            signature: "test-key:AAAA".into(),
        };
        let dep_ni = NarInfo {
            path: dep_sp.clone(),
            nar_hash,
            nar_size: 64,
            references: BTreeSet::from([ext_sp.clone()]),
            url: "nar/dep.nar.zst".into(),
            compression: "zstd".into(),
            file_hash: None,
            file_size: None,
            deriver: None,
            ca: None,
            signature: "test-key:BBBB".into(),
        };

        // Pass `top` BEFORE `dep` to verify two-pass registration handles reverse order + self-ref.
        {
            let store = LocalBuildStore::open_local_root(&root).unwrap();
            fs::write(store.local_physical_path(&top_sp), b"top").unwrap();
            fs::write(store.local_physical_path(&dep_sp), b"dep").unwrap();
            store
                .register_substituted_from_narinfo(&[top_ni, dep_ni])
                .unwrap();
            assert!(store.is_valid_path(&top_sp));
            assert!(store.is_valid_path(&dep_sp));
        }

        // Reopen from SQLite DB in a fresh LocalBuildStore with the read-only backing store.
        let reopened = LocalBuildStore::open_local_root(&root)
            .unwrap()
            .with_backing_store(&backing_dir, None);
        assert!(reopened.is_valid_path(&top_sp));
        let info = reopened.query_built_info(&top_sp).unwrap();
        assert!(info.references.contains(&dep_sp));
        assert!(info.references.contains(&ext_sp));
        assert!(info.references.contains(&top_sp));

        let closure = reopened.compute_closure([top_sp.clone()]).unwrap();
        assert!(closure.contains_key(&top_sp));
        assert!(closure.contains_key(&dep_sp));
        assert!(closure.contains_key(&ext_sp));
    }
}

//! Local build store: physical output storage, host backing-store resolution,
//! transitive closure lookup, and Nix-compatible SQLite registration backed by
//! `nix_rs_store::{StoreLayout, StoreDbWriter}`.

use crate::error::{BuildError, BuildResult};
use nix_rs_core::{derivation::Derivation, StorePath, DEFAULT_STORE_DIR};
use nix_rs_store::{LocalStoreReader, StoreConfig, StoreDbWriter, StoreLayout};
use std::collections::{BTreeMap, VecDeque};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, RwLock};

pub use nix_rs_store::{remove_path_force as remove_dir_all_force, ValidPathInfo as BuiltPathInfo};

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
    layout: StoreLayout,
    persistent: bool,
    db_lock: Mutex<Option<StoreDbWriter>>,
    backing_stores: Vec<BackingStore>,
    // Only the sandbox and explicitly impure build input closures may
    // consult this reader. Output validity, drv and program lookup cannot.
    host_inputs: Option<(BackingStore, bool)>,
    in_memory_drvs: RwLock<BTreeMap<StorePath, Arc<Derivation>>>,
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
            layout,
            persistent: true,
            db_lock: Mutex::new(Some(writer)),
            backing_stores: Vec::new(),
            host_inputs: None,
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
            layout: StoreLayout::new(store_dir, physical_store_dir, PathBuf::new()),
            persistent: false,
            db_lock: Mutex::new(None),
            backing_stores: Vec::new(),
            host_inputs: None,
            in_memory_drvs: RwLock::new(BTreeMap::new()),
            registered: RwLock::new(BTreeMap::new()),
        })
    }

    /// Attach the host Nix store (`/nix/store` + read-only `/nix/var/nix/db/db.sqlite`
    /// if available) as a read-only backing store for input path resolution and
    /// transitive runtime closure expansion.
    pub fn with_host_backing_store(mut self) -> BuildResult<Self> {
        if let Some(host) = self.host_backing()? {
            self.backing_stores.push(host);
        }
        Ok(self)
    }

    fn host_backing(&self) -> BuildResult<Option<BackingStore>> {
        let host_store_dir = PathBuf::from(&self.layout.store_dir);
        if host_store_dir.is_dir() && host_store_dir != self.layout.physical_store_dir {
            let config = StoreConfig::from_env();
            let reader = if config
                .db_path
                .try_exists()
                .map_err(|e| BuildError::io("checking host database", e))?
            {
                Some(LocalStoreReader::open(config).map_err(|e| BuildError::Store(e.to_string()))?)
            } else {
                None
            };
            return Ok(Some(BackingStore {
                physical_store_dir: host_store_dir,
                reader,
            }));
        }
        Ok(None)
    }

    /// Allow read-only host tools for sandbox mappings such as NixOS
    /// /bin/sh and optionally declared impure inputs, never output reuse.
    pub fn with_host_build_inputs(mut self, impure: bool) -> BuildResult<Self> {
        self.host_inputs = self.host_backing()?.map(|host| (host, impure));
        Ok(self)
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
        &self.layout.store_dir
    }

    pub fn physical_store_dir(&self) -> &Path {
        &self.layout.physical_store_dir
    }

    pub fn state_dir(&self) -> Option<&Path> {
        self.persistent.then_some(self.layout.state_dir.as_path())
    }

    /// Map a logical `StorePath` to its destination path inside this store's physical directory.
    pub fn local_physical_path(&self, path: &StorePath) -> PathBuf {
        self.layout.physical_path(path)
    }

    /// Resolve a `StorePath` to an existing physical path on disk, checking the
    /// writable local store first, then any attached read-only backing stores.
    pub fn resolve_physical_path(&self, path: &StorePath) -> Option<PathBuf> {
        self.try_resolve_physical_path(path).ok().flatten()
    }

    fn try_resolve_physical_path(&self, path: &StorePath) -> BuildResult<Option<PathBuf>> {
        let local = self.local_physical_path(path);
        if present(&local)? {
            return Ok(Some(local));
        }
        for backing in &self.backing_stores {
            let candidate = backing.physical_store_dir.join(path.base_name());
            if present(&candidate)? {
                return Ok(Some(candidate));
            }
        }
        Ok(None)
    }

    /// Insert an in-memory derivation so it can be scheduled without writing a `.drv`
    /// file to disk first.
    pub fn insert_derivation(&self, path: StorePath, drv: Derivation) {
        let mut drvs = self
            .in_memory_drvs
            .write()
            .unwrap_or_else(|e| e.into_inner());
        assert!(
            drvs.len() < crate::limits::DAG_NODES || drvs.contains_key(&path),
            "derivation registry full"
        );
        drvs.insert(path, Arc::new(drv));
    }

    /// Write a derivation ATerm into the local physical store and register it in memory.
    pub fn write_derivation(&self, path: &StorePath, drv: &Derivation) -> BuildResult<PathBuf> {
        let dest = self.local_physical_path(path);
        if !present(&dest)? {
            // Concurrent evaluations can publish the same .drv. Never expose
            // a partially written file or overwrite another publisher's result.
            let publish = || -> std::io::Result<()> {
                use std::io::Write;
                let mut tmp = tempfile::NamedTempFile::new_in(&self.layout.physical_store_dir)?;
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
        // The on-disk derivation remains authoritative if the cache is full.
        let mut drvs = self
            .in_memory_drvs
            .write()
            .unwrap_or_else(|e| e.into_inner());
        if drvs.len() < crate::limits::DAG_NODES || drvs.contains_key(path) {
            drvs.insert(path.clone(), Arc::new(drv.clone()));
        }
        Ok(dest)
    }

    /// Load a derivation by its store path (in-memory cache -> local store -> backing stores).
    pub fn load_derivation(&self, path: &StorePath) -> BuildResult<Derivation> {
        self.load_shared_derivation(path).map(|drv| (*drv).clone())
    }

    pub fn load_shared_derivation(&self, path: &StorePath) -> BuildResult<Arc<Derivation>> {
        if let Some(drv) = self
            .in_memory_drvs
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(path)
            .cloned()
        {
            return Ok(drv);
        }
        let phys =
            self.try_resolve_physical_path(path)?
                .ok_or_else(|| BuildError::DerivationLoad {
                    path: path.clone(),
                    reason: "derivation file not found in local or backing stores".into(),
                })?;
        let bytes = fs::read(&phys).map_err(|e| BuildError::DerivationLoad {
            path: path.clone(),
            reason: e.to_string(),
        })?;
        let drv = Derivation::parse_in(&self.layout.store_dir, &bytes).map_err(|reason| {
            BuildError::DerivationLoad {
                path: path.clone(),
                reason,
            }
        })?;
        let mut cache = self
            .in_memory_drvs
            .write()
            .unwrap_or_else(|e| e.into_inner());
        if cache.len() >= crate::limits::DAG_NODES {
            return Ok(cache.get(path).cloned().unwrap_or_else(|| Arc::new(drv)));
        }
        Ok(cache
            .entry(path.clone())
            .or_insert_with(|| Arc::new(drv))
            .clone())
    }

    /// Check whether a store path is already valid and present on disk.
    pub fn is_valid_path(&self, path: &StorePath) -> BuildResult<bool> {
        if (!self.persistent
            || self
                .registered
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .contains_key(path))
            && present(&self.local_physical_path(path))?
        {
            return Ok(true);
        }
        for backing in &self.backing_stores {
            if present(&backing.physical_store_dir.join(path.base_name()))? {
                if let Some(reader) = &backing.reader {
                    if !reader
                        .is_valid_path(path)
                        .map_err(|e| BuildError::Store(e.to_string()))?
                    {
                        continue;
                    }
                }
                return Ok(true);
            }
        }
        Ok(false)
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
        self.register_outputs(&[info])
    }

    pub fn register_outputs(&self, infos: &[BuiltPathInfo]) -> BuildResult<()> {
        if infos.is_empty() {
            return Ok(());
        }
        let _gc = self
            .persistent
            .then(|| self.layout.lock_shared())
            .transpose()
            .map_err(|e| BuildError::Store(e.to_string()))?;
        let mut db = self.db_lock.lock().unwrap_or_else(|e| e.into_inner());
        let mut reg = self.registered.write().unwrap_or_else(|e| e.into_inner());
        if infos.len() > crate::limits::TREE_ITEMS - reg.len()
            && infos
                .iter()
                .filter(|info| !reg.contains_key(&info.path))
                .count()
                > crate::limits::TREE_ITEMS - reg.len()
        {
            return Err(BuildError::Store("output registry full".into()).into());
        }
        if let Some(writer) = db.as_mut() {
            writer
                .register_valid_paths(infos)
                .map_err(|e| BuildError::Store(e.to_string()))?;
        }
        for info in infos {
            reg.insert(info.path.clone(), info.clone());
        }
        Ok(())
    }

    pub fn register_substituted_from_narinfo(
        &self,
        narinfos: &[nix_rs_store::NarInfo],
    ) -> BuildResult<()> {
        self.register_outputs(&narinfos.iter().map(BuiltPathInfo::from).collect::<Vec<_>>())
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
        self.closure_for(None, roots)
    }

    pub(crate) fn closure_for(
        &self,
        drv: Option<&StorePath>,
        roots: impl IntoIterator<Item = StorePath>,
    ) -> BuildResult<BTreeMap<StorePath, PathBuf>> {
        let host = self
            .host_inputs
            .as_ref()
            .filter(|(_, impure)| drv.is_none() || *impure)
            .map(|(store, _)| store);
        let resolve = |path: &StorePath| {
            if let Some(local) = self.try_resolve_physical_path(path)? {
                return Ok(local);
            }
            if let Some(store) = host {
                let candidate = store.physical_store_dir.join(path.base_name());
                if present(&candidate)? {
                    return Ok(candidate);
                }
            }
            Err(Box::new(match drv {
                Some(drv_path) => BuildError::MissingInput {
                    drv_path: drv_path.clone(),
                    input: path.clone(),
                },
                None => BuildError::Store(format!("missing closure path '{path}'")),
            }))
        };
        let mut visited: BTreeMap<StorePath, PathBuf> = BTreeMap::new();
        let mut queue: VecDeque<StorePath> = VecDeque::new();
        let mut remaining = crate::limits::DAG_EDGES;
        let mut enqueue = |queue: &mut VecDeque<StorePath>, path| -> BuildResult<()> {
            remaining = remaining
                .checked_sub(1)
                .ok_or_else(|| BuildError::Store("build closure work limit exceeded".into()))?;
            queue.push_back(path);
            Ok(())
        };
        for root in roots {
            enqueue(&mut queue, root)?;
        }

        // Batch-expand backing store queries whenever we encounter paths not in our local registry.
        while !queue.is_empty() {
            let mut backing_query: Vec<StorePath> = Vec::new();
            while let Some(path) = queue.pop_front() {
                if visited.contains_key(&path) {
                    continue;
                }
                visited.insert(path.clone(), resolve(&path)?);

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
                            enqueue(&mut queue, r)?;
                        }
                    }
                } else {
                    backing_query.push(path);
                }
            }

            if !backing_query.is_empty() {
                for backing in self.backing_stores.iter().chain(host) {
                    let Some(reader) = &backing.reader else {
                        continue;
                    };
                    let closure = reader
                        .query_closure(&backing_query)
                        .map_err(|e| BuildError::Store(e.to_string()))?;
                    for (p, info) in closure {
                        if !visited.contains_key(&p) {
                            if visited.len() >= crate::limits::DAG_EDGES {
                                return Err(BuildError::Store(
                                    "build closure path limit exceeded".into(),
                                )
                                .into());
                            }
                            visited.insert(p.clone(), resolve(&p)?);
                        }
                        for r in info.references {
                            if !visited.contains_key(&r) {
                                enqueue(&mut queue, r)?;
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
            .load_all_valid_paths(&self.layout.store_dir)
            .map_err(|e| BuildError::Store(e.to_string()))?;

        if loaded.len() > crate::limits::TREE_ITEMS {
            return Err(BuildError::Store("output registry full".into()).into());
        }
        *self.registered.get_mut().unwrap_or_else(|e| e.into_inner()) = loaded;
        Ok(())
    }
}

/// Shared handle to a `LocalBuildStore`.
pub type SharedBuildStore = Arc<LocalBuildStore>;

fn present(path: &Path) -> BuildResult<bool> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(Box::new(BuildError::io(
            format!("checking {}", path.display()),
            e,
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nix_rs_core::{make_text_path, Hash};
    use nix_rs_store::NarInfo;
    use std::collections::BTreeSet;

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
            assert!(store.is_valid_path(&top_sp).unwrap());
            assert!(store.is_valid_path(&dep_sp).unwrap());
        }

        // Reopen from SQLite DB in a fresh LocalBuildStore with the read-only backing store.
        let reopened = LocalBuildStore::open_local_root(&root)
            .unwrap()
            .with_backing_store(&backing_dir, None);
        assert!(reopened.is_valid_path(&top_sp).unwrap());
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

//! Local build store: physical output storage, host backing-store resolution,
//! transitive closure lookup, and Nix-compatible SQLite registration.

use crate::error::{BuildError, BuildResult};
use nix_rs_core::{derivation::Derivation, Hash, StorePath, DEFAULT_STORE_DIR};
use nix_rs_store::{LocalStoreReader, StoreConfig};
use rusqlite::{params, Connection, OptionalExtension};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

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
///   when `state_dir` is configured.
/// - Resolving inputs and transitive closures across newly built paths, local store paths,
///   in-memory derivations, and read-only backing stores (such as the host NixOS `/nix/store`).
pub struct LocalBuildStore {
    store_dir: String,
    physical_store_dir: PathBuf,
    state_dir: Option<PathBuf>,
    db_lock: Mutex<Option<Connection>>,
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
        let store_dir = store_dir.into();
        let rel_store = store_dir.trim_start_matches('/');
        let root = root.as_ref();
        let physical_store_dir = root.join(rel_store);
        let state_dir = root.join("nix/var/nix");

        fs::create_dir_all(&physical_store_dir).map_err(|e| {
            BuildError::io(
                format!(
                    "failed to create local store directory '{}'",
                    physical_store_dir.display()
                ),
                e,
            )
        })?;
        fs::create_dir_all(state_dir.join("db")).map_err(|e| {
            BuildError::io(
                format!(
                    "failed to create state db directory '{}'",
                    state_dir.display()
                ),
                e,
            )
        })?;

        let db_path = state_dir.join("db/db.sqlite");
        let conn = open_or_init_db(&db_path)?;

        let mut store = Self {
            store_dir,
            physical_store_dir,
            state_dir: Some(state_dir),
            db_lock: Mutex::new(Some(conn)),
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
            let bytes = drv.serialize();
            let tmp = self
                .physical_store_dir
                .join(format!(".nix-rs-drv-{}-{}.tmp", std::process::id(), path.hash_part()));
            fs::write(&tmp, &bytes)
                .map_err(|e| BuildError::io(format!("writing '{}'", tmp.display()), e))?;
            let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o444));
            if let Err(e) = fs::rename(&tmp, &dest) {
                let _ = fs::remove_file(&tmp);
                if fs::symlink_metadata(&dest).is_err() {
                    return Err(BuildError::io(format!("publishing '{}'", dest.display()), e));
                }
            }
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
        {
            let mut db_guard = self.db_lock.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(conn) = db_guard.as_mut() {
                register_in_sqlite(conn, &info)?;
            }
        }
        self.registered
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .insert(info.path.clone(), info);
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
        let Some(conn) = db_guard.as_ref() else {
            return Ok(());
        };
        let mut stmt = conn
            .prepare("SELECT id, path, hash, deriver, narSize, ca FROM ValidPaths")
            .map_err(|e| BuildError::Store(format!("querying ValidPaths: {e}")))?;
        let mut by_id: BTreeMap<i64, BuiltPathInfo> = BTreeMap::new();
        let rows = stmt
            .query_map([], |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, Option<String>>(3)?,
                    row.get::<_, Option<i64>>(4)?,
                    row.get::<_, Option<String>>(5)?,
                ))
            })
            .map_err(|e| BuildError::Store(format!("reading ValidPaths: {e}")))?;

        for row in rows {
            let (id, path_str, hash_str, deriver_str, nar_size, ca) =
                row.map_err(|e| BuildError::Store(e.to_string()))?;
            let path = StorePath::parse_in(&self.store_dir, &path_str)
                .map_err(|e| BuildError::Store(e.to_string()))?;
            let nar_hash =
                Hash::parse_nix(None, &hash_str).map_err(BuildError::Store)?;
            let deriver = match deriver_str {
                Some(d) if !d.is_empty() => Some(
                    StorePath::parse_in(&self.store_dir, &d)
                        .map_err(|e| BuildError::Store(e.to_string()))?,
                ),
                _ => None,
            };
            by_id.insert(
                id,
                BuiltPathInfo {
                    path,
                    nar_hash,
                    nar_size: nar_size.unwrap_or(0).max(0) as u64,
                    references: BTreeSet::new(),
                    deriver,
                    ca,
                },
            );
        }
        drop(stmt);

        let id_to_path: BTreeMap<i64, StorePath> = by_id
            .iter()
            .map(|(&id, info)| (id, info.path.clone()))
            .collect();
        let mut ref_stmt = conn
            .prepare("SELECT referrer, reference FROM Refs")
            .map_err(|e| BuildError::Store(format!("querying Refs: {e}")))?;
        let ref_rows = ref_stmt
            .query_map([], |row| Ok((row.get::<_, i64>(0)?, row.get::<_, i64>(1)?)))
            .map_err(|e| BuildError::Store(e.to_string()))?;
        for row in ref_rows {
            let (referrer, reference) = row.map_err(|e| BuildError::Store(e.to_string()))?;
            if let Some(ref_path) = id_to_path.get(&reference) {
                if let Some(info) = by_id.get_mut(&referrer) {
                    info.references.insert(ref_path.clone());
                }
            }
        }
        drop(ref_stmt);

        let mut reg = self.registered.write().unwrap_or_else(|e| e.into_inner());
        for info in by_id.into_values() {
            reg.insert(info.path.clone(), info);
        }
        Ok(())
    }
}

/// Shared handle to a `LocalBuildStore`.
pub type SharedBuildStore = Arc<LocalBuildStore>;

fn open_or_init_db(db_path: &Path) -> BuildResult<Connection> {
    let conn = Connection::open(db_path)
        .map_err(|e| BuildError::Store(format!("opening '{}': {e}", db_path.display())))?;
    conn.busy_timeout(Duration::from_secs(5))
        .map_err(|e| BuildError::Store(format!("setting busy_timeout: {e}")))?;
    conn.execute_batch(
        "PRAGMA journal_mode = WAL;
         PRAGMA synchronous = NORMAL;
         PRAGMA foreign_keys = ON;
         CREATE TABLE IF NOT EXISTS ValidPaths (
             id               integer primary key autoincrement not null,
             path             text unique not null,
             hash             text not null,
             registrationTime integer not null,
             deriver          text,
             narSize          integer,
             ultimate         integer,
             sigs             text,
             ca               text
         );
         CREATE TABLE IF NOT EXISTS Refs (
             referrer  integer not null,
             reference integer not null,
             primary key (referrer, reference),
             foreign key (referrer) references ValidPaths(id) on delete cascade,
             foreign key (reference) references ValidPaths(id) on delete restrict
         );
         CREATE INDEX IF NOT EXISTS IndexReferrer on Refs(referrer);
         CREATE INDEX IF NOT EXISTS IndexReference on Refs(reference);",
    )
    .map_err(|e| BuildError::Store(format!("initializing Nix SQLite schema: {e}")))?;
    Ok(conn)
}

fn register_in_sqlite(conn: &mut Connection, info: &BuiltPathInfo) -> BuildResult<()> {
    let tx = conn
        .transaction()
        .map_err(|e| BuildError::Store(format!("starting registration tx: {e}")))?;
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64;
    let hash_field = format!("{}:{}", info.nar_hash.algorithm(), info.nar_hash.to_hex());
    let deriver_field = info.deriver.as_ref().map(|d| d.as_str().to_owned());

    tx.execute(
        "INSERT OR REPLACE INTO ValidPaths
            (id, path, hash, registrationTime, deriver, narSize, ultimate, sigs, ca)
         VALUES (
            (SELECT id FROM ValidPaths WHERE path = ?1),
            ?1, ?2, ?3, ?4, ?5, 1, NULL, ?6
         )",
        params![
            info.path.as_str(),
            hash_field,
            now,
            deriver_field,
            info.nar_size as i64,
            info.ca.as_deref(),
        ],
    )
    .map_err(|e| BuildError::Store(format!("inserting ValidPaths '{}': {e}", info.path)))?;

    let referrer_id: i64 = tx
        .query_row(
            "SELECT id FROM ValidPaths WHERE path = ?1",
            [info.path.as_str()],
            |r| r.get(0),
        )
        .map_err(|e| BuildError::Store(format!("fetching ValidPaths id: {e}")))?;

    tx.execute("DELETE FROM Refs WHERE referrer = ?1", [referrer_id])
        .map_err(|e| BuildError::Store(format!("clearing old Refs: {e}")))?;

    for ref_path in &info.references {
        let ref_id: Option<i64> = tx
            .query_row(
                "SELECT id FROM ValidPaths WHERE path = ?1",
                [ref_path.as_str()],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| BuildError::Store(format!("looking up reference '{ref_path}': {e}")))?;
        if let Some(ref_id) = ref_id {
            tx.execute(
                "INSERT OR IGNORE INTO Refs (referrer, reference) VALUES (?1, ?2)",
                params![referrer_id, ref_id],
            )
            .map_err(|e| BuildError::Store(format!("inserting Ref: {e}")))?;
        }
    }

    tx.commit()
        .map_err(|e| BuildError::Store(format!("committing registration tx: {e}")))?;
    Ok(())
}

/// Recursively remove a directory tree even if it contains read-only
/// subdirectories or files (e.g., canonicalized `0o555` / `0o444` store outputs
/// or builder-created read-only artifacts).
pub fn remove_dir_all_force(path: &Path) -> std::io::Result<()> {
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e),
    };
    if !meta.file_type().is_dir() {
        if !meta.file_type().is_symlink() {
            let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
        }
        return fs::remove_file(path);
    }

    make_tree_writable(path);
    fs::remove_dir_all(path)
}

fn make_tree_writable(root: &Path) {
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let _ = fs::set_permissions(&dir, fs::Permissions::from_mode(0o700));
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let p = entry.path();
            let Ok(ft) = entry.file_type() else {
                continue;
            };
            if ft.is_dir() {
                stack.push(p);
            } else if !ft.is_symlink() {
                let _ = fs::set_permissions(&p, fs::Permissions::from_mode(0o600));
            }
        }
    }
}

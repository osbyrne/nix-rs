//! Unified local Nix store filesystem layout (`StoreLayout`), advisory GC
//! locking (`StoreLock` over `<state_dir>/gc.lock`), and transactional SQLite
//! store writer (`StoreDbWriter`) shared by `nix-rs-store` and `nix-rs-build`.

use rustc_hash::FxHashMap;
use crate::db::{LocalStoreReader, StoreConfig, StoreError, StoreResult, DEFAULT_STATE_DIR};
use crate::path_info::{ContentAddress, ValidPathInfo};
use nix_rs_core::{Hash, StorePath, DEFAULT_STORE_DIR};
use rusqlite::{params, Connection, OptionalExtension, TransactionBehavior};
use rustix::fs::{flock, FlockOperation};
use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fs::{self, File, OpenOptions};
use std::io;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Unified description of a local Nix store's logical prefix, physical object
/// directory, and state directory (`db/db.sqlite`, `gc.lock`, `gcroots/`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StoreLayout {
    /// Logical Nix store prefix (typically `/nix/store`).
    pub store_dir: String,
    /// Physical filesystem directory holding store objects.
    pub physical_store_dir: PathBuf,
    /// State directory holding `db/db.sqlite`, `gc.lock`, `gcroots/`, etc.
    pub state_dir: PathBuf,
}

impl Default for StoreLayout {
    fn default() -> Self {
        Self::from_env()
    }
}

impl StoreLayout {
    /// Build a layout from `NIX_STORE_DIR` and `NIX_STATE_DIR` (falling back
    /// to `/nix/store` and `/nix/var/nix`).
    pub fn from_env() -> Self {
        let store_dir = env::var("NIX_STORE_DIR")
            .ok()
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| DEFAULT_STORE_DIR.to_owned());
        let state_dir = env::var_os("NIX_STATE_DIR")
            .filter(|s| !s.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(DEFAULT_STATE_DIR));
        let physical_store_dir = PathBuf::from(&store_dir);
        Self {
            store_dir,
            physical_store_dir,
            state_dir,
        }
    }

    /// Build a layout for a local chroot store rooted at `root`.
    pub fn with_root(root: &Path, store_dir: Option<String>) -> Self {
        let store_dir = store_dir
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| DEFAULT_STORE_DIR.to_owned());
        let rel = store_dir.trim_start_matches('/');
        Self {
            physical_store_dir: root.join(rel),
            state_dir: root.join("nix/var/nix"),
            store_dir,
        }
    }

    /// Construct a layout from explicit paths.
    pub fn new(
        store_dir: impl Into<String>,
        physical_store_dir: impl Into<PathBuf>,
        state_dir: impl Into<PathBuf>,
    ) -> Self {
        Self {
            store_dir: store_dir.into(),
            physical_store_dir: physical_store_dir.into(),
            state_dir: state_dir.into(),
        }
    }

    /// Path to the store SQLite database (`<state_dir>/db/db.sqlite`).
    pub fn db_path(&self) -> PathBuf {
        self.state_dir.join("db").join("db.sqlite")
    }

    /// Path to the advisory GC lock file (`<state_dir>/gc.lock`).
    pub fn gc_lock_path(&self) -> PathBuf {
        self.state_dir.join("gc.lock")
    }

    /// Path to the crash-safe GC trash directory (`<physical_store_dir>/.trash`).
    pub fn trash_dir(&self) -> PathBuf {
        self.physical_store_dir.join(".trash")
    }

    /// Map a logical `StorePath` to its physical location on disk.
    pub fn physical_path(&self, path: &StorePath) -> PathBuf {
        self.physical_store_dir.join(path.base_name())
    }

    /// Convert to a [`StoreConfig`] for opening [`LocalStoreReader`].
    pub fn store_config(&self) -> StoreConfig {
        StoreConfig::new(self.store_dir.clone(), self.db_path())
    }

    /// Acquire a shared (`LOCK_SH`) advisory lock on `<state_dir>/gc.lock`.
    /// Multiple readers/copiers/realizers/importers may hold this simultaneously
    /// while blocking concurrent garbage collection.
    pub fn lock_shared(&self) -> StoreResult<StoreLock> {
        StoreLock::acquire(&self.gc_lock_path(), LockMode::Shared)
    }

    /// Acquire an exclusive (`LOCK_EX`) advisory lock on `<state_dir>/gc.lock`.
    /// Used by garbage collection to prevent concurrent writers from adding or
    /// referencing paths while dead objects are swept.
    pub fn lock_exclusive(&self) -> StoreResult<StoreLock> {
        StoreLock::acquire(&self.gc_lock_path(), LockMode::Exclusive)
    }

    /// Open a read-only [`LocalStoreReader`] targeting this store's SQLite DB.
    pub fn open_reader(&self) -> StoreResult<LocalStoreReader> {
        LocalStoreReader::open(self.store_config())
    }

    /// Open (or initialize) a transactional [`StoreDbWriter`] for this store.
    pub fn open_writer(&self) -> StoreResult<StoreDbWriter> {
        StoreDbWriter::open(&self.db_path())
    }
}

/// Lock acquisition mode for [`StoreLock`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LockMode {
    Shared,
    Exclusive,
}

/// RAII advisory `flock(2)` guard over `<state_dir>/gc.lock`.
#[must_use]
pub struct StoreLock {
    _file: File,
}

impl StoreLock {
    /// Acquire a shared or exclusive `flock` on `lock_path`, creating parent
    /// directories and the lock file as needed.
    pub fn acquire(lock_path: &Path, mode: LockMode) -> StoreResult<Self> {
        if let Some(parent) = lock_path.parent() {
            fs::create_dir_all(parent)?;
        }
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(lock_path)
            .or_else(|err| {
                // Allow shared locks on read-only state dirs if the lock file already exists.
                if mode == LockMode::Shared && err.kind() == io::ErrorKind::PermissionDenied {
                    File::open(lock_path)
                } else {
                    Err(err)
                }
            })?;
        let op = match mode {
            LockMode::Shared => FlockOperation::LockShared,
            LockMode::Exclusive => FlockOperation::LockExclusive,
        };
        loop {
            match flock(&file, op) {
                Ok(()) => break,
                Err(rustix::io::Errno::INTR) => continue,
                Err(e) => return Err(StoreError::Io(io::Error::from(e))),
            }
        }
        Ok(Self { _file: file })
    }
}

/// Transactional SQLite writer for Nix store metadata (`ValidPaths`, `Refs`,
/// and `ExternalRefs`), shared across `copy`, `realize`, `ssh_serve`, `daemon`,
/// and `nix-rs-build`.
pub struct StoreDbWriter {
    conn: Connection,
    has_external_refs: bool,
}

impl StoreDbWriter {
    /// Open or create a Nix-compatible SQLite store database at `db_path`,
    /// initializing the schema (`ValidPaths`, `Refs`, `ExternalRefs`) if absent.
    pub fn open(db_path: &Path) -> StoreResult<Self> {
        if let Some(parent) = db_path.parent() {
            fs::create_dir_all(parent)?;
        }
        let conn = Connection::open(db_path)?;
        conn.busy_timeout(Duration::from_secs(5))?;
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
             CREATE INDEX IF NOT EXISTS IndexReference on Refs(reference);
             CREATE TABLE IF NOT EXISTS ExternalRefs (
                 referrer       integer not null,
                 reference_path text not null,
                 primary key (referrer, reference_path),
                 foreign key (referrer) references ValidPaths(id) on delete cascade
             );",
        )?;
        Ok(Self {
            conn,
            has_external_refs: true,
        })
    }

    /// Open an existing SQLite store database read-write without creating tables.
    pub fn open_existing(db_path: &Path) -> StoreResult<Self> {
        let conn = Connection::open(db_path)?;
        conn.busy_timeout(Duration::from_secs(5))?;
        conn.execute_batch("PRAGMA foreign_keys = ON;")?;
        let has_external_refs = detect_external_refs_table(&conn)?;
        Ok(Self {
            conn,
            has_external_refs,
        })
    }

    #[inline]
    pub fn connection(&self) -> &Connection {
        &self.conn
    }

    #[inline]
    pub fn connection_mut(&mut self) -> &mut Connection {
        &mut self.conn
    }

    #[inline]
    pub fn has_external_refs(&self) -> bool {
        self.has_external_refs
    }

    /// Register a batch of [`ValidPathInfo`] records atomically inside an
    /// `IMMEDIATE` SQLite transaction.
    ///
    /// Guarantees:
    /// - Uses `TransactionBehavior::Immediate` to prevent deferred read->write
    ///   lock-upgrade deadlocks.
    /// - Preserves `ultimate` flags across re-registrations even when existing
    ///   rows store `NULL` (`MAX(COALESCE(ValidPaths.ultimate, 0), excluded.ultimate)`).
    /// - Merges signature sets (set union) instead of overwriting existing `sigs`.
    /// - Resolves forward references and self-references in two passes using
    ///   `prepare_cached`, `RETURNING id`, an in-batch `path -> id` map, and a
    ///   hoisted `ExternalRefs` check.
    pub fn register_valid_paths(&mut self, entries: &[ValidPathInfo]) -> StoreResult<()> {
        if entries.is_empty() {
            return Ok(());
        }
        let has_ext = self.has_external_refs;
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs() as i64;

        let mut ids: Vec<i64> = Vec::with_capacity(entries.len());
        let mut path_to_id: FxHashMap<String, i64> =
            FxHashMap::with_capacity_and_hasher(entries.len(), Default::default());

        // Pass 1: upsert ValidPaths rows with merged signatures and collect IDs via RETURNING id.
        {
            let mut sel_sigs_stmt =
                tx.prepare("SELECT sigs FROM ValidPaths WHERE path = ?1")?;
            let mut upsert_stmt = tx.prepare(
                "INSERT INTO ValidPaths
                    (path, hash, registrationTime, deriver, narSize, ultimate, sigs, ca)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
                 ON CONFLICT(path) DO UPDATE SET
                    hash = excluded.hash,
                    registrationTime = excluded.registrationTime,
                    deriver = COALESCE(excluded.deriver, ValidPaths.deriver),
                    narSize = excluded.narSize,
                    ultimate = MAX(COALESCE(ValidPaths.ultimate, 0), excluded.ultimate),
                    sigs = excluded.sigs,
                    ca = COALESCE(excluded.ca, ValidPaths.ca)
                 RETURNING id",
            )?;

            for info in entries {
                let hash_field = format!("{}:{}", info.nar_hash.algorithm(), info.nar_hash.to_hex());
                let deriver_field = info.deriver.as_ref().map(StorePath::as_str);
                let reg_time = if info.registration_time > 0 {
                    info.registration_time
                } else {
                    now
                };

                // Merge existing signatures with incoming signatures so re-registrations
                // never clobber previously verified signatures.
                let existing_sigs: Option<String> = sel_sigs_stmt
                    .query_row([info.path.as_str()], |r| r.get::<_, Option<String>>(0))
                    .optional()?
                    .flatten();
                let merged_sigs = merge_signatures(existing_sigs.as_deref(), &info.signatures);

                let ca_field = info.ca.map(|c| c.to_nix_string());
                let ultimate_int: i64 = i64::from(info.ultimate);

                let id: i64 = upsert_stmt.query_row(
                    params![
                        info.path.as_str(),
                        hash_field,
                        reg_time,
                        deriver_field,
                        info.nar_size as i64,
                        ultimate_int,
                        merged_sigs.as_deref(),
                        ca_field.as_deref(),
                    ],
                    |r| r.get(0),
                )?;
                ids.push(id);
                path_to_id.insert(info.path.as_str().to_owned(), id);
            }
        }

        // Pass 2: replace outgoing Refs / ExternalRefs using the in-batch ID map
        // and hoisted prepared SQL statements.
        {
            let mut del_refs_stmt = tx.prepare("DELETE FROM Refs WHERE referrer = ?1")?;
            let mut del_ext_stmt = if has_ext {
                Some(tx.prepare("DELETE FROM ExternalRefs WHERE referrer = ?1")?)
            } else {
                None
            };
            let mut lookup_id_stmt = tx.prepare("SELECT id FROM ValidPaths WHERE path = ?1")?;
            let mut ins_ref_stmt = tx.prepare(
                "INSERT OR IGNORE INTO Refs (referrer, reference) VALUES (?1, ?2)",
            )?;
            let mut ins_ext_stmt = if has_ext {
                Some(tx.prepare(
                    "INSERT OR IGNORE INTO ExternalRefs (referrer, reference_path) VALUES (?1, ?2)",
                )?)
            } else {
                None
            };

            for (info, referrer_id) in entries.iter().zip(ids) {
                del_refs_stmt.execute([referrer_id])?;
                if let Some(stmt) = del_ext_stmt.as_mut() {
                    stmt.execute([referrer_id])?;
                }
                for ref_path in &info.references {
                    let ref_str = ref_path.as_str();
                    let ref_id = if let Some(&cached) = path_to_id.get(ref_str) {
                        Some(cached)
                    } else {
                        let found: Option<i64> = lookup_id_stmt
                            .query_row([ref_str], |r| r.get(0))
                            .optional()?;
                        if let Some(id) = found {
                            path_to_id.insert(ref_str.to_owned(), id);
                        }
                        found
                    };
                    if let Some(ref_id) = ref_id {
                        ins_ref_stmt.execute(params![referrer_id, ref_id])?;
                    } else if let Some(stmt) = ins_ext_stmt.as_mut() {
                        stmt.execute(params![referrer_id, ref_str])?;
                    }
                }
            }
        }

        tx.commit()?;
        Ok(())
    }

    /// Load all registered [`ValidPathInfo`] records from this database,
    /// including both local `Refs` and backing-store `ExternalRefs` (when present).
    pub fn load_all_valid_paths(
        &self,
        store_dir: &str,
    ) -> StoreResult<BTreeMap<StorePath, ValidPathInfo>> {
        let mut by_id: FxHashMap<i64, ValidPathInfo> = FxHashMap::default();
        {
            let mut stmt = self.conn.prepare(
                "SELECT id, path, hash, registrationTime, deriver, narSize, ultimate, sigs, ca \
                 FROM ValidPaths",
            )?;
            let mut rows = stmt.query([])?;
            while let Some(row) = rows.next()? {
                let id: i64 = row.get(0)?;
                let path_str: String = row.get(1)?;
                let path = StorePath::parse_in(store_dir, &path_str)?;
                let hash_str: String = row.get(2)?;
                let nar_hash =
                    Hash::parse_nix(None, &hash_str).map_err(StoreError::InvalidData)?;
                let registration_time: i64 = row.get::<_, Option<i64>>(3)?.unwrap_or(0);
                let deriver_raw: Option<String> = row.get(4)?;
                let deriver = match deriver_raw.as_deref() {
                    Some(s) if !s.is_empty() => Some(StorePath::parse_in(store_dir, s)?),
                    _ => None,
                };
                let nar_size: u64 = row.get::<_, Option<i64>>(5)?.unwrap_or(0).max(0) as u64;
                let ultimate: bool = row.get::<_, Option<i64>>(6)?.unwrap_or(0) != 0;
                let sigs_raw: Option<String> = row.get(7)?;
                let signatures: BTreeSet<String> = sigs_raw
                    .as_deref()
                    .map(|s| s.split_whitespace().map(str::to_owned).collect())
                    .unwrap_or_default();
                let ca_raw: Option<String> = row.get(8)?;
                let ca = match ca_raw.as_deref() {
                    Some(s) if !s.is_empty() => {
                        Some(ContentAddress::parse(s).map_err(StoreError::InvalidData)?)
                    }
                    _ => None,
                };
                by_id.insert(
                    id,
                    ValidPathInfo {
                        path,
                        nar_hash,
                        nar_size,
                        registration_time,
                        deriver,
                        references: BTreeSet::new(),
                        ultimate,
                        signatures,
                        ca,
                        provenance: None,
                        has_provenance_field: false,
                    },
                );
            }
        }

        let id_to_path: FxHashMap<i64, StorePath> = by_id
            .iter()
            .map(|(&id, info)| (id, info.path.clone()))
            .collect();
        {
            let mut ref_stmt = self.conn.prepare("SELECT referrer, reference FROM Refs")?;
            let mut ref_rows = ref_stmt.query([])?;
            while let Some(row) = ref_rows.next()? {
                let referrer: i64 = row.get(0)?;
                let reference: i64 = row.get(1)?;
                if let Some(ref_path) = id_to_path.get(&reference) {
                    if let Some(info) = by_id.get_mut(&referrer) {
                        info.references.insert(ref_path.clone());
                    }
                }
            }
        }

        if self.has_external_refs {
            let mut ext_stmt = self
                .conn
                .prepare("SELECT referrer, reference_path FROM ExternalRefs")?;
            let mut ext_rows = ext_stmt.query([])?;
            while let Some(row) = ext_rows.next()? {
                let referrer: i64 = row.get(0)?;
                let ref_str: String = row.get(1)?;
                if let Ok(ref_path) = StorePath::parse_in(store_dir, &ref_str) {
                    if let Some(info) = by_id.get_mut(&referrer) {
                        info.references.insert(ref_path);
                    }
                }
            }
        }

        Ok(by_id
            .into_values()
            .map(|info| (info.path.clone(), info))
            .collect())
    }
}

pub(crate) fn detect_external_refs_table(conn: &Connection) -> StoreResult<bool> {
    let count: i64 = conn.query_row(
        "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='ExternalRefs'",
        [],
        |r| r.get(0),
    )?;
    Ok(count > 0)
}

fn merge_signatures(existing: Option<&str>, incoming: &BTreeSet<String>) -> Option<String> {
    let mut merged: BTreeSet<&str> = BTreeSet::new();
    if let Some(raw) = existing {
        for s in raw.split_whitespace() {
            if !s.is_empty() {
                merged.insert(s);
            }
        }
    }
    for s in incoming {
        let trimmed = s.trim();
        if !trimmed.is_empty() {
            merged.insert(trimmed);
        }
    }
    if merged.is_empty() {
        None
    } else {
        let total_len: usize = merged.iter().map(|s| s.len() + 1).sum();
        let mut out = String::with_capacity(total_len);
        for (i, s) in merged.into_iter().enumerate() {
            if i > 0 {
                out.push(' ');
            }
            out.push_str(s);
        }
        Some(out)
    }
}

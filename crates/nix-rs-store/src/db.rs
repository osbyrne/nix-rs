//! Read-only, WAL-friendly SQLite reader for Nix's local store database.
//!
//! Designed for zero lock contention across concurrent readers:
//! - Opens independent read-only connections (`SQLITE_OPEN_READ_ONLY`,
//!   `SQLITE_OPEN_NO_MUTEX`) via SQLite URI (`?mode=ro`).
//! - Configures `busy_timeout`, `PRAGMA query_only = ON`, and
//!   `PRAGMA temp_store = MEMORY`.
//! - Never executes write pragmas (such as `PRAGMA journal_mode = WAL`) so it
//!   works seamlessly against root-owned `/nix/var/nix/db/db.sqlite` files.
//! - Retries transient `SQLITE_BUSY` / `SQLITE_LOCKED` conditions with
//!   exponential backoff and deterministic per-thread jitter.
//! - Pools idle connections in a `Mutex<Vec<Connection>>` while performing all
//!   connection opens and SQL queries completely outside the pool lock.

use crate::graph::StoreGraph;
use crate::path_info::{ContentAddress, ValidPathInfo};
use crate::util::sql_placeholders;
use nix_rs_core::{Hash, StorePath, StorePathError, DEFAULT_STORE_DIR};
use rusqlite::{params_from_iter, Connection, ErrorCode, OpenFlags, Row, TransactionBehavior};
use rustc_hash::FxHashMap;
use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fmt;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock};
use std::thread;
use std::time::Duration;

/// Default Nix state directory containing `db/db.sqlite`.
pub const DEFAULT_STATE_DIR: &str = "/nix/var/nix";

/// Maximum bind parameters per SQL `IN (...)` chunk (well under SQLite's limit).
const SQL_CHUNK_SIZE: usize = 500;

/// Retry policy for transient `SQLITE_BUSY` / `SQLITE_LOCKED` errors.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RetryPolicy {
    pub max_retries: u32,
    pub initial_backoff: Duration,
    pub max_backoff: Duration,
}

impl Default for RetryPolicy {
    fn default() -> Self {
        Self {
            max_retries: 8,
            initial_backoff: Duration::from_millis(5),
            max_backoff: Duration::from_millis(250),
        }
    }
}

/// Configuration for opening a local Nix store SQLite database.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StoreConfig {
    pub store_dir: String,
    pub db_path: PathBuf,
    pub busy_timeout: Duration,
    pub retry_policy: RetryPolicy,
    pub max_idle_connections: usize,
}

impl Default for StoreConfig {
    fn default() -> Self {
        Self::from_env()
    }
}

impl StoreConfig {
    /// Build configuration from standard Nix environment variables
    /// (`NIX_STORE_DIR`, `NIX_STATE_DIR`) with `/nix/store` and
    /// `/nix/var/nix/db/db.sqlite` defaults.
    pub fn from_env() -> Self {
        let store_dir = env::var("NIX_STORE_DIR")
            .ok()
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| DEFAULT_STORE_DIR.to_owned());
        let state_dir = env::var_os("NIX_STATE_DIR")
            .filter(|s| !s.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(DEFAULT_STATE_DIR));
        Self {
            store_dir,
            db_path: state_dir.join("db").join("db.sqlite"),
            busy_timeout: Duration::from_millis(5_000),
            retry_policy: RetryPolicy::default(),
            max_idle_connections: 16,
        }
    }

    /// Build configuration targeting a custom store directory and SQLite path.
    pub fn new(store_dir: impl Into<String>, db_path: impl Into<PathBuf>) -> Self {
        Self {
            store_dir: store_dir.into(),
            db_path: db_path.into(),
            busy_timeout: Duration::from_millis(5_000),
            retry_policy: RetryPolicy::default(),
            max_idle_connections: 16,
        }
    }

    /// Build configuration for a local chroot store rooted at `root`.
    pub fn with_root(root: &Path, store_dir: Option<String>) -> Self {
        let store_dir = store_dir.unwrap_or_else(|| DEFAULT_STORE_DIR.to_owned());
        let db_path = root.join("nix/var/nix/db/db.sqlite");
        Self::new(store_dir, db_path)
    }
}

#[derive(Debug)]
pub enum StoreError {
    DbNotFound(PathBuf),
    Sqlite(rusqlite::Error),
    InvalidStorePath(StorePathError),
    InvalidData(String),
    Io(io::Error),
}

impl StoreError {
    pub fn is_busy(&self) -> bool {
        match self {
            Self::Sqlite(err) => is_sqlite_busy(err),
            _ => false,
        }
    }
}

impl fmt::Display for StoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::DbNotFound(p) => write!(f, "Nix store database not found at '{}'", p.display()),
            Self::Sqlite(e) => write!(f, "SQLite store error: {e}"),
            Self::InvalidStorePath(e) => write!(f, "invalid store path in database: {e}"),
            Self::InvalidData(msg) => write!(f, "invalid store database record: {msg}"),
            Self::Io(e) => write!(f, "store I/O error: {e}"),
        }
    }
}

impl std::error::Error for StoreError {}

impl From<rusqlite::Error> for StoreError {
    fn from(err: rusqlite::Error) -> Self {
        Self::Sqlite(err)
    }
}

impl From<StorePathError> for StoreError {
    fn from(err: StorePathError) -> Self {
        Self::InvalidStorePath(err)
    }
}

impl From<io::Error> for StoreError {
    fn from(err: io::Error) -> Self {
        Self::Io(err)
    }
}

pub type StoreResult<T> = Result<T, StoreError>;

fn is_sqlite_busy(err: &rusqlite::Error) -> bool {
    matches!(
        err.sqlite_error_code(),
        Some(ErrorCode::DatabaseBusy | ErrorCode::DatabaseLocked)
    )
}

fn encode_sqlite_uri_path(path: &Path) -> StoreResult<String> {
    let raw = path.to_str().ok_or_else(|| {
        StoreError::InvalidData(format!(
            "database path is not valid UTF-8: '{}'",
            path.display()
        ))
    })?;
    let mut encoded = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '%' => encoded.push_str("%25"),
            '?' => encoded.push_str("%3F"),
            '#' => encoded.push_str("%23"),
            c => encoded.push(c),
        }
    }
    Ok(encoded)
}

fn wal_file_is_empty_or_absent(db_path: &Path) -> bool {
    let mut wal = db_path.as_os_str().to_os_string();
    wal.push("-wal");
    match fs::metadata(Path::new(&wal)) {
        Ok(meta) => meta.len() == 0,
        Err(e) if e.kind() == io::ErrorKind::NotFound => true,
        Err(_) => false,
    }
}

fn configure_connection(conn: &Connection, busy_timeout: Duration) -> rusqlite::Result<()> {
    conn.busy_timeout(busy_timeout)?;
    conn.execute_batch("PRAGMA query_only = ON; PRAGMA temp_store = MEMORY;")?;
    Ok(())
}

/// Returns `(connection, is_immutable)`. Connections opened with `immutable=1`
/// must NEVER be pooled because SQLite assumes the file cannot change on disk.
fn open_readonly_connection(config: &StoreConfig) -> StoreResult<(Connection, bool)> {
    if !config.db_path.exists() {
        return Err(StoreError::DbNotFound(config.db_path.clone()));
    }
    let encoded = encode_sqlite_uri_path(&config.db_path)?;
    let flags = OpenFlags::SQLITE_OPEN_READ_ONLY
        | OpenFlags::SQLITE_OPEN_URI
        | OpenFlags::SQLITE_OPEN_NO_MUTEX;

    let uri = format!("file:{encoded}?mode=ro");
    match Connection::open_with_flags(&uri, flags) {
        Ok(conn) => {
            configure_connection(&conn, config.busy_timeout)?;
            // Probe that the DB is readable (e.g. WAL -shm mapping works).
            match conn.query_row("SELECT 1 FROM sqlite_master LIMIT 1", [], |_| Ok(())) {
                Ok(()) | Err(rusqlite::Error::QueryReturnedNoRows) => Ok((conn, false)),
                Err(e)
                    if matches!(
                        e.sqlite_error_code(),
                        Some(ErrorCode::ReadOnly | ErrorCode::CannotOpen)
                    ) && wal_file_is_empty_or_absent(&config.db_path) =>
                {
                    // Read-only directory without a `-shm` file and no pending
                    // WAL frames: safe for a single unpooled `immutable=1` read.
                    drop(conn);
                    let imm_uri = format!("file:{encoded}?mode=ro&immutable=1");
                    let imm = Connection::open_with_flags(&imm_uri, flags)?;
                    configure_connection(&imm, config.busy_timeout)?;
                    Ok((imm, true))
                }
                Err(e) => Err(StoreError::Sqlite(e)),
            }
        }
        Err(e)
            if matches!(
                e.sqlite_error_code(),
                Some(ErrorCode::ReadOnly | ErrorCode::CannotOpen)
            ) && wal_file_is_empty_or_absent(&config.db_path) =>
        {
            let imm_uri = format!("file:{encoded}?mode=ro&immutable=1");
            let imm = Connection::open_with_flags(&imm_uri, flags)?;
            configure_connection(&imm, config.busy_timeout)?;
            Ok((imm, true))
        }
        Err(e) => Err(StoreError::Sqlite(e)),
    }
}

fn backoff_duration(policy: RetryPolicy, attempt: u32) -> Duration {
    let shift = attempt.min(16);
    let base_us = policy
        .initial_backoff
        .as_micros()
        .saturating_mul(1u128 << shift);
    let max_us = policy.max_backoff.as_micros().max(1);
    let capped_us = base_us.min(max_us);
    // Deterministic per-thread jitter in [50%, 100%] to avoid thundering herd.
    let tid_hash = {
        use std::hash::{Hash, Hasher};
        let mut hasher = std::collections::hash_map::DefaultHasher::new();
        thread::current().id().hash(&mut hasher);
        attempt.hash(&mut hasher);
        hasher.finish()
    };
    let half = (capped_us / 2).max(1);
    let jitter = (tid_hash as u128) % half;
    Duration::from_micros((half + jitter) as u64)
}

/// Thread-safe, lock-contention-free read-only Nix store DB reader.
pub struct LocalStoreReader {
    config: StoreConfig,
    pool: Mutex<Vec<Connection>>,
    has_provenance: OnceLock<bool>,
    busy_retries: AtomicU64,
}

impl LocalStoreReader {
    /// Open a reader for the default Nix store (`NIX_STORE_DIR` / `NIX_STATE_DIR`).
    pub fn open_default() -> StoreResult<Self> {
        Self::open(StoreConfig::from_env())
    }

    /// Open a reader with explicit configuration, verifying DB accessibility
    /// and caching schema metadata.
    pub fn open(config: StoreConfig) -> StoreResult<Self> {
        let reader = Self {
            config,
            pool: Mutex::new(Vec::new()),
            has_provenance: OnceLock::new(),
            busy_retries: AtomicU64::new(0),
        };
        // Eagerly open one connection and probe schema so errors surface early.
        let _ = reader.has_provenance_column()?;
        Ok(reader)
    }

    pub fn store_dir(&self) -> &str {
        &self.config.store_dir
    }

    pub fn db_path(&self) -> &Path {
        &self.config.db_path
    }

    /// Total number of `SQLITE_BUSY`/`SQLITE_LOCKED` retries performed.
    pub fn busy_retry_count(&self) -> u64 {
        self.busy_retries.load(Ordering::Relaxed)
    }

    fn checkout(&self) -> StoreResult<(Connection, bool)> {
        let pooled = {
            let mut guard = self.pool.lock().unwrap_or_else(|e| e.into_inner());
            guard.pop()
        };
        match pooled {
            Some(conn) => Ok((conn, false)),
            None => self.retry_op(|| open_readonly_connection(&self.config)),
        }
    }

    fn checkin(&self, conn: Connection, is_immutable: bool) {
        if is_immutable || self.config.max_idle_connections == 0 {
            // Never pool `immutable=1` connections: SQLite skips change detection
            // on immutable connections, so pooling them causes stale reads.
            return;
        }
        let mut guard = self.pool.lock().unwrap_or_else(|e| e.into_inner());
        if guard.len() < self.config.max_idle_connections {
            guard.push(conn);
        }
    }

    #[cfg(test)]
    pub(crate) fn idle_connection_count(&self) -> usize {
        self.pool.lock().unwrap_or_else(|e| e.into_inner()).len()
    }

    fn retry_op<T>(&self, mut op: impl FnMut() -> StoreResult<T>) -> StoreResult<T> {
        let policy = self.config.retry_policy;
        let mut attempt = 0u32;
        loop {
            match op() {
                Ok(val) => return Ok(val),
                Err(err) if err.is_busy() && attempt < policy.max_retries => {
                    self.busy_retries.fetch_add(1, Ordering::Relaxed);
                    thread::sleep(backoff_duration(policy, attempt));
                    attempt += 1;
                }
                Err(err) => return Err(err),
            }
        }
    }

    fn with_connection<T>(
        &self,
        mut f: impl FnMut(&mut Connection) -> StoreResult<T>,
    ) -> StoreResult<T> {
        let policy = self.config.retry_policy;
        let mut attempt = 0u32;
        loop {
            let (mut conn, is_immutable) = self.checkout()?;
            match f(&mut conn) {
                Ok(val) => {
                    self.checkin(conn, is_immutable);
                    return Ok(val);
                }
                Err(err) if err.is_busy() && attempt < policy.max_retries => {
                    // Drop the connection rather than returning one that may
                    // have interrupted transaction state; checkout a clean one.
                    drop(conn);
                    self.busy_retries.fetch_add(1, Ordering::Relaxed);
                    thread::sleep(backoff_duration(policy, attempt));
                    attempt += 1;
                }
                Err(err) => {
                    // Only return to pool if not in an active transaction.
                    if conn.is_autocommit() {
                        self.checkin(conn, is_immutable);
                    }
                    return Err(err);
                }
            }
        }
    }

    /// Detect whether `ValidPaths` includes the Determinate Nix `provenance` column.
    pub fn has_provenance_column(&self) -> StoreResult<bool> {
        if let Some(&cached) = self.has_provenance.get() {
            return Ok(cached);
        }
        let detected = self.with_connection(|conn| {
            let mut stmt = conn.prepare("PRAGMA table_info(ValidPaths)")?;
            let cols = stmt.query_map([], |row| row.get::<_, String>(1))?;
            for col in cols {
                if col?.eq_ignore_ascii_case("provenance") {
                    return Ok(true);
                }
            }
            Ok(false)
        })?;
        let _ = self.has_provenance.set(detected);
        Ok(detected)
    }

    /// Check whether a store path is registered in `ValidPaths`.
    pub fn is_valid_path(&self, path: &StorePath) -> StoreResult<bool> {
        self.with_connection(|conn| {
            let mut stmt = conn.prepare("SELECT 1 FROM ValidPaths WHERE path = ?1 LIMIT 1")?;
            let found = match stmt.query_row([path.as_str()], |_| Ok(())) {
                Ok(()) => true,
                Err(rusqlite::Error::QueryReturnedNoRows) => false,
                Err(e) => return Err(StoreError::Sqlite(e)),
            };
            Ok(found)
        })
    }

    /// Query metadata for a single store path, including its direct references.
    pub fn query_path_info(&self, path: &StorePath) -> StoreResult<Option<ValidPathInfo>> {
        let has_prov = self.has_provenance_column()?;
        let store_dir = self.config.store_dir.clone();
        self.with_connection(|conn| {
            let tx = conn.transaction_with_behavior(TransactionBehavior::Deferred)?;
            let select = valid_paths_select_cols("ValidPaths", has_prov);
            let sql = format!("SELECT {select} FROM ValidPaths WHERE path = ?1");
            let mut stmt = tx.prepare(&sql)?;
            let mut rows = stmt.query([path.as_str()])?;
            let Some(row) = rows.next()? else {
                return Ok(None);
            };
            let (id, mut info) = parse_valid_path_row(row, &store_dir, has_prov)?;
            drop(rows);
            drop(stmt);

            let mut ref_stmt = tx.prepare(
                "SELECT v.path FROM Refs r JOIN ValidPaths v ON r.reference = v.id WHERE r.referrer = ?1",
            )?;
            let ref_rows = ref_stmt.query_map([id], |r| r.get::<_, String>(0))?;
            for r in ref_rows {
                info.references.insert(StorePath::parse_in(&store_dir, &r?)?);
            }
            Ok(Some(info))
        })
    }

    /// Query metadata (with direct references) for a batch of store paths in a
    /// single consistent read transaction. Missing paths are omitted from the map.
    pub fn query_path_infos(
        &self,
        paths: &[StorePath],
    ) -> StoreResult<BTreeMap<StorePath, ValidPathInfo>> {
        if paths.is_empty() {
            return Ok(BTreeMap::new());
        }
        let has_prov = self.has_provenance_column()?;
        let store_dir = self.config.store_dir.clone();
        self.with_connection(|conn| {
            let tx = conn.transaction_with_behavior(TransactionBehavior::Deferred)?;
            let select = valid_paths_select_cols("ValidPaths", has_prov);
            let mut by_id: FxHashMap<i64, ValidPathInfo> =
                FxHashMap::with_capacity_and_hasher(paths.len(), Default::default());

            for chunk in paths.chunks(SQL_CHUNK_SIZE) {
                let placeholders = sql_placeholders(chunk.len());
                let sql = format!("SELECT {select} FROM ValidPaths WHERE path IN ({placeholders})");
                let mut stmt = tx.prepare(&sql)?;
                let mut rows = stmt.query(params_from_iter(chunk.iter().map(StorePath::as_str)))?;
                while let Some(row) = rows.next()? {
                    let (id, info) = parse_valid_path_row(row, &store_dir, has_prov)?;
                    by_id.insert(id, info);
                }
            }

            if !by_id.is_empty() {
                let ids: Vec<i64> = by_id.keys().copied().collect();
                for chunk in ids.chunks(SQL_CHUNK_SIZE) {
                    let placeholders = sql_placeholders(chunk.len());
                    let sql = format!(
                        "SELECT r.referrer, v.path FROM Refs r \
                         JOIN ValidPaths v ON r.reference = v.id \
                         WHERE r.referrer IN ({placeholders})"
                    );
                    let mut stmt = tx.prepare(&sql)?;
                    let mut rows = stmt.query(params_from_iter(chunk.iter()))?;
                    while let Some(row) = rows.next()? {
                        let referrer: i64 = row.get(0)?;
                        let ref_path_str: String = row.get(1)?;
                        let ref_path = StorePath::parse_in(&store_dir, &ref_path_str)?;
                        if let Some(info) = by_id.get_mut(&referrer) {
                            info.references.insert(ref_path);
                        }
                    }
                }
            }

            Ok(by_id.into_values().map(|i| (i.path.clone(), i)).collect())
        })
    }

    /// Query the complete transitive closure of `roots` in a single consistent
    /// read transaction using SQLite's `WITH RECURSIVE` CTE.
    ///
    /// Invalid/missing roots are ignored (not present in the returned map).
    pub fn query_closure(
        &self,
        roots: &[StorePath],
    ) -> StoreResult<BTreeMap<StorePath, ValidPathInfo>> {
        if roots.is_empty() {
            return Ok(BTreeMap::new());
        }
        let has_prov = self.has_provenance_column()?;
        let store_dir = self.config.store_dir.clone();
        self.with_connection(|conn| {
            let tx = conn.transaction_with_behavior(TransactionBehavior::Deferred)?;
            let select = valid_paths_select_cols("v", has_prov);
            let mut by_id: FxHashMap<i64, ValidPathInfo> = FxHashMap::default();
            let mut edges: Vec<(i64, i64)> = Vec::new();

            for chunk in roots.chunks(SQL_CHUNK_SIZE) {
                let ph = sql_placeholders(chunk.len());
                let nodes_sql = format!(
                    "WITH RECURSIVE closure(id) AS (\
                         SELECT id FROM ValidPaths WHERE path IN ({ph}) \
                         UNION \
                         SELECT r.reference FROM Refs r JOIN closure c ON r.referrer = c.id\
                     ) \
                     SELECT {select} FROM ValidPaths v JOIN closure c ON v.id = c.id"
                );
                let mut stmt = tx.prepare(&nodes_sql)?;
                let mut rows = stmt.query(params_from_iter(chunk.iter().map(StorePath::as_str)))?;
                while let Some(row) = rows.next()? {
                    let (id, info) = parse_valid_path_row(row, &store_dir, has_prov)?;
                    by_id.entry(id).or_insert(info);
                }
            }

            if !by_id.is_empty() {
                let ids: Vec<i64> = by_id.keys().copied().collect();
                for chunk in ids.chunks(SQL_CHUNK_SIZE) {
                    let ph = sql_placeholders(chunk.len());
                    let edges_sql = format!(
                        "SELECT referrer, reference FROM Refs WHERE referrer IN ({ph})"
                    );
                    let mut edge_stmt = tx.prepare(&edges_sql)?;
                    let mut edge_rows = edge_stmt.query(params_from_iter(chunk.iter()))?;
                    while let Some(row) = edge_rows.next()? {
                        edges.push((row.get(0)?, row.get(1)?));
                    }
                }
            }

            let id_to_path: FxHashMap<i64, StorePath> = by_id
                .iter()
                .map(|(&id, info)| (id, info.path.clone()))
                .collect();
            for (referrer, reference) in edges {
                if let Some(ref_path) = id_to_path.get(&reference) {
                    if let Some(info) = by_id.get_mut(&referrer) {
                        info.references.insert(ref_path.clone());
                    }
                }
            }

            Ok(by_id.into_values().map(|i| (i.path.clone(), i)).collect())
        })
    }

    /// Return all registered store paths in the database.
    pub fn query_all_valid_paths(&self) -> StoreResult<BTreeSet<StorePath>> {
        let store_dir = self.config.store_dir.clone();
        self.with_connection(|conn| {
            let mut stmt = conn.prepare("SELECT path FROM ValidPaths")?;
            let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
            let mut out = BTreeSet::new();
            for row in rows {
                out.insert(StorePath::parse_in(&store_dir, &row?)?);
            }
            Ok(out)
        })
    }

    /// Load every `ValidPathInfo` and its references in two bulk queries inside
    /// a single read transaction (used for `nix-rs path-info --all`).
    pub fn query_all_valid_path_infos(&self) -> StoreResult<BTreeMap<StorePath, ValidPathInfo>> {
        let has_prov = self.has_provenance_column()?;
        let store_dir = self.config.store_dir.clone();
        self.with_connection(|conn| {
            let tx = conn.transaction_with_behavior(TransactionBehavior::Deferred)?;
            let select = valid_paths_select_cols("ValidPaths", has_prov);
            let sql = format!("SELECT {select} FROM ValidPaths");
            let mut stmt = tx.prepare(&sql)?;
            let mut rows = stmt.query([])?;
            let mut by_id: FxHashMap<i64, ValidPathInfo> = FxHashMap::default();
            while let Some(row) = rows.next()? {
                let (id, info) = parse_valid_path_row(row, &store_dir, has_prov)?;
                by_id.insert(id, info);
            }
            drop(rows);
            drop(stmt);

            let id_to_path: FxHashMap<i64, StorePath> = by_id
                .iter()
                .map(|(&id, info)| (id, info.path.clone()))
                .collect();
            let mut ref_stmt = tx.prepare("SELECT referrer, reference FROM Refs")?;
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

            Ok(by_id.into_values().map(|i| (i.path.clone(), i)).collect())
        })
    }

    /// Load the complete store reference graph directly into a compact CSR
    /// [`StoreGraph`] inside a single read-only transaction.
    pub fn load_graph(&self) -> StoreResult<StoreGraph> {
        let store_dir = self.config.store_dir.clone();
        self.with_connection(|conn| {
            let tx = conn.transaction_with_behavior(TransactionBehavior::Deferred)?;
            StoreGraph::load_from_sqlite(&tx, &store_dir)
        })
    }
}

fn valid_paths_select_cols(alias: &str, has_provenance: bool) -> String {
    if has_provenance {
        format!(
            "{alias}.id, {alias}.path, {alias}.hash, {alias}.registrationTime, \
             {alias}.deriver, {alias}.narSize, {alias}.ultimate, {alias}.sigs, \
             {alias}.ca, {alias}.provenance"
        )
    } else {
        format!(
            "{alias}.id, {alias}.path, {alias}.hash, {alias}.registrationTime, \
             {alias}.deriver, {alias}.narSize, {alias}.ultimate, {alias}.sigs, \
             {alias}.ca"
        )
    }
}

fn parse_valid_path_row(
    row: &Row<'_>,
    store_dir: &str,
    has_provenance: bool,
) -> StoreResult<(i64, ValidPathInfo)> {
    let id: i64 = row.get(0)?;
    let path_str: String = row.get(1)?;
    let path = StorePath::parse_in(store_dir, &path_str)?;

    let hash_str: String = row.get(2)?;
    let nar_hash = Hash::parse_nix(None, &hash_str).map_err(StoreError::InvalidData)?;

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
        Some(s) if !s.is_empty() => Some(ContentAddress::parse(s).map_err(StoreError::InvalidData)?),
        _ => None,
    };

    let provenance: Option<String> = if has_provenance {
        row.get::<_, Option<String>>(9)?
            .filter(|s| !s.is_empty())
    } else {
        None
    };

    Ok((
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
            provenance,
            has_provenance_field: has_provenance,
        },
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::StoreDbWriter;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn immutable_fallback_connections_are_never_pooled() {
        let tmp = tempfile::tempdir().unwrap();
        let db_dir = tmp.path().join("ro-db");
        let db_path = db_dir.join("db.sqlite");
        {
            let writer = StoreDbWriter::open(&db_path).unwrap();
            // Switch to DELETE journal mode and checkpoint so no -wal/-shm exists.
            writer
                .connection()
                .execute_batch("PRAGMA journal_mode = DELETE;")
                .unwrap();
        }
        // Normal writable dir pools the read-only connection.
        {
            let reader = LocalStoreReader::open(StoreConfig::new("/nix/store", &db_path)).unwrap();
            let _ = reader.query_all_valid_paths().unwrap();
            assert_eq!(reader.idle_connection_count(), 1);
        }
        // Switch back to WAL, checkpoint & remove -shm/-wal, then make directory read-only
        // so opening `?mode=ro` fails with READONLY/CANTOPEN and falls back to `immutable=1`.
        {
            let conn = Connection::open(&db_path).unwrap();
            conn.execute_batch("PRAGMA journal_mode = WAL; PRAGMA wal_checkpoint(TRUNCATE);")
                .unwrap();
        }
        let _ = fs::remove_file(db_dir.join("db.sqlite-shm"));
        let _ = fs::remove_file(db_dir.join("db.sqlite-wal"));
        fs::set_permissions(&db_dir, fs::Permissions::from_mode(0o555)).unwrap();

        let reader = LocalStoreReader::open(StoreConfig::new("/nix/store", &db_path)).unwrap();
        let _ = reader.query_all_valid_paths().unwrap();
        // If running as non-root, the read-only dir forces `immutable=1` which MUST NOT be pooled.
        if rustix::process::geteuid().as_raw() != 0 {
            assert_eq!(
                reader.idle_connection_count(),
                0,
                "immutable=1 connections must never be pooled"
            );
        }

        // Restore permissions for TempDir cleanup.
        fs::set_permissions(&db_dir, fs::Permissions::from_mode(0o755)).unwrap();
    }
}

//! Native Nix store garbage collection: GC root discovery, transitive live
//! closure marking, reverse-topological deletion with SQLite referential
//! integrity checks, and safe physical tree removal.

use crate::{
    topo_sort_paths, LocalStoreReader, StoreConfig, StoreError, StoreHash, StoreResult,
    ValidPathInfo, DEFAULT_STATE_DIR,
};
use nix_rs_core::{StorePath, DEFAULT_STORE_DIR};
use rusqlite::{params_from_iter, Connection, TransactionBehavior};
use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::env;
use std::fs;
use std::io;
use std::os::unix::fs::PermissionsExt;
use std::path::{Component, Path, PathBuf};
use std::time::Duration;

/// Configuration for running garbage collection on a local Nix store.
#[derive(Clone, Debug)]
pub struct GcConfig {
    /// Logical store directory prefix (typically `/nix/store`).
    pub store_dir: String,
    /// Physical filesystem directory holding store objects.
    pub physical_store_dir: PathBuf,
    /// Store state directory holding `db/db.sqlite`, `gcroots/`, `profiles/`, `temproots/`.
    pub state_dir: PathBuf,
    /// Optional additional GC root files, symlinks, or directories to protect.
    pub extra_roots: Vec<PathBuf>,
    /// When `true`, report paths that would be deleted without mutating disk or SQLite.
    pub dry_run: bool,
    /// Stop collecting once at least this many bytes have been freed.
    pub max_freed: Option<u64>,
    /// Keep `.drv` derivers of live store paths (and their closures).
    pub keep_derivations: bool,
    /// Keep outputs of live `.drv` paths (and their closures).
    pub keep_outputs: bool,
    /// Remove dangling indirect symlinks under `<state_dir>/gcroots/auto`.
    pub prune_dead_auto_roots: bool,
}

impl Default for GcConfig {
    fn default() -> Self {
        Self::from_env()
    }
}

impl GcConfig {
    /// Build configuration from `NIX_STORE_DIR` / `NIX_STATE_DIR` environment
    /// variables (defaulting to `/nix/store` and `/nix/var/nix`).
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
            extra_roots: Vec::new(),
            dry_run: false,
            max_freed: None,
            keep_derivations: false,
            keep_outputs: false,
            prune_dead_auto_roots: true,
        }
    }

    /// Build configuration for a local chroot store rooted at `root`.
    pub fn with_root(root: &Path, store_dir: Option<String>) -> Self {
        let store_dir = store_dir.unwrap_or_else(|| DEFAULT_STORE_DIR.to_owned());
        let rel_store = store_dir.trim_start_matches('/');
        Self {
            physical_store_dir: root.join(rel_store),
            state_dir: root.join("nix/var/nix"),
            store_dir,
            extra_roots: Vec::new(),
            dry_run: false,
            max_freed: None,
            keep_derivations: false,
            keep_outputs: false,
            prune_dead_auto_roots: true,
        }
    }

    /// Path to the store's SQLite database.
    pub fn db_path(&self) -> PathBuf {
        self.state_dir.join("db").join("db.sqlite")
    }
}

/// Summary of a garbage collection run.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct GcReport {
    /// Discovered live GC root store paths.
    pub roots: BTreeSet<StorePath>,
    /// Complete set of live store paths protected from deletion (roots + transitive closure).
    pub live_paths: BTreeSet<StorePath>,
    /// Store paths deleted (or that would be deleted in `--dry-run` mode).
    pub deleted_paths: Vec<StorePath>,
    /// Total bytes freed (or reclaimable in `--dry-run` mode).
    pub bytes_freed: u64,
    /// Whether this run was a dry run.
    pub dry_run: bool,
}

/// Parse a Nix byte-size string such as `1024`, `512K`, `10M`, `1G`, `2GiB`.
pub fn parse_size(raw: &str) -> Result<u64, String> {
    let s = raw.trim();
    if s.is_empty() {
        return Err("empty size value".into());
    }
    let split = s
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(s.len());
    let (num_part, unit_part) = s.split_at(split);
    if num_part.is_empty() {
        return Err(format!("invalid size '{raw}'"));
    }
    let base: u64 = num_part
        .parse()
        .map_err(|_| format!("invalid integer in size '{raw}'"))?;
    let mult: u64 = match unit_part.trim().to_ascii_lowercase().as_str() {
        "" | "b" => 1,
        "k" | "kb" | "kib" => 1024,
        "m" | "mb" | "mib" => 1024 * 1024,
        "g" | "gb" | "gib" => 1024 * 1024 * 1024,
        "t" | "tb" | "tib" => 1024u64 * 1024 * 1024 * 1024,
        "p" | "pb" | "pib" => 1024u64 * 1024 * 1024 * 1024 * 1024,
        other => return Err(format!("unknown size unit '{other}' in '{raw}'")),
    };
    base.checked_mul(mult)
        .ok_or_else(|| format!("size '{raw}' overflows u64"))
}

/// Discover all live GC roots under `config.state_dir` (`gcroots/`, `profiles/`,
/// `temproots/`) and `config.extra_roots`.
pub fn discover_gc_roots(config: &GcConfig) -> StoreResult<BTreeSet<StorePath>> {
    let (roots, _) = discover_roots_internal(config)?;
    Ok(roots)
}

fn discover_roots_internal(
    config: &GcConfig,
) -> StoreResult<(BTreeSet<StorePath>, Vec<PathBuf>)> {
    let mut roots = BTreeSet::new();
    let mut dead_auto_links = Vec::new();

    let canonical_phys = fs::canonicalize(&config.physical_store_dir).ok();
    let matcher = StorePathMatcher {
        store_dir: &config.store_dir,
        physical_store_dir: &config.physical_store_dir,
        canonical_phys: canonical_phys.as_deref(),
    };

    let auto_dir = config.state_dir.join("gcroots").join("auto");
    let gcroots_dir = config.state_dir.join("gcroots");
    if gcroots_dir.is_dir() {
        scan_root_tree(
            &gcroots_dir,
            Some(&auto_dir),
            &matcher,
            &mut roots,
            &mut dead_auto_links,
        )?;
    }

    let profiles_dir = config.state_dir.join("profiles");
    if profiles_dir.is_dir() {
        scan_root_tree(&profiles_dir, None, &matcher, &mut roots, &mut dead_auto_links)?;
    }

    let temproots_dir = config.state_dir.join("temproots");
    if temproots_dir.is_dir() {
        scan_temproots(&temproots_dir, &matcher, &mut roots)?;
    }

    for extra in &config.extra_roots {
        if let Ok(meta) = fs::symlink_metadata(extra) {
            if meta.file_type().is_symlink() {
                if let Some(sp) = resolve_symlink_to_store_path(extra, &matcher) {
                    roots.insert(sp);
                }
            } else if meta.file_type().is_dir() {
                scan_root_tree(extra, None, &matcher, &mut roots, &mut dead_auto_links)?;
            } else if let Some(sp) = matcher.extract(extra) {
                roots.insert(sp);
            }
        } else if let Some(sp) = matcher.extract(extra) {
            roots.insert(sp);
        }
    }

    Ok((roots, dead_auto_links))
}

struct StorePathMatcher<'a> {
    store_dir: &'a str,
    physical_store_dir: &'a Path,
    canonical_phys: Option<&'a Path>,
}

impl StorePathMatcher<'_> {
    fn extract(&self, path: &Path) -> Option<StorePath> {
        if let Some(sp) = extract_under_prefix(self.store_dir, Path::new(self.store_dir), path) {
            return Some(sp);
        }
        if let Some(sp) = extract_under_prefix(self.store_dir, self.physical_store_dir, path) {
            return Some(sp);
        }
        if let Some(canon) = self.canonical_phys {
            if let Some(sp) = extract_under_prefix(self.store_dir, canon, path) {
                return Some(sp);
            }
        }
        None
    }
}

fn extract_under_prefix(store_dir: &str, prefix: &Path, candidate: &Path) -> Option<StorePath> {
    let rel = candidate.strip_prefix(prefix).ok()?;
    let mut comps = rel.components();
    let first = comps.next()?;
    let Component::Normal(base_os) = first else {
        return None;
    };
    let base = base_os.to_str()?;
    if base.is_empty() {
        return None;
    }
    StorePath::parse_in(store_dir, &format!("{store_dir}/{base}")).ok()
}

fn lexical_normalize(path: &Path) -> PathBuf {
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

fn resolve_symlink_to_store_path(
    start: &Path,
    matcher: &StorePathMatcher<'_>,
) -> Option<StorePath> {
    let mut cur = if start.is_absolute() {
        lexical_normalize(start)
    } else {
        let cwd = env::current_dir().ok()?;
        lexical_normalize(&cwd.join(start))
    };

    const MAX_HOPS: usize = 64;
    for _ in 0..MAX_HOPS {
        if let Some(sp) = matcher.extract(&cur) {
            return Some(sp);
        }
        let meta = fs::symlink_metadata(&cur).ok()?;
        if !meta.file_type().is_symlink() {
            // Check canonicalized parent in case a parent directory itself is a symlink into the store.
            if let (Some(parent), Some(name)) = (cur.parent(), cur.file_name()) {
                if let Ok(canon_parent) = fs::canonicalize(parent) {
                    if let Some(sp) = matcher.extract(&canon_parent.join(name)) {
                        return Some(sp);
                    }
                }
            }
            return None;
        }
        let target = fs::read_link(&cur).ok()?;
        cur = if target.is_absolute() {
            lexical_normalize(&target)
        } else {
            let parent = cur.parent().unwrap_or_else(|| Path::new("/"));
            lexical_normalize(&parent.join(target))
        };
    }
    None
}

fn scan_root_tree(
    dir: &Path,
    auto_dir: Option<&Path>,
    matcher: &StorePathMatcher<'_>,
    roots: &mut BTreeSet<StorePath>,
    dead_auto_links: &mut Vec<PathBuf>,
) -> StoreResult<()> {
    let mut stack = vec![dir.to_path_buf()];
    while let Some(cur_dir) = stack.pop() {
        let entries = match fs::read_dir(&cur_dir) {
            Ok(e) => e,
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(e) if e.kind() == io::ErrorKind::PermissionDenied => continue,
            Err(e) => return Err(StoreError::Io(e)),
        };
        for entry in entries {
            let entry = match entry {
                Ok(e) => e,
                Err(_) => continue,
            };
            let path = entry.path();
            let ft = match entry.file_type() {
                Ok(ft) => ft,
                Err(_) => continue,
            };
            if ft.is_symlink() {
                if let Some(sp) = resolve_symlink_to_store_path(&path, matcher) {
                    roots.insert(sp);
                } else if auto_dir.is_some_and(|ad| path.starts_with(ad)) {
                    // Indirect auto-root whose target no longer exists.
                    if let Ok(target) = fs::read_link(&path) {
                        let resolved = if target.is_absolute() {
                            target
                        } else {
                            cur_dir.join(target)
                        };
                        if fs::symlink_metadata(&resolved).is_err() {
                            dead_auto_links.push(path);
                        }
                    }
                }
            } else if ft.is_dir() {
                stack.push(path);
            }
        }
    }
    Ok(())
}

fn scan_temproots(
    dir: &Path,
    matcher: &StorePathMatcher<'_>,
    roots: &mut BTreeSet<StorePath>,
) -> StoreResult<()> {
    let entries = match fs::read_dir(dir) {
        Ok(e) => e,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) if e.kind() == io::ErrorKind::PermissionDenied => return Ok(()),
        Err(e) => return Err(StoreError::Io(e)),
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if !entry.file_type().is_ok_and(|ft| ft.is_file()) {
            continue;
        }
        let Ok(bytes) = fs::read(&path) else {
            continue;
        };
        for chunk in bytes.split(|&b| b == 0 || b == b'\n') {
            if chunk.is_empty() {
                continue;
            }
            if let Ok(s) = std::str::from_utf8(chunk) {
                let s = s.trim();
                if let Some(sp) = matcher.extract(Path::new(s)) {
                    roots.insert(sp);
                }
            }
        }
    }
    Ok(())
}

/// Run garbage collection on the configured local Nix store.
///
/// Guarantees:
/// - Never deletes any discovered live GC root or any path in its transitive
///   `Refs` closure.
/// - Deletes dead registered paths in reverse topological order (dependents
///   before dependencies) and verifies zero live SQLite `Refs` point to a path
///   before removing it.
/// - In `dry_run` mode, opens SQLite read-only and never modifies files or rows.
pub fn collect_garbage(config: &GcConfig) -> StoreResult<GcReport> {
    if config.dry_run && config.max_freed.is_some() {
        return Err(StoreError::InvalidData(
            "--max cannot be combined with --dry-run".into(),
        ));
    }

    let (roots, dead_auto_links) = discover_roots_internal(config)?;
    let db_path = config.db_path();

    // Load the complete path/reference graph from SQLite (or empty if DB absent).
    let (all_infos, id_by_path) = if db_path.exists() {
        if config.dry_run {
            let reader = LocalStoreReader::open(StoreConfig::new(&config.store_dir, &db_path))?;
            let infos = reader.query_all_valid_path_infos()?;
            (infos, HashMap::new())
        } else {
            let conn = open_rw_connection(&db_path)?;
            load_graph_rw(&conn, &config.store_dir)?
        }
    } else {
        (BTreeMap::new(), HashMap::new())
    };

    // Build reverse-deriver index if keep_outputs is enabled.
    let mut outputs_by_deriver: HashMap<StorePath, Vec<StorePath>> = HashMap::new();
    if config.keep_outputs {
        for info in all_infos.values() {
            if let Some(drv) = &info.deriver {
                outputs_by_deriver
                    .entry(drv.clone())
                    .or_default()
                    .push(info.path.clone());
            }
        }
    }

    // Mark phase: compute full transitive live set starting from all GC roots.
    let mut live: BTreeSet<StorePath> = BTreeSet::new();
    let mut queue: VecDeque<StorePath> = VecDeque::new();
    for root in &roots {
        if live.insert(root.clone()) {
            queue.push_back(root.clone());
        }
    }

    while let Some(sp) = queue.pop_front() {
        if let Some(info) = all_infos.get(&sp) {
            for r in &info.references {
                if live.insert(r.clone()) {
                    queue.push_back(r.clone());
                }
            }
            if config.keep_derivations {
                if let Some(drv) = &info.deriver {
                    if live.insert(drv.clone()) {
                        queue.push_back(drv.clone());
                    }
                }
            }
            if config.keep_outputs {
                if let Some(outs) = outputs_by_deriver.get(&sp) {
                    for out in outs {
                        if live.insert(out.clone()) {
                            queue.push_back(out.clone());
                        }
                    }
                }
            }
        }
    }

    // Build dead registered subgraph and sort in reverse topological order
    // (dependents before dependencies) so SQLite `ON DELETE RESTRICT` holds.
    let mut dead_infos: BTreeMap<StorePath, ValidPathInfo> = BTreeMap::new();
    for (sp, info) in &all_infos {
        if !live.contains(sp) {
            dead_infos.insert(sp.clone(), info.clone());
        }
    }

    // Group dead paths into strongly connected components so mutual cycles in
    // dead subgraphs are deleted atomically while preserving reverse-topo order.
    let dead_batches = reverse_topo_sccs(&dead_infos);

    // Also discover orphaned unregistered store paths in `physical_store_dir`.
    let mut unregistered_dead: Vec<StorePath> = Vec::new();
    if config.physical_store_dir.is_dir() {
        if let Ok(entries) = fs::read_dir(&config.physical_store_dir) {
            for entry in entries.flatten() {
                let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
                    continue;
                };
                if name.starts_with('.') || name.ends_with(".lock") || name.ends_with(".chroot") {
                    continue;
                }
                let Ok(sp) =
                    StorePath::parse_in(&config.store_dir, &format!("{}/{name}", config.store_dir))
                else {
                    continue;
                };
                if !live.contains(&sp) && !all_infos.contains_key(&sp) {
                    unregistered_dead.push(sp);
                }
            }
        }
    }
    unregistered_dead.sort();

    let mut report = GcReport {
        roots,
        live_paths: live.clone(),
        deleted_paths: Vec::new(),
        bytes_freed: 0,
        dry_run: config.dry_run,
    };

    if config.dry_run {
        for batch in dead_batches {
            for sp in batch {
                let phys = config.physical_store_dir.join(sp.base_name());
                let size = physical_size_or_nar(&phys, dead_infos.get(&sp).map(|i| i.nar_size));
                report.bytes_freed = report.bytes_freed.saturating_add(size);
                report.deleted_paths.push(sp);
            }
        }
        for sp in unregistered_dead {
            let phys = config.physical_store_dir.join(sp.base_name());
            let size = physical_size_or_nar(&phys, None);
            report.bytes_freed = report.bytes_freed.saturating_add(size);
            report.deleted_paths.push(sp);
        }
        return Ok(report);
    }

    let mut conn = if db_path.exists() {
        Some(open_rw_connection(&db_path)?)
    } else {
        None
    };

    let mut reached_max = false;

    for batch in dead_batches {
        if let Some(limit) = config.max_freed {
            if report.bytes_freed >= limit {
                reached_max = true;
                break;
            }
        }

        // Double-check invariant: NEVER delete anything in `live`.
        if batch.iter().any(|sp| report.live_paths.contains(sp)) {
            continue;
        }

        if let Some(conn) = conn.as_mut() {
            let ids: Vec<i64> = batch
                .iter()
                .filter_map(|sp| id_by_path.get(sp).copied())
                .collect();
            if !ids.is_empty() && !delete_db_batch_if_unreferenced(conn, &ids)? {
                // A live or remaining referrer still points to this batch; skip safely.
                continue;
            }
        }

        for sp in batch {
            let phys = config.physical_store_dir.join(sp.base_name());
            let size = physical_size_or_nar(&phys, dead_infos.get(&sp).map(|i| i.nar_size));
            remove_path_force(&phys)?;
            report.bytes_freed = report.bytes_freed.saturating_add(size);
            report.deleted_paths.push(sp);
        }
    }

    if !reached_max {
        for sp in unregistered_dead {
            if let Some(limit) = config.max_freed {
                if report.bytes_freed >= limit {
                    break;
                }
            }
            if report.live_paths.contains(&sp) {
                continue;
            }
            let phys = config.physical_store_dir.join(sp.base_name());
            let size = physical_size_or_nar(&phys, None);
            remove_path_force(&phys)?;
            report.bytes_freed = report.bytes_freed.saturating_add(size);
            report.deleted_paths.push(sp);
        }
    }

    if config.prune_dead_auto_roots {
        for link in dead_auto_links {
            let _ = fs::remove_file(link);
        }
    }

    Ok(report)
}

fn open_rw_connection(db_path: &Path) -> StoreResult<Connection> {
    let conn = Connection::open(db_path)?;
    conn.busy_timeout(Duration::from_secs(5))?;
    conn.execute_batch("PRAGMA foreign_keys = ON;")?;
    Ok(conn)
}

fn load_graph_rw(
    conn: &Connection,
    store_dir: &str,
) -> StoreResult<(BTreeMap<StorePath, ValidPathInfo>, HashMap<StorePath, i64>)> {
    let mut stmt = conn.prepare(
        "SELECT id, path, hash, registrationTime, deriver, narSize, ultimate, sigs, ca \
         FROM ValidPaths",
    )?;
    let mut by_id: HashMap<i64, ValidPathInfo> = HashMap::new();
    let mut id_by_path: HashMap<StorePath, i64> = HashMap::new();
    let mut rows = stmt.query([])?;
    while let Some(row) = rows.next()? {
        let id: i64 = row.get(0)?;
        let path_str: String = row.get(1)?;
        let path = StorePath::parse_in(store_dir, &path_str)?;
        let hash_str: String = row.get(2)?;
        let nar_hash = StoreHash::parse(&hash_str).map_err(StoreError::InvalidData)?;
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
                Some(crate::ContentAddress::parse(s).map_err(StoreError::InvalidData)?)
            }
            _ => None,
        };

        id_by_path.insert(path.clone(), id);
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
    drop(rows);
    drop(stmt);

    let id_to_path: HashMap<i64, StorePath> = by_id
        .iter()
        .map(|(&id, info)| (id, info.path.clone()))
        .collect();
    let mut ref_stmt = conn.prepare("SELECT referrer, reference FROM Refs")?;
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

    let infos = by_id
        .into_values()
        .map(|info| (info.path.clone(), info))
        .collect();
    Ok((infos, id_by_path))
}

/// Atomically delete `ids` from `Refs` and `ValidPaths` ONLY IF zero referrers
/// outside `ids` reference any id in `ids`.
fn delete_db_batch_if_unreferenced(conn: &mut Connection, ids: &[i64]) -> StoreResult<bool> {
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let ph = placeholders(ids.len());

    // Safety guard: verify no external referrer points to any path in `ids`.
    let check_sql = format!(
        "SELECT COUNT(*) FROM Refs WHERE reference IN ({ph}) AND referrer NOT IN ({ph})"
    );
    let mut check_params = Vec::with_capacity(ids.len() * 2);
    check_params.extend_from_slice(ids);
    check_params.extend_from_slice(ids);
    let ext_referrers: i64 = tx.query_row(&check_sql, params_from_iter(check_params), |r| {
        r.get(0)
    })?;
    if ext_referrers > 0 {
        return Ok(false);
    }

    // Clear outgoing references first (handles self-references and internal SCC cycles).
    let del_refs_sql = format!("DELETE FROM Refs WHERE referrer IN ({ph})");
    tx.execute(&del_refs_sql, params_from_iter(ids.iter()))?;

    // Clear auxiliary ExternalRefs table if present.
    let has_ext: i64 = tx.query_row(
        "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='ExternalRefs'",
        [],
        |r| r.get(0),
    )?;
    if has_ext > 0 {
        let del_ext_sql = format!("DELETE FROM ExternalRefs WHERE referrer IN ({ph})");
        tx.execute(&del_ext_sql, params_from_iter(ids.iter()))?;
    }

    let del_paths_sql = format!("DELETE FROM ValidPaths WHERE id IN ({ph})");
    tx.execute(&del_paths_sql, params_from_iter(ids.iter()))?;

    tx.commit()?;
    Ok(true)
}

fn placeholders(n: usize) -> String {
    let mut s = String::with_capacity(n.saturating_mul(2));
    for i in 0..n {
        if i > 0 {
            s.push(',');
        }
        s.push('?');
    }
    s
}

/// Compute strongly connected components of `dead_infos` in reverse-topological
/// order (dependent components BEFORE dependency components).
///
/// For acyclic graphs (the common case), every batch has length 1 and matches
/// `topo_sort_paths(dead_infos).into_iter().rev()`.
fn reverse_topo_sccs(dead_infos: &BTreeMap<StorePath, ValidPathInfo>) -> Vec<Vec<StorePath>> {
    if dead_infos.is_empty() {
        return Vec::new();
    }
    let paths: Vec<StorePath> = dead_infos.keys().cloned().collect();
    let idx_by_path: HashMap<&StorePath, usize> =
        paths.iter().enumerate().map(|(i, p)| (p, i)).collect();
    let n = paths.len();

    let adj: Vec<Vec<usize>> = paths
        .iter()
        .enumerate()
        .map(|(i, p)| {
            dead_infos[p]
                .references
                .iter()
                .filter_map(|r| idx_by_path.get(r).copied())
                .filter(|&j| j != i)
                .collect()
        })
        .collect();

    // Iterative Tarjan's SCC algorithm: Tarjan emits SCCs in reverse
    // post-order of dependencies (sinks/dependencies first, roots/dependents last),
    // so reversing the SCC list gives dependents BEFORE dependencies!
    let mut index_counter = 0usize;
    let mut indices = vec![usize::MAX; n];
    let mut lowlink = vec![0usize; n];
    let mut on_stack = vec![false; n];
    let mut tarjan_stack = Vec::new();
    let mut sccs: Vec<Vec<StorePath>> = Vec::new();

    for start in 0..n {
        if indices[start] != usize::MAX {
            continue;
        }
        let mut call_stack: Vec<(usize, usize)> = vec![(start, 0)];
        indices[start] = index_counter;
        lowlink[start] = index_counter;
        index_counter += 1;
        tarjan_stack.push(start);
        on_stack[start] = true;

        while let Some((u, edge_idx)) = call_stack.last_mut() {
            let u = *u;
            if *edge_idx < adj[u].len() {
                let v = adj[u][*edge_idx];
                *edge_idx += 1;
                if indices[v] == usize::MAX {
                    indices[v] = index_counter;
                    lowlink[v] = index_counter;
                    index_counter += 1;
                    tarjan_stack.push(v);
                    on_stack[v] = true;
                    call_stack.push((v, 0));
                } else if on_stack[v] {
                    lowlink[u] = lowlink[u].min(indices[v]);
                }
            } else {
                call_stack.pop();
                if let Some(&(parent, _)) = call_stack.last() {
                    lowlink[parent] = lowlink[parent].min(lowlink[u]);
                }
                if lowlink[u] == indices[u] {
                    let mut comp = Vec::new();
                    while let Some(w) = tarjan_stack.pop() {
                        on_stack[w] = false;
                        comp.push(paths[w].clone());
                        if w == u {
                            break;
                        }
                    }
                    comp.sort();
                    sccs.push(comp);
                }
            }
        }
    }

    // If all SCCs are singletons, align exact order with reverse `topo_sort_paths`.
    if sccs.iter().all(|c| c.len() == 1) {
        return topo_sort_paths(dead_infos)
            .into_iter()
            .rev()
            .map(|p| vec![p])
            .collect();
    }

    sccs.reverse();
    sccs
}

fn physical_size_or_nar(path: &Path, nar_size: Option<u64>) -> u64 {
    if let Some(sz) = nar_size.filter(|&s| s > 0) {
        return sz;
    }
    compute_disk_size(path)
}

fn compute_disk_size(path: &Path) -> u64 {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return 0;
    };
    if !meta.file_type().is_dir() {
        return meta.len();
    }
    let mut total = 0u64;
    let mut stack = vec![path.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let p = entry.path();
            let Ok(m) = fs::symlink_metadata(&p) else {
                continue;
            };
            if m.file_type().is_dir() {
                stack.push(p);
            } else {
                total = total.saturating_add(m.len());
            }
        }
    }
    total
}

/// Safely remove a store object (file, symlink, or read-only canonicalized
/// directory tree) without ever following symlinks.
pub fn remove_path_force(path: &Path) -> io::Result<()> {
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e),
    };
    if !meta.file_type().is_dir() {
        if !meta.file_type().is_symlink() {
            let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
        }
        return fs::remove_file(path);
    }

    // Make directories writable before removing children so 0o555/0o444 store
    // trees delete cleanly.
    let mut stack = vec![path.to_path_buf()];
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
    fs::remove_dir_all(path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_nix_size_suffixes() {
        assert_eq!(parse_size("0").unwrap(), 0);
        assert_eq!(parse_size("512").unwrap(), 512);
        assert_eq!(parse_size("4K").unwrap(), 4 * 1024);
        assert_eq!(parse_size("4KiB").unwrap(), 4 * 1024);
        assert_eq!(parse_size("10M").unwrap(), 10 * 1024 * 1024);
        assert_eq!(parse_size("2G").unwrap(), 2 * 1024 * 1024 * 1024);
        assert_eq!(parse_size("1T").unwrap(), 1024u64.pow(4));
        assert!(parse_size("").is_err());
        assert!(parse_size("10X").is_err());
        assert!(parse_size("-5").is_err());
    }
}

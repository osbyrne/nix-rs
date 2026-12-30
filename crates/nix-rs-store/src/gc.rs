//! Native Nix store garbage collection: advisory exclusive `gc.lock`, GC root
//! discovery, CSR `StoreGraph` transitive live marking, single-pass Tarjan SCC
//! reverse-topological decomposition, crash-safe `.trash/` move-before-commit,
//! batched SQLite deletions, and safe physical tree removal.

use crate::graph::{PathId, StoreGraph};
use crate::layout::{detect_external_refs_table, StoreLayout};
use crate::util::{lexical_normalize, sql_placeholders};
use crate::{LocalStoreReader, StoreConfig, StoreError, StoreResult};
use nix_rs_core::StorePath;
use rusqlite::{params_from_iter, Connection, TransactionBehavior};
use std::collections::BTreeSet;
use std::env;
use std::fs;
use std::io;
use std::os::unix::fs::PermissionsExt;
use std::path::{Component, Path, PathBuf};
use std::time::Duration;

/// Maximum dead paths deleted per SQLite transaction. Kept <= 250 so the
/// `reference IN (?,...) AND referrer NOT IN (?,...)` guard stays well below
/// SQLite's bind-parameter limit (999).
use crate::limits::GC_DB_BATCH_SIZE;

/// Configuration for running garbage collection on a local Nix store.
#[derive(Clone, Debug)]
pub struct GcConfig {
    /// Logical store directory prefix (typically `/nix/store`).
    pub store_dir: String,
    /// Physical filesystem directory holding store objects.
    pub physical_store_dir: PathBuf,
    /// Store state directory holding `db/db.sqlite`, `gc.lock`, `gcroots/`, `profiles/`, `temproots/`.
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
        Self::from_layout(StoreLayout::from_env())
    }

    /// Build configuration for a local chroot store rooted at `root`.
    pub fn with_root(root: &Path, store_dir: Option<String>) -> Self {
        Self::from_layout(StoreLayout::with_root(root, store_dir))
    }

    /// Build configuration from a unified [`StoreLayout`].
    pub fn from_layout(layout: StoreLayout) -> Self {
        Self {
            store_dir: layout.store_dir,
            physical_store_dir: layout.physical_store_dir,
            state_dir: layout.state_dir,
            extra_roots: Vec::new(),
            dry_run: false,
            max_freed: None,
            keep_derivations: false,
            keep_outputs: false,
            prune_dead_auto_roots: true,
        }
    }

    /// Derive the [`StoreLayout`] corresponding to this GC configuration.
    pub fn layout(&self) -> StoreLayout {
        StoreLayout::new(
            self.store_dir.clone(),
            self.physical_store_dir.clone(),
            self.state_dir.clone(),
        )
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
    let split = s.find(|c: char| !c.is_ascii_digit()).unwrap_or(s.len());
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

fn discover_roots_internal(config: &GcConfig) -> StoreResult<(BTreeSet<StorePath>, Vec<PathBuf>)> {
    let mut roots = BTreeSet::new();
    let mut dead_auto_links = Vec::new();

    let canonical_phys = match fs::canonicalize(&config.physical_store_dir) {
        Ok(dir) => Some(dir),
        Err(e) if e.kind() == io::ErrorKind::NotFound => None,
        Err(e) => return Err(e.into()),
    };
    let matcher = StorePathMatcher {
        store_dir: &config.store_dir,
        physical_store_dir: &config.physical_store_dir,
        canonical_phys: canonical_phys.as_deref(),
    };

    let auto_dir = config.state_dir.join("gcroots").join("auto");
    let gcroots_dir = config.state_dir.join("gcroots");
    if gcroots_dir.try_exists()? {
        scan_root_tree(
            &gcroots_dir,
            Some(&auto_dir),
            &matcher,
            &mut roots,
            &mut dead_auto_links,
        )?;
    }

    let profiles_dir = config.state_dir.join("profiles");
    if profiles_dir.try_exists()? {
        scan_root_tree(
            &profiles_dir,
            None,
            &matcher,
            &mut roots,
            &mut dead_auto_links,
        )?;
    }

    let temproots_dir = config.state_dir.join("temproots");
    if temproots_dir.try_exists()? {
        scan_temproots(&temproots_dir, &matcher, &mut roots)?;
    }

    for extra in &config.extra_roots {
        let metadata = match fs::symlink_metadata(extra) {
            Ok(meta) => Some(meta),
            Err(e) if e.kind() == io::ErrorKind::NotFound => None,
            Err(e) => return Err(e.into()),
        };
        if let Some(meta) = metadata {
            if meta.file_type().is_symlink() {
                if let Some(sp) = resolve_symlink_to_store_path(extra, &matcher)? {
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

fn resolve_symlink_to_store_path(
    start: &Path,
    matcher: &StorePathMatcher<'_>,
) -> io::Result<Option<StorePath>> {
    let mut cur = if start.is_absolute() {
        lexical_normalize(start)
    } else {
        let cwd = env::current_dir()?;
        lexical_normalize(&cwd.join(start))
    };

    use crate::limits::MAX_HOPS;
    for _ in 0..MAX_HOPS {
        if let Some(sp) = matcher.extract(&cur) {
            return Ok(Some(sp));
        }
        let meta = match fs::symlink_metadata(&cur) {
            Ok(meta) => meta,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e),
        };
        if !meta.file_type().is_symlink() {
            // Check canonicalized parent in case a parent directory itself is a symlink into the store.
            if let (Some(parent), Some(name)) = (cur.parent(), cur.file_name()) {
                let canon_parent = fs::canonicalize(parent)?;
                if let Some(sp) = matcher.extract(&canon_parent.join(name)) {
                    return Ok(Some(sp));
                }
            }
            return Ok(None);
        }
        let target = fs::read_link(&cur)?;
        cur = if target.is_absolute() {
            lexical_normalize(&target)
        } else {
            let parent = cur.parent().unwrap_or_else(|| Path::new("/"));
            lexical_normalize(&parent.join(target))
        };
    }
    matcher
        .extract(&cur)
        .map(Some)
        .ok_or_else(|| io::Error::other("GC root symlink hop limit exceeded"))
}

fn scan_root_tree(
    dir: &Path,
    auto_dir: Option<&Path>,
    matcher: &StorePathMatcher<'_>,
    roots: &mut BTreeSet<StorePath>,
    dead_auto_links: &mut Vec<PathBuf>,
) -> StoreResult<()> {
    let mut remaining = crate::limits::GC_ROOT_ENTRIES;
    let mut stack = vec![dir.to_path_buf()];
    while let Some(cur_dir) = stack.pop() {
        let entries = match fs::read_dir(&cur_dir) {
            Ok(e) => e,
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(e) => return Err(StoreError::Io(e)),
        };
        for entry in entries {
            remaining = remaining
                .checked_sub(1)
                .ok_or_else(|| StoreError::InvalidData("too many GC root entries".into()))?;
            let entry = entry?;
            let path = entry.path();
            let ft = entry.file_type()?;
            if ft.is_symlink() {
                if let Some(sp) = resolve_symlink_to_store_path(&path, matcher)? {
                    roots.insert(sp);
                } else if auto_dir.is_some_and(|ad| path.starts_with(ad)) {
                    // Indirect auto-root whose target no longer exists.
                    let target = fs::read_link(&path)?;
                    let resolved = if target.is_absolute() {
                        target
                    } else {
                        cur_dir.join(target)
                    };
                    match fs::symlink_metadata(&resolved) {
                        Ok(_) => (),
                        Err(e) if e.kind() == io::ErrorKind::NotFound => dead_auto_links.push(path),
                        Err(e) => return Err(e.into()),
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
        Err(e) => return Err(StoreError::Io(e)),
    };
    for entry in entries {
        let entry = entry?;
        let path = entry.path();
        if !entry.file_type()?.is_file() {
            continue;
        }
        let bytes = match fs::read(&path) {
            Ok(bytes) => bytes,
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(e) => return Err(e.into()),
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
/// - Acquires an exclusive advisory `flock` on `<state_dir>/gc.lock` during
///   non-dry-run collection so concurrent `copy`/`realize`/`import_paths`
///   writers cannot race with GC.
/// - Never deletes any discovered live GC root or any path in its transitive
///   `Refs` closure.
/// - Uses a compact CSR [`StoreGraph`] with single-pass iterative Tarjan SCC
///   decomposition in reverse-topological order (dependents before
///   dependencies).
/// - Crash-safe deletion: moves dead paths into `<physical_store_dir>/.trash/`
///   before committing batched SQLite deletions (restoring from `.trash` if the
///   commit fails), then unlinks trashed entries after commit.
/// - In `dry_run` mode, opens SQLite read-only and never modifies files or rows.
pub fn collect_garbage(config: &GcConfig) -> StoreResult<GcReport> {
    if config.dry_run && config.max_freed.is_some() {
        return Err(StoreError::InvalidData(
            "--max cannot be combined with --dry-run".into(),
        ));
    }

    let layout = config.layout();
    let _gc_lock = if config.dry_run {
        None
    } else {
        Some(layout.lock_exclusive()?)
    };

    let (roots, dead_auto_links) = discover_roots_internal(config)?;
    let db_path = config.db_path();

    // Load the store graph directly into CSR layout (`PathId(u32)`).
    let (graph, mut rw_conn, has_external_refs) = if db_path.try_exists()? {
        if config.dry_run {
            let reader = LocalStoreReader::open(StoreConfig::new(&config.store_dir, &db_path))?;
            let g = reader.load_graph()?;
            (g, None, false)
        } else {
            let conn = open_rw_connection(&db_path)?;
            let has_ext = detect_external_refs_table(&conn)?;
            let g = StoreGraph::load_from_sqlite(&conn, &config.store_dir)?;
            (g, Some(conn), has_ext)
        }
    } else {
        (StoreGraph::empty(), None, false)
    };

    // Map discovered roots into `PathId`s and mark the transitive live closure in O(|V|+|E|).
    let root_ids: Vec<PathId> = roots.iter().filter_map(|r| graph.find(r)).collect();
    let live_mask = graph.mark_live(&root_ids, config.keep_derivations, config.keep_outputs);

    // Build `live_paths` report set (all live DB paths plus any root absent from DB).
    let mut live_paths: BTreeSet<StorePath> = roots.clone();
    for (idx, &is_live) in live_mask.iter().enumerate() {
        if is_live {
            live_paths.insert(graph.path(PathId::from_index(idx)).clone());
        }
    }

    for (from, target) in &graph.external {
        if live_mask[from.index()] {
            live_paths.insert(target.clone());
        }
    }

    // Single-pass Tarjan SCC decomposition of dead nodes in reverse-topological order.
    let dead_mask: Vec<bool> = live_mask.iter().map(|&l| !l).collect();
    let dead_sccs = graph.reverse_topo_sccs(&dead_mask);

    // Discover orphaned unregistered store paths in `physical_store_dir`.
    let mut unregistered_dead: Vec<StorePath> = Vec::new();
    if config.physical_store_dir.try_exists()? {
        for entry in fs::read_dir(&config.physical_store_dir)? {
            let entry = entry?;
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
            if !live_paths.contains(&sp) && graph.find(&sp).is_none() {
                if unregistered_dead.len() >= crate::limits::TREE_ITEMS {
                    return Err(StoreError::InvalidData("GC orphan limit exceeded".into()));
                }
                unregistered_dead.push(sp);
            }
        }
    }
    unregistered_dead.sort();

    let mut report = GcReport {
        roots,
        live_paths,
        deleted_paths: Vec::new(),
        bytes_freed: 0,
        dry_run: config.dry_run,
    };

    if config.dry_run {
        for scc in dead_sccs {
            for pid in scc {
                let sp = graph.path(pid);
                let phys = config.physical_store_dir.join(sp.base_name());
                let size = physical_size_or_nar(&phys, Some(graph.nar_size(pid)))?;
                report.bytes_freed = report.bytes_freed.saturating_add(size);
                report.deleted_paths.push(sp.clone());
            }
        }
        for sp in unregistered_dead {
            let phys = config.physical_store_dir.join(sp.base_name());
            let size = physical_size_or_nar(&phys, None)?;
            report.bytes_freed = report.bytes_freed.saturating_add(size);
            report.deleted_paths.push(sp);
        }
        return Ok(report);
    }

    // Prepare crash-safe trash directory and sweep any leftover entries from a prior crash.
    let trash_dir = layout.trash_dir();
    if trash_dir.try_exists()? {
        sweep_trash_dir(&trash_dir, config, &graph, &report.live_paths)?;
    }

    let mut reached_max = false;

    // Group dead SCCs into SQLite deletion batches (never splitting an SCC and
    // preserving reverse-topological order so dependents precede dependencies).
    let mut scc_idx = 0usize;
    while scc_idx < dead_sccs.len() {
        if let Some(limit) = config.max_freed {
            if report.bytes_freed >= limit {
                reached_max = true;
                break;
            }
        }

        // Accumulate consecutive SCCs into a single DB batch.
        let mut batch_sccs: Vec<&[PathId]> = Vec::new();
        let mut batch_len = 0usize;
        let mut projected_bytes = report.bytes_freed;

        while scc_idx < dead_sccs.len() {
            let scc = &dead_sccs[scc_idx];
            if batch_len > 0 && batch_len + scc.len() > GC_DB_BATCH_SIZE {
                break;
            }
            if let Some(limit) = config.max_freed {
                if batch_len > 0 && projected_bytes >= limit {
                    break;
                }
            }
            // Double-check invariant: NEVER delete anything in `live_paths`.
            if scc
                .iter()
                .any(|&pid| report.live_paths.contains(graph.path(pid)))
            {
                scc_idx += 1;
                continue;
            }
            for &pid in scc {
                let sp = graph.path(pid);
                let phys = config.physical_store_dir.join(sp.base_name());
                let sz = physical_size_or_nar(&phys, Some(graph.nar_size(pid)))?;
                projected_bytes = projected_bytes.saturating_add(sz);
            }
            batch_sccs.push(scc.as_slice());
            batch_len += scc.len();
            scc_idx += 1;

            if let Some(limit) = config.max_freed {
                if projected_bytes >= limit {
                    break;
                }
            }
        }

        if batch_sccs.is_empty() {
            continue;
        }

        let flat_pids: Vec<PathId> = batch_sccs.iter().flat_map(|s| s.iter().copied()).collect();
        let db_ids: Vec<i64> = flat_pids.iter().map(|&pid| graph.db_id(pid)).collect();

        // Try deleting the entire chunk in a single atomic transaction; if an
        // unexpected external referrer blocks the whole chunk, fall back to
        // individual SCCs within the chunk so unreferenced SCCs still succeed.
        let deletable_pids = if let Some(conn) = rw_conn.as_mut() {
            if check_db_batch_unreferenced(conn, &db_ids)? {
                vec![flat_pids]
            } else {
                // Fall back to per-SCC checks within this chunk.
                let mut ok_groups = Vec::new();
                for scc in batch_sccs {
                    let scc_ids: Vec<i64> = scc.iter().map(|&pid| graph.db_id(pid)).collect();
                    if check_db_batch_unreferenced(conn, &scc_ids)? {
                        ok_groups.push(scc.to_vec());
                    }
                }
                ok_groups
            }
        } else {
            vec![flat_pids]
        };

        for group in deletable_pids {
            if group.is_empty() {
                continue;
            }
            // Compute sizes before moving to trash.
            let mut items: Vec<(PathId, StorePath, PathBuf, PathBuf, u64)> =
                Vec::with_capacity(group.len());
            for pid in group {
                let sp = graph.path(pid).clone();
                let phys = config.physical_store_dir.join(sp.base_name());
                let trashed = trash_dir.join(sp.base_name());
                let size = physical_size_or_nar(&phys, Some(graph.nar_size(pid)))?;
                items.push((pid, sp, phys, trashed, size));
            }

            // Step 1: Atomically move dead paths into `.trash/` BEFORE DB commit.
            ensure_trash_dir(&trash_dir)?;
            let mut moved: Vec<(PathBuf, PathBuf, Option<u32>)> = Vec::with_capacity(items.len());
            let mut move_err: Option<io::Error> = None;
            for (_, _, phys, trashed, _) in &items {
                match move_to_trash(phys, trashed) {
                    Ok(Some(orig_mode)) => moved.push((phys.clone(), trashed.clone(), orig_mode)),
                    Ok(None) => {} // already absent on disk
                    Err(e) => {
                        move_err = Some(e);
                        break;
                    }
                }
            }
            if let Some(err) = move_err {
                rollback_from_trash(&moved)?;
                return Err(StoreError::Io(err));
            }

            // Step 2: Commit batched SQLite deletion. If commit fails or an
            // external referrer appeared, restore moved paths from `.trash/`.
            if let Some(conn) = rw_conn.as_mut() {
                let ids: Vec<i64> = items
                    .iter()
                    .map(|(pid, _, _, _, _)| graph.db_id(*pid))
                    .collect();
                match delete_db_batch_if_unreferenced(conn, &ids, has_external_refs) {
                    Ok(true) => {}
                    Ok(false) => {
                        rollback_from_trash(&moved)?;
                        continue;
                    }
                    Err(err) => {
                        rollback_from_trash(&moved)?;
                        return Err(err);
                    }
                }
            }

            // Step 3: DB commit succeeded — permanently unlink trashed paths.
            for (_, sp, _, trashed, size) in items {
                assert!(!report.roots.contains(&sp) && !report.live_paths.contains(&sp));
                remove_path_force(&trashed)?;
                report.bytes_freed = report.bytes_freed.saturating_add(size);
                report.deleted_paths.push(sp);
            }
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
            let size = physical_size_or_nar(&phys, None)?;
            ensure_trash_dir(&trash_dir)?;
            let trashed = trash_dir.join(sp.base_name());
            if move_to_trash(&phys, &trashed)?.is_some() {
                assert!(!report.roots.contains(&sp) && !report.live_paths.contains(&sp));
                remove_path_force(&trashed)?;
            }
            report.bytes_freed = report.bytes_freed.saturating_add(size);
            report.deleted_paths.push(sp);
        }
    }

    // Remove `.trash/` directory if empty.
    match fs::remove_dir(&trash_dir) {
        Ok(()) => (),
        Err(e) if e.kind() == io::ErrorKind::NotFound => (),
        Err(e) => return Err(e.into()),
    }

    if config.prune_dead_auto_roots {
        for link in dead_auto_links {
            match fs::remove_file(link) {
                Ok(()) => (),
                Err(e) if e.kind() == io::ErrorKind::NotFound => (),
                Err(e) => return Err(e.into()),
            }
        }
    }

    Ok(report)
}

fn ensure_trash_dir(trash_dir: &Path) -> io::Result<()> {
    match fs::create_dir(trash_dir) {
        Ok(()) => fs::set_permissions(trash_dir, fs::Permissions::from_mode(0o700))?,
        Err(e)
            if e.kind() == io::ErrorKind::AlreadyExists
                && fs::symlink_metadata(trash_dir)?.is_dir() => {}
        Err(e) => return Err(e),
    }
    Ok(())
}

/// Atomically move `phys` into `trashed` (`<store>/.trash/<base>`).
/// Returns `Ok(None)` if `phys` was already absent, or `Ok(Some(orig_dir_mode))`
/// if moved (with `Some(mode)` recording the original directory mode when a
/// read-only directory was temporarily made writable for cross-parent `rename`).
fn move_to_trash(phys: &Path, trashed: &Path) -> io::Result<Option<Option<u32>>> {
    let meta = match fs::symlink_metadata(phys) {
        Ok(m) => m,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    remove_path_force(trashed)?;
    let orig_dir_mode = if meta.file_type().is_dir() {
        let mode = meta.permissions().mode() & 0o7777;
        if mode & 0o200 == 0 {
            fs::set_permissions(phys, fs::Permissions::from_mode(mode | 0o700))?;
            Some(mode)
        } else {
            None
        }
    } else {
        None
    };
    match fs::rename(phys, trashed) {
        Ok(()) => Ok(Some(orig_dir_mode)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => {
            if let Some(mode) = orig_dir_mode {
                fs::set_permissions(phys, fs::Permissions::from_mode(mode))?;
            }
            Err(e)
        }
    }
}

fn rollback_from_trash(moved: &[(PathBuf, PathBuf, Option<u32>)]) -> io::Result<()> {
    let mut result = Ok(());
    for (orig, trashed, orig_dir_mode) in moved.iter().rev() {
        let restored = fs::rename(trashed, orig).and_then(|()| match orig_dir_mode {
            Some(mode) => fs::set_permissions(orig, fs::Permissions::from_mode(*mode)),
            None => Ok(()),
        });
        result = result.and(restored);
    }
    result
}

fn sweep_trash_dir(
    trash_dir: &Path,
    config: &GcConfig,
    graph: &StoreGraph,
    live: &BTreeSet<StorePath>,
) -> io::Result<()> {
    if !fs::symlink_metadata(trash_dir)?.is_dir() {
        return Err(io::Error::other("invalid GC trash directory"));
    }
    for entry in fs::read_dir(trash_dir)? {
        let entry = entry?;
        let name = entry.file_name();
        let sp = name.to_str().and_then(|base| {
            StorePath::parse_in(&config.store_dir, &format!("{}/{base}", config.store_dir)).ok()
        });
        if let Some(sp) = sp {
            // A crash between rename and commit leaves the old DB row in
            // place. Restore the object before considering it for collection.
            if live.contains(&sp) || graph.find(&sp).is_some() {
                let dest = config.physical_store_dir.join(&name);
                match fs::symlink_metadata(&dest) {
                    Err(e) if e.kind() == io::ErrorKind::NotFound => {
                        fs::rename(entry.path(), &dest)?;
                        if fs::symlink_metadata(&dest)?.is_dir() {
                            fs::set_permissions(dest, fs::Permissions::from_mode(0o555))?;
                        }
                    }
                    Ok(_) => {
                        return Err(io::Error::other(
                            "GC recovery found conflicting store objects",
                        ))
                    }
                    Err(e) => return Err(e),
                }
                continue;
            }
            assert!(!live.contains(&sp) && graph.find(&sp).is_none());
        }
        remove_path_force(&entry.path())?;
    }
    Ok(())
}

fn open_rw_connection(db_path: &Path) -> StoreResult<Connection> {
    let conn = Connection::open(db_path)?;
    conn.busy_timeout(Duration::from_secs(5))?;
    conn.execute_batch("PRAGMA foreign_keys = ON;")?;
    Ok(conn)
}

fn check_db_batch_unreferenced(conn: &Connection, ids: &[i64]) -> StoreResult<bool> {
    if ids.is_empty() {
        return Ok(true);
    }
    let ph = sql_placeholders(ids.len());
    let check_sql =
        format!("SELECT COUNT(*) FROM Refs WHERE reference IN ({ph}) AND referrer NOT IN ({ph})");
    let mut check_params = Vec::with_capacity(ids.len() * 2);
    check_params.extend_from_slice(ids);
    check_params.extend_from_slice(ids);
    let ext_referrers: i64 =
        conn.query_row(&check_sql, params_from_iter(check_params), |r| r.get(0))?;
    Ok(ext_referrers == 0)
}

/// Atomically delete `ids` from `Refs`, `ExternalRefs` (when present), and
/// `ValidPaths` ONLY IF zero referrers outside `ids` reference any id in `ids`.
fn delete_db_batch_if_unreferenced(
    conn: &mut Connection,
    ids: &[i64],
    has_external_refs: bool,
) -> StoreResult<bool> {
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let ph = sql_placeholders(ids.len());

    // Safety guard: verify no external referrer points to any path in `ids`.
    let check_sql =
        format!("SELECT COUNT(*) FROM Refs WHERE reference IN ({ph}) AND referrer NOT IN ({ph})");
    let mut check_params = Vec::with_capacity(ids.len() * 2);
    check_params.extend_from_slice(ids);
    check_params.extend_from_slice(ids);
    let ext_referrers: i64 =
        tx.query_row(&check_sql, params_from_iter(check_params), |r| r.get(0))?;
    if ext_referrers > 0 {
        return Ok(false);
    }

    assert_eq!(ext_referrers, 0);
    // Clear outgoing references first (handles self-references and internal SCC cycles).
    let del_refs_sql = format!("DELETE FROM Refs WHERE referrer IN ({ph})");
    tx.execute(&del_refs_sql, params_from_iter(ids.iter()))?;

    if has_external_refs {
        let del_ext_sql = format!("DELETE FROM ExternalRefs WHERE referrer IN ({ph})");
        tx.execute(&del_ext_sql, params_from_iter(ids.iter()))?;
    }

    let del_paths_sql = format!("DELETE FROM ValidPaths WHERE id IN ({ph})");
    tx.execute(&del_paths_sql, params_from_iter(ids.iter()))?;

    tx.commit()?;
    Ok(true)
}

fn physical_size_or_nar(path: &Path, nar_size: Option<u64>) -> io::Result<u64> {
    if let Some(sz) = nar_size.filter(|&s| s > 0) {
        return Ok(sz);
    }
    let mut total = 0u64;
    let mut remaining = crate::limits::TREE_ITEMS - 1;
    let mut stack = vec![(path.to_owned(), 0usize)];
    while let Some((path, depth)) = stack.pop() {
        let meta = match fs::symlink_metadata(&path) {
            Ok(meta) => meta,
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(e) => return Err(e),
        };
        if meta.is_dir() {
            if depth >= crate::limits::MAX_TREE_DEPTH {
                return Err(io::Error::other("store tree depth limit exceeded"));
            }
            for entry in fs::read_dir(path)? {
                remaining = remaining
                    .checked_sub(1)
                    .ok_or_else(|| io::Error::other("store tree item limit exceeded"))?;
                stack.push((entry?.path(), depth + 1));
            }
        } else {
            total = total.saturating_add(meta.len());
        }
    }
    Ok(total)
}

/// Safely remove a store object (file, symlink, or read-only canonicalized
/// directory tree) without ever following symlinks.
pub fn remove_path_force(path: &Path) -> io::Result<()> {
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e),
    };
    if !meta.is_dir() {
        return fs::remove_file(path);
    }

    // Only directories need write permission for unlink. Changing a file's
    // mode would also mutate any live hardlinks to it.
    let mut stack = vec![(path.to_path_buf(), 0usize)];
    let mut remaining = crate::limits::TREE_ITEMS - 1;
    while let Some((dir, depth)) = stack.pop() {
        if depth >= crate::limits::MAX_TREE_DEPTH {
            return Err(io::Error::other("cleanup depth limit exceeded"));
        }
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))?;
        for entry in fs::read_dir(&dir)? {
            let entry = entry?;
            remaining = remaining
                .checked_sub(1)
                .ok_or_else(|| io::Error::other("cleanup item limit exceeded"))?;
            if entry.file_type()?.is_dir() {
                stack.push((entry.path(), depth + 1));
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

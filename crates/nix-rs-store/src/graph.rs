//! Compact Compressed Sparse Row (CSR) store dependency graph indexed by
//! [`PathId`] (`u32`) for fast, low-allocation GC marking, transitive closure
//! sizing, topological sorting, and single-pass Tarjan SCC decomposition.

use crate::db::{StoreError, StoreResult};
use crate::path_info::ValidPathInfo;
use nix_rs_core::StorePath;
use rusqlite::Connection;
use rustc_hash::FxHashMap;
use std::collections::BTreeMap;

/// Compact dense node index into a [`StoreGraph`].
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct PathId(pub u32);

impl PathId {
    pub(crate) fn from_index(index: usize) -> Self {
        let Ok(id) = u32::try_from(index) else {
            unreachable!("store graph exceeds u32")
        };
        Self(id)
    }

    #[inline]
    pub const fn index(self) -> usize {
        self.0 as usize
    }
}

/// Compressed Sparse Row (CSR) representation of a Nix store reference graph.
///
/// Nodes are sorted in ascending [`StorePath`] order so `PathId(i)` matches
/// canonical lexicographical order, and every node's outgoing adjacency slice
/// `references(u)` is sorted ascending with self-loops removed.
#[derive(Clone, Debug)]
pub struct StoreGraph {
    paths: Vec<StorePath>,
    db_ids: Vec<i64>,
    nar_sizes: Vec<u64>,
    derivers: Vec<Option<PathId>>,
    /// CSR row offsets (`offsets.len() == paths.len() + 1`).
    offsets: Vec<u32>,
    /// Flat outgoing reference edges indexed by `offsets`.
    edges: Vec<PathId>,
    /// References into a backing store that have no local database row.
    pub(crate) external: Vec<(PathId, StorePath)>,
}

impl StoreGraph {
    /// Construct an empty store graph.
    pub fn empty() -> Self {
        Self {
            paths: Vec::new(),
            db_ids: Vec::new(),
            nar_sizes: Vec::new(),
            derivers: Vec::new(),
            offsets: vec![0],
            edges: Vec::new(),
            external: Vec::new(),
        }
    }

    /// Build a CSR [`StoreGraph`] from a `BTreeMap<StorePath, ValidPathInfo>`.
    pub fn from_valid_path_infos(infos: &BTreeMap<StorePath, ValidPathInfo>) -> Self {
        let n = infos.len();
        if n == 0 {
            return Self::empty();
        }
        assert!(
            u32::try_from(n).is_ok(),
            "store graph node count exceeds u32::MAX"
        );

        let mut paths = Vec::with_capacity(n);
        let mut nar_sizes = Vec::with_capacity(n);
        let mut total_edges = 0usize;
        for (sp, info) in infos {
            paths.push(sp.clone());
            nar_sizes.push(info.nar_size);
            total_edges += info.references.len();
        }

        let mut idx_by_path: FxHashMap<&str, PathId> =
            FxHashMap::with_capacity_and_hasher(n, Default::default());
        for (i, sp) in paths.iter().enumerate() {
            idx_by_path.insert(sp.as_str(), PathId::from_index(i));
        }

        let mut derivers = Vec::with_capacity(n);
        let mut offsets = Vec::with_capacity(n + 1);
        let mut edges = Vec::with_capacity(total_edges);
        offsets.push(0);

        for (i, info) in infos.values().enumerate() {
            let drv_id = info
                .deriver
                .as_ref()
                .and_then(|d| idx_by_path.get(d.as_str()).copied());
            derivers.push(drv_id);

            let self_id = PathId::from_index(i);
            // `info.references` is a BTreeSet<StorePath>, already sorted ascending.
            for r in &info.references {
                if let Some(&target) = idx_by_path.get(r.as_str()) {
                    if target != self_id {
                        edges.push(target);
                    }
                }
            }
            offsets.push(
                u32::try_from(edges.len())
                    .unwrap_or_else(|_| unreachable!("store graph edge count exceeds u32::MAX")),
            );
        }

        Self {
            paths,
            db_ids: vec![0; n],
            nar_sizes,
            derivers,
            offsets,
            edges,
            external: Vec::new(),
        }
    }

    /// Load the complete store graph directly from SQLite (`ValidPaths` + `Refs`)
    /// into CSR layout without allocating per-node `BTreeSet<StorePath>` or
    /// `ValidPathInfo` records.
    pub fn load_from_sqlite(conn: &Connection, store_dir: &str) -> StoreResult<Self> {
        struct RawNode {
            db_id: i64,
            path: StorePath,
            deriver: Option<String>,
            nar_size: u64,
        }

        let mut nodes: Vec<RawNode> = Vec::new();
        {
            let mut stmt =
                conn.prepare("SELECT id, path, deriver, narSize FROM ValidPaths")?;
            let mut rows = stmt.query([])?;
            while let Some(row) = rows.next()? {
                let db_id: i64 = row.get(0)?;
                let path_str: String = row.get(1)?;
                let path = StorePath::parse_in(store_dir, &path_str)?;
                let deriver: Option<String> = row.get::<_, Option<String>>(2)?.filter(|s| !s.is_empty());
                let nar_size: u64 = row.get::<_, Option<i64>>(3)?.unwrap_or(0).max(0) as u64;
                if nodes.len() >= crate::limits::TREE_ITEMS {
                    return Err(StoreError::InvalidData(
                        "store graph node limit exceeded".into(),
                    ));
                }
                nodes.push(RawNode {
                    db_id,
                    path,
                    deriver,
                    nar_size,
                });
            }
        }

        let n = nodes.len();
        if n == 0 {
            return Ok(Self::empty());
        }
        if u32::try_from(n).is_err() {
            return Err(StoreError::InvalidData(
                "store graph node count exceeds u32::MAX".into(),
            ));
        }

        // Sort nodes in ascending StorePath order so PathId ordering matches StorePath ordering.
        nodes.sort_unstable_by(|a, b| a.path.cmp(&b.path));

        let mut paths = Vec::with_capacity(n);
        let mut db_ids = Vec::with_capacity(n);
        let mut nar_sizes = Vec::with_capacity(n);
        let mut raw_derivers: Vec<Option<String>> = Vec::with_capacity(n);
        let mut pid_by_db_id: FxHashMap<i64, PathId> =
            FxHashMap::with_capacity_and_hasher(n, Default::default());

        for (i, node) in nodes.into_iter().enumerate() {
            let pid = PathId::from_index(i);
            pid_by_db_id.insert(node.db_id, pid);
            paths.push(node.path);
            db_ids.push(node.db_id);
            nar_sizes.push(node.nar_size);
            raw_derivers.push(node.deriver);
        }

        // Resolve deriver paths via binary search on sorted `paths`.
        let mut derivers = Vec::with_capacity(n);
        for drv_opt in raw_derivers {
            let drv_pid = drv_opt.and_then(|s| {
                paths
                    .binary_search_by(|p| p.as_str().cmp(s.as_str()))
                    .ok()
                    .map(PathId::from_index)
            });
            derivers.push(drv_pid);
        }

        // Stream all `(referrer, reference)` pairs into a flat edge buffer and pack into CSR.
        let mut raw_edges: Vec<(PathId, PathId)> = Vec::new();
        {
            let mut stmt = conn.prepare("SELECT referrer, reference FROM Refs")?;
            let mut rows = stmt.query([])?;
            while let Some(row) = rows.next()? {
                let referrer_db: i64 = row.get(0)?;
                let reference_db: i64 = row.get(1)?;
                if let (Some(&u), Some(&v)) = (
                    pid_by_db_id.get(&referrer_db),
                    pid_by_db_id.get(&reference_db),
                ) {
                    if u != v {
                        if raw_edges.len() >= crate::limits::GRAPH_EDGES {
                            return Err(StoreError::InvalidData(
                                "store graph edge limit exceeded".into(),
                            ));
                        }
                        raw_edges.push((u, v));
                    }
                }
            }
        }

        // A backing-store reference may have become local since registration.
        let mut external = Vec::new();
        if crate::layout::detect_external_refs_table(conn)? {
            let mut stmt = conn.prepare("SELECT referrer, reference_path FROM ExternalRefs")?;
            let mut rows = stmt.query([])?;
            while let Some(row) = rows.next()? {
                if raw_edges.len() + external.len() >= crate::limits::GRAPH_EDGES {
                    return Err(StoreError::InvalidData(
                        "store graph edge limit exceeded".into(),
                    ));
                }
                let from: i64 = row.get(0)?;
                let target: String = row.get(1)?;
                let Some(&u) = pid_by_db_id.get(&from) else {
                    continue;
                };
                let sp = StorePath::parse_in(store_dir, &target)?;
                match paths.binary_search(&sp).map(PathId::from_index) {
                    Ok(v) if u != v => raw_edges.push((u, v)),
                    Ok(_) => {}
                    Err(_) => external.push((u, sp)),
                }
            }
        }
        let mut degrees = vec![0u32; n];
        for &(u, _) in &raw_edges {
            degrees[u.index()] += 1;
        }

        let mut offsets = Vec::with_capacity(n + 1);
        let mut acc = 0u32;
        offsets.push(0);
        for &deg in &degrees {
            acc = acc
                .checked_add(deg)
                .ok_or_else(|| StoreError::InvalidData("store graph edge count overflow".into()))?;
            offsets.push(acc);
        }

        let mut edges = vec![PathId(0); acc as usize];
        let mut cursor = offsets[..n].to_vec();
        for (u, v) in raw_edges {
            let pos = cursor[u.index()] as usize;
            edges[pos] = v;
            cursor[u.index()] += 1;
        }

        // Sort each node's adjacency slice ascending and deduplicate if needed.
        // Because `Refs` has `PRIMARY KEY (referrer, reference)` duplicates cannot
        // occur, so sorting in-place preserves exact `offsets`.
        for u in 0..n {
            let start = offsets[u] as usize;
            let end = offsets[u + 1] as usize;
            if end - start > 1 {
                edges[start..end].sort_unstable();
            }
        }

        Ok(Self {
            paths,
            db_ids,
            nar_sizes,
            derivers,
            offsets,
            edges,
            external,
        })
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.paths.len()
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.paths.is_empty()
    }

    #[inline]
    pub fn paths(&self) -> &[StorePath] {
        &self.paths
    }

    #[inline]
    pub fn path(&self, id: PathId) -> &StorePath {
        &self.paths[id.index()]
    }

    #[inline]
    pub fn db_id(&self, id: PathId) -> i64 {
        self.db_ids[id.index()]
    }

    #[inline]
    pub fn nar_size(&self, id: PathId) -> u64 {
        self.nar_sizes[id.index()]
    }

    #[inline]
    pub fn deriver(&self, id: PathId) -> Option<PathId> {
        self.derivers[id.index()]
    }

    /// Look up a `StorePath` by binary search on the sorted node array (O(log N), zero allocs).
    #[inline]
    pub fn find(&self, path: &StorePath) -> Option<PathId> {
        self.paths.binary_search(path).ok().map(PathId::from_index)
    }

    /// Sorted outgoing reference slice for `id` (self-loops excluded).
    #[inline]
    pub fn references(&self, id: PathId) -> &[PathId] {
        let u = id.index();
        let start = self.offsets[u] as usize;
        let end = self.offsets[u + 1] as usize;
        &self.edges[start..end]
    }

    /// Topologically sort all nodes with dependencies before dependents.
    ///
    /// Matches upstream Nix's `Store::topoSortPaths`: iterates roots in ascending
    /// `StorePath` order with iterative post-order DFS over sorted references.
    #[must_use]
    pub fn topo_sort(&self) -> Vec<PathId> {
        let n = self.len();
        if n == 0 {
            return Vec::new();
        }
        // 0 = unvisited, 1 = visiting, 2 = finished
        let mut state = vec![0u8; n];
        let mut order = Vec::with_capacity(n);
        let mut stack: Vec<(u32, u32)> = Vec::new();

        for start in 0..PathId::from_index(n).0 {
            if state[start as usize] != 0 {
                continue;
            }
            state[start as usize] = 1;
            stack.push((start, self.offsets[start as usize]));
            while let Some((u, next_edge)) = stack.last_mut() {
                let u_idx = *u as usize;
                let end = self.offsets[u_idx + 1];
                if *next_edge < end {
                    let v = self.edges[*next_edge as usize].0;
                    *next_edge += 1;
                    if state[v as usize] == 0 {
                        state[v as usize] = 1;
                        stack.push((v, self.offsets[v as usize]));
                    }
                } else {
                    state[u_idx] = 2;
                    order.push(PathId(*u));
                    stack.pop();
                }
            }
        }
        order
    }

    /// Compute the total transitive closure NAR size for every `PathId` in `targets`.
    ///
    /// Uses a stamped visitation array so each target runs in O(|reachable|) with
    /// zero per-target heap allocations.
    pub fn closure_sizes(&self, targets: &[PathId]) -> Vec<(PathId, u64)> {
        let n = self.len();
        let mut seen = vec![0u32; n];
        let mut stamp = 0u32;
        let mut stack: Vec<u32> = Vec::new();
        let mut out = Vec::with_capacity(targets.len());

        for &root in targets {
            let r = root.index();
            if r >= n {
                continue;
            }
            stamp = stamp.wrapping_add(1);
            if stamp == 0 {
                seen.fill(0);
                stamp = 1;
            }
            seen[r] = stamp;
            stack.clear();
            stack.push(root.0);
            let mut total = 0u64;
            while let Some(u) = stack.pop() {
                let u_idx = u as usize;
                total = total.saturating_add(self.nar_sizes[u_idx]);
                let start = self.offsets[u_idx] as usize;
                let end = self.offsets[u_idx + 1] as usize;
                for &v in &self.edges[start..end] {
                    let vi = v.index();
                    if seen[vi] != stamp {
                        seen[vi] = stamp;
                        stack.push(v.0);
                    }
                }
            }
            out.push((root, total));
        }
        out
    }

    /// Mark all nodes transitively reachable from `roots` (including references,
    /// optionally derivers, and optionally outputs of live derivers).
    pub fn mark_live(
        &self,
        roots: &[PathId],
        keep_derivations: bool,
        keep_outputs: bool,
    ) -> Vec<bool> {
        let n = self.len();
        let mut live = vec![false; n];
        if n == 0 || roots.is_empty() {
            return live;
        }

        // Build compact CSR reverse-deriver index only when `keep_outputs` is requested.
        let rev_drv = if keep_outputs {
            let mut deg = vec![0u32; n];
            let mut total = 0u32;
            for drv in self.derivers.iter().flatten() {
                deg[drv.index()] += 1;
                total += 1;
            }
            let mut offsets = Vec::with_capacity(n + 1);
            let mut acc = 0u32;
            offsets.push(0);
            for &d in &deg {
                acc += d;
                offsets.push(acc);
            }
            let mut edges = vec![PathId(0); total as usize];
            let mut cursor = offsets[..n].to_vec();
            for (out_idx, drv_opt) in self.derivers.iter().enumerate() {
                if let Some(drv) = drv_opt {
                    let pos = cursor[drv.index()] as usize;
                    edges[pos] = PathId::from_index(out_idx);
                    cursor[drv.index()] += 1;
                }
            }
            Some((offsets, edges))
        } else {
            None
        };

        let mut stack: Vec<PathId> = Vec::with_capacity(roots.len());
        for &r in roots {
            let idx = r.index();
            if idx < n && !live[idx] {
                live[idx] = true;
                stack.push(r);
            }
        }

        while let Some(u) = stack.pop() {
            for &v in self.references(u) {
                if !live[v.index()] {
                    live[v.index()] = true;
                    stack.push(v);
                }
            }
            if keep_derivations {
                if let Some(drv) = self.derivers[u.index()] {
                    if !live[drv.index()] {
                        live[drv.index()] = true;
                        stack.push(drv);
                    }
                }
            }
            if let Some((ref rev_offsets, ref rev_edges)) = rev_drv {
                let start = rev_offsets[u.index()] as usize;
                let end = rev_offsets[u.index() + 1] as usize;
                for &out in &rev_edges[start..end] {
                    if !live[out.index()] {
                        live[out.index()] = true;
                        stack.push(out);
                    }
                }
            }
        }

        live
    }

    /// Compute strongly connected components of the induced subgraph where
    /// `include[u]` is true, in **reverse-topological** order (dependent
    /// components BEFORE dependency components) in a single iterative Tarjan pass.
    ///
    /// On acyclic graphs every SCC is a singleton and the emitted order equals
    /// exact reverse post-order DFS (`topo_sort().rev()`), with zero redundant
    /// second pass.
    #[must_use]
    pub fn reverse_topo_sccs(&self, include: &[bool]) -> Vec<Vec<PathId>> {
        let n = self.len();
        debug_assert_eq!(include.len(), n);
        if n == 0 {
            return Vec::new();
        }

        const UNVISITED: u32 = u32::MAX;
        let mut index_counter = 0u32;
        let mut indices = vec![UNVISITED; n];
        let mut lowlink = vec![0u32; n];
        let mut on_stack = vec![false; n];
        let mut tarjan_stack: Vec<u32> = Vec::new();
        let mut call_stack: Vec<(u32, u32)> = Vec::new();
        let mut sccs: Vec<Vec<PathId>> = Vec::new();

        for start in 0..PathId::from_index(n).0 {
            let s = start as usize;
            if !include[s] || indices[s] != UNVISITED {
                continue;
            }
            indices[s] = index_counter;
            lowlink[s] = index_counter;
            index_counter += 1;
            tarjan_stack.push(start);
            on_stack[s] = true;
            call_stack.push((start, self.offsets[s]));

            while let Some((u, edge_pos)) = call_stack.last_mut() {
                let u_val = *u;
                let u_idx = u_val as usize;
                let end = self.offsets[u_idx + 1];
                if *edge_pos < end {
                    let v = self.edges[*edge_pos as usize].0;
                    *edge_pos += 1;
                    let v_idx = v as usize;
                    if !include[v_idx] {
                        continue;
                    }
                    if indices[v_idx] == UNVISITED {
                        indices[v_idx] = index_counter;
                        lowlink[v_idx] = index_counter;
                        index_counter += 1;
                        tarjan_stack.push(v);
                        on_stack[v_idx] = true;
                        call_stack.push((v, self.offsets[v_idx]));
                    } else if on_stack[v_idx] {
                        lowlink[u_idx] = lowlink[u_idx].min(indices[v_idx]);
                    }
                } else {
                    call_stack.pop();
                    if let Some(&(parent, _)) = call_stack.last() {
                        let p_idx = parent as usize;
                        lowlink[p_idx] = lowlink[p_idx].min(lowlink[u_idx]);
                    }
                    if lowlink[u_idx] == indices[u_idx] {
                        let mut comp = Vec::new();
                        while let Some(w) = tarjan_stack.pop() {
                            on_stack[w as usize] = false;
                            comp.push(PathId(w));
                            if w == u_val {
                                break;
                            }
                        }
                        if comp.len() > 1 {
                            comp.sort_unstable();
                        }
                        sccs.push(comp);
                    }
                }
            }
        }

        // Tarjan emits sinks (dependencies) first and roots (dependents) last.
        // Reversing gives dependents before dependencies in one pass!
        sccs.reverse();
        sccs
    }
}

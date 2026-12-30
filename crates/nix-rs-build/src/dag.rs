//! Derivation dependency DAG resolution, cycle detection, already-valid pruning,
//! topological ordering, and critical-path priority computation.

use crate::error::{BuildError, BuildResult};
use crate::store::LocalBuildStore;
use nix_rs_core::{derivation::Derivation, StorePath};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

/// A root build target: a derivation store path plus the requested outputs.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BuildTarget {
    pub drv_path: StorePath,
    /// Specific output names to realize. An empty set requests all declared outputs.
    pub outputs: BTreeSet<String>,
}

impl BuildTarget {
    /// Target all declared outputs of `drv_path`.
    pub fn all_outputs(drv_path: StorePath) -> Self {
        Self {
            drv_path,
            outputs: BTreeSet::new(),
        }
    }

    /// Target specific outputs of `drv_path`.
    pub fn with_outputs(drv_path: StorePath, outputs: impl IntoIterator<Item = String>) -> Self {
        Self {
            drv_path,
            outputs: outputs.into_iter().collect(),
        }
    }
}

/// A resolved node in the derivation build DAG.
#[derive(Clone, Debug)]
pub struct DrvNode {
    pub id: usize,
    pub drv_path: StorePath,
    pub derivation: std::sync::Arc<Derivation>,
    pub requested_outputs: BTreeSet<String>,
    pub already_valid: bool,
    /// Indices of direct input derivations that must finish before this node builds.
    pub deps: Vec<usize>,
    /// Indices of downstream derivations waiting on this node.
    pub dependents: Vec<usize>,
    /// Longest directed path length from this node to any root target (higher = more critical).
    pub critical_path_depth: usize,
}

/// Resolved acyclic derivation dependency graph ready for parallel scheduling.
#[derive(Clone, Debug)]
pub struct BuildDag {
    pub nodes: Vec<DrvNode>,
    pub index_by_path: BTreeMap<StorePath, usize>,
    pub root_ids: Vec<usize>,
    pub topo_order: Vec<usize>,
}

impl BuildDag {
    /// Resolve all transitive build dependencies for `targets`, detect cycles,
    /// prune dependencies of already-valid derivations (unless `force_rebuild`),
    /// and compute critical-path priorities.
    pub fn resolve(
        store: &LocalBuildStore,
        targets: &[BuildTarget],
        force_rebuild: bool,
    ) -> BuildResult<Self> {
        let mut nodes: Vec<DrvNode> = Vec::new();
        let mut index_by_path: BTreeMap<StorePath, usize> = BTreeMap::new();
        let mut root_ids: Vec<usize> = Vec::new();

        // Track merged requested outputs per drv path and whether we have expanded its input_drvs.
        let mut expanded: Vec<bool> = Vec::new();
        let mut work_queue: VecDeque<usize> = VecDeque::new();

        // Helper to insert or merge requested outputs for a derivation.
        let ensure_node = |drv_path: &StorePath,
                           requested: &BTreeSet<String>,
                           nodes: &mut Vec<DrvNode>,
                           index_by_path: &mut BTreeMap<StorePath, usize>,
                           expanded: &mut Vec<bool>,
                           work_queue: &mut VecDeque<usize>|
         -> BuildResult<usize> {
            if let Some(&id) = index_by_path.get(drv_path) {
                let node = &mut nodes[id];
                let to_add: BTreeSet<String> = if requested.is_empty() {
                    node.derivation.outputs.keys().cloned().collect()
                } else {
                    requested.clone()
                };
                for out_name in &to_add {
                    if !node.derivation.outputs.contains_key(out_name) {
                        return Err(Box::new(BuildError::DerivationLoad {
                            path: drv_path.clone(),
                            reason: format!("derivation has no output named '{out_name}'"),
                        }));
                    }
                    node.requested_outputs.insert(out_name.clone());
                }
                let still_valid = !force_rebuild
                    && all_outputs_valid(store, &node.derivation, &node.requested_outputs)?;
                if node.already_valid && !still_valid {
                    node.already_valid = false;
                    if !expanded[id] {
                        work_queue.push_back(id);
                    }
                }
                return Ok(id);
            }

            if nodes.len() >= crate::limits::DAG_NODES {
                return Err(Box::new(BuildError::DerivationLoad {
                    path: drv_path.clone(),
                    reason: "build DAG node limit exceeded".into(),
                }));
            }
            let drv = store.load_shared_derivation(drv_path)?;
            if drv
                .input_drvs
                .values()
                .any(nix_rs_core::derivation::Input::has_dynamic_outputs)
            {
                return Err(Box::new(BuildError::UnsupportedDerivation {
                    drv_path: drv_path.clone(),
                    reason: "dynamic derivation outputs (xp-dyn-drv) are not yet supported".into(),
                }));
            }

            let resolved_outputs: BTreeSet<String> = if requested.is_empty() {
                drv.outputs.keys().cloned().collect()
            } else {
                for out_name in requested {
                    if !drv.outputs.contains_key(out_name) {
                        return Err(Box::new(BuildError::DerivationLoad {
                            path: drv_path.clone(),
                            reason: format!("derivation has no output named '{out_name}'"),
                        }));
                    }
                }
                requested.clone()
            };

            let already_valid =
                !force_rebuild && all_outputs_valid(store, &drv, &resolved_outputs)?;

            let id = nodes.len();
            nodes.push(DrvNode {
                id,
                drv_path: drv_path.clone(),
                derivation: drv,
                requested_outputs: resolved_outputs,
                already_valid,
                deps: Vec::new(),
                dependents: Vec::new(),
                critical_path_depth: 0,
            });
            index_by_path.insert(drv_path.clone(), id);
            expanded.push(false);
            if !already_valid {
                work_queue.push_back(id);
            }
            Ok(id)
        };

        let mut roots = BTreeSet::new();
        for target in targets {
            let id = ensure_node(
                &target.drv_path,
                &target.outputs,
                &mut nodes,
                &mut index_by_path,
                &mut expanded,
                &mut work_queue,
            )?;
            if roots.insert(id) {
                root_ids.push(id);
            }
        }

        // Expand dependencies of every node that needs to be built.
        let mut edges_left = crate::limits::DAG_EDGES;
        while let Some(id) = work_queue.pop_front() {
            if expanded[id] || nodes[id].already_valid {
                continue;
            }
            expanded[id] = true;

            edges_left = edges_left
                .checked_sub(nodes[id].derivation.input_drvs.len())
                .ok_or_else(|| BuildError::DerivationLoad {
                    path: nodes[id].drv_path.clone(),
                    reason: "build DAG edge limit exceeded".into(),
                })?;
            let input_drvs: Vec<(StorePath, BTreeSet<String>)> = nodes[id]
                .derivation
                .input_drvs
                .iter()
                .map(|(p, inp)| (p.clone(), inp.outputs.to_btree_set()))
                .collect();

            let mut dep_ids = Vec::with_capacity(input_drvs.len());
            for (dep_path, dep_outputs) in input_drvs {
                let dep_id = ensure_node(
                    &dep_path,
                    &dep_outputs,
                    &mut nodes,
                    &mut index_by_path,
                    &mut expanded,
                    &mut work_queue,
                )?;
                // input_drvs has unique StorePath keys.
                dep_ids.push(dep_id);
            }
            nodes[id].deps = dep_ids;
        }

        // Build reverse edges (`dependents`) only for active (non-already-valid) dependency links.
        for id in 0..nodes.len() {
            let deps = nodes[id].deps.clone();
            for dep_id in deps {
                nodes[dep_id].dependents.push(id);
            }
        }

        // Verify acyclicity with 3-color DFS and return exact cycle path if cyclic.
        detect_cycles(&nodes)?;

        // Compute topological order (dependencies before dependents) using Kahn's algorithm.
        let mut in_degree = vec![0usize; nodes.len()];
        for node in &nodes {
            in_degree[node.id] = node.deps.len();
        }
        let mut ready: VecDeque<usize> = in_degree
            .iter()
            .enumerate()
            .filter_map(|(id, &deg)| (deg == 0).then_some(id))
            .collect();
        let mut topo_order = Vec::with_capacity(nodes.len());
        while let Some(u) = ready.pop_front() {
            topo_order.push(u);
            for &v in &nodes[u].dependents {
                in_degree[v] -= 1;
                if in_degree[v] == 0 {
                    ready.push_back(v);
                }
            }
        }

        assert_eq!(topo_order.len(), nodes.len());
        // Compute critical-path depth (distance to furthest downstream root) in reverse topo order.
        for &u in topo_order.iter().rev() {
            let depth = nodes[u]
                .dependents
                .iter()
                .map(|&v| nodes[v].critical_path_depth + 1)
                .max()
                .unwrap_or(0);
            nodes[u].critical_path_depth = depth;
        }

        Ok(Self {
            nodes,
            index_by_path,
            root_ids,
            topo_order,
        })
    }

    /// Number of derivations in the graph (including already-valid nodes).
    pub fn len(&self) -> usize {
        self.nodes.len()
    }

    pub fn is_empty(&self) -> bool {
        self.nodes.is_empty()
    }

    /// Number of derivations that actually need to be built.
    pub fn pending_build_count(&self) -> usize {
        self.nodes.iter().filter(|n| !n.already_valid).count()
    }
}

fn all_outputs_valid(
    store: &LocalBuildStore,
    drv: &Derivation,
    requested: &BTreeSet<String>,
) -> BuildResult<bool> {
    if requested.is_empty() {
        return Ok(false);
    }
    for name in requested {
        let Some(output) = drv.outputs.get(name) else {
            return Ok(false);
        };
        let Some(path) = output.fixed_path() else {
            return Ok(false);
        };
        if !store.is_valid_path(path)? {
            return Ok(false);
        }
    }
    Ok(true)
}

fn detect_cycles(nodes: &[DrvNode]) -> BuildResult<()> {
    // 0 = White (unvisited), 1 = Gray (on DFS stack), 2 = Black (finished).
    let mut color = vec![0u8; nodes.len()];
    let mut stack_path: Vec<usize> = Vec::new();

    for start in 0..nodes.len() {
        if color[start] != 0 {
            continue;
        }
        // Explicit iterative DFS to avoid stack overflow on very deep DAGs.
        let mut frames: Vec<(usize, usize)> = vec![(start, 0)];
        color[start] = 1;
        stack_path.push(start);

        while let Some((u, next_idx)) = frames.last_mut() {
            let u_val = *u;
            if *next_idx < nodes[u_val].deps.len() {
                let dep = nodes[u_val].deps[*next_idx];
                *next_idx += 1;
                match color[dep] {
                    0 => {
                        color[dep] = 1;
                        stack_path.push(dep);
                        frames.push((dep, 0));
                    }
                    1 => {
                        let pos = stack_path.iter().position(|&x| x == dep).unwrap_or(0);
                        let mut cycle: Vec<StorePath> = stack_path[pos..]
                            .iter()
                            .map(|&id| nodes[id].drv_path.clone())
                            .collect();
                        cycle.push(nodes[dep].drv_path.clone());
                        return Err(Box::new(BuildError::CycleDetected { cycle }));
                    }
                    _ => {}
                }
            } else {
                color[u_val] = 2;
                stack_path.pop();
                frames.pop();
            }
        }
    }
    Ok(())
}

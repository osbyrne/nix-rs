//! Parallel work-stealing derivation DAG build scheduler with critical-path
//! prioritization, dynamic `NIX_BUILD_CORES` allocation, fail-fast cancellation,
//! `--keep-going`, and structured build lifecycle events.

use crate::dag::{BuildDag, BuildTarget};
use crate::error::{BuildError, BuildResult};
use crate::sandbox::{run_builder, LogLineCallback, SandboxConfig, SandboxRequest};
use crate::store::{BuiltPathInfo, LocalBuildStore};
use crate::verify::verify_and_publish_outputs;
use nix_rs_core::{derivation::Output as DrvOutput, StorePath};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread;
use std::time::{Duration, Instant};

/// Lifecycle events emitted by the DAG build scheduler.
#[derive(Clone, Debug)]
pub enum BuildEvent {
    Skipped {
        drv_path: StorePath,
    },
    Started {
        drv_path: StorePath,
        allocated_cores: usize,
    },
    LogLine {
        drv_path: StorePath,
        line: String,
    },
    Succeeded {
        drv_path: StorePath,
        outputs: BTreeMap<String, StorePath>,
        duration: Duration,
    },
    Failed {
        drv_path: StorePath,
        error: String,
    },
}

/// Callback receiving structured build events from scheduler workers.
pub type BuildEventHook = Arc<dyn Fn(BuildEvent) + Send + Sync>;

/// Scheduler and sandbox execution configuration.
#[derive(Clone)]
pub struct BuildConfig {
    /// Maximum concurrent derivation builds (`0` = auto-detect host CPU count).
    pub max_jobs: usize,
    /// Cores allocated per derivation (`NIX_BUILD_CORES`). `0` enables dynamic
    /// core division (`total_cores / active_plus_ready`, minimum 1).
    pub cores_per_job: usize,
    /// Continue building independent derivations after a failure (`-k` / `--keep-going`).
    pub keep_going: bool,
    /// Rebuild targets even if outputs already exist in the store (`--rebuild`).
    pub force_rebuild: bool,
    /// Optional per-derivation wall-clock build timeout.
    pub timeout: Option<Duration>,
    /// Optional per-derivation silence timeout (kill if no output for this duration).
    pub max_silent_time: Option<Duration>,
    /// Linux namespace sandbox configuration.
    pub sandbox: SandboxConfig,
    /// Optional structured event observer.
    pub event_hook: Option<BuildEventHook>,
}

impl Default for BuildConfig {
    fn default() -> Self {
        Self {
            max_jobs: 0,
            cores_per_job: 0,
            keep_going: false,
            force_rebuild: false,
            timeout: None,
            max_silent_time: None,
            sandbox: SandboxConfig::default(),
            event_hook: None,
        }
    }
}

/// Per-derivation build summary.
#[derive(Clone, Debug)]
pub struct BuiltDerivation {
    pub drv_path: StorePath,
    pub outputs: BTreeMap<String, BuiltPathInfo>,
    pub log: String,
    pub duration: Duration,
}

/// Aggregate result of scheduling and executing a derivation DAG.
#[derive(Debug)]
pub struct BuildReport {
    /// Derivations built during this run.
    pub built: BTreeMap<StorePath, BuiltDerivation>,
    /// Derivations skipped because their requested outputs were already valid.
    pub skipped: BTreeSet<StorePath>,
    /// Derivations that failed (non-empty only when `keep_going` is true or inspected on error).
    pub failed: Vec<(StorePath, BuildError)>,
    /// Resolved output store paths for each requested root target.
    pub resolved_targets: BTreeMap<StorePath, BTreeMap<String, StorePath>>,
    /// Total wall-clock time for the entire DAG build.
    pub total_duration: Duration,
    /// Peak simultaneous derivation builds observed during this run.
    pub max_concurrency_observed: usize,
}

/// Parallel work-stealing derivation DAG build scheduler.
pub struct BuildScheduler {
    store: Arc<LocalBuildStore>,
    config: BuildConfig,
}

struct WorkerState {
    /// Per-worker stealable ready deques. Each worker pops from the front of its
    /// own deque and steals from the back of the busiest sibling deque.
    deques: Vec<VecDeque<usize>>,
    /// Remaining unsatisfied dependency count per DAG node.
    remaining_deps: Vec<usize>,
    /// Count of derivations currently executing in worker threads.
    active_jobs: usize,
    /// Total remaining nodes that have not yet finished (succeeded, skipped, or failed/blocked).
    pending_nodes: usize,
    /// Built derivation summaries.
    built: BTreeMap<StorePath, BuiltDerivation>,
    /// Skipped (already-valid) derivations.
    skipped: BTreeSet<StorePath>,
    /// Failed derivations.
    failed: Vec<(StorePath, BuildError)>,
    /// Peak concurrency observed.
    max_concurrency: usize,
    /// Nodes marked unreachable because an upstream dependency failed (under keep_going).
    blocked_nodes: BTreeSet<usize>,
}

impl WorkerState {
    fn queued_count(&self) -> usize {
        self.deques.iter().map(VecDeque::len).sum()
    }

    /// Pop next ready task for worker `worker_id` (own deque first, then steal from
    /// the sibling worker with the deepest queue).
    fn pop_or_steal(&mut self, worker_id: usize) -> Option<usize> {
        if let Some(id) = self.deques[worker_id].pop_front() {
            return Some(id);
        }
        // Work stealing: pick the sibling with the most queued tasks.
        let mut best_victim = None;
        let mut best_len = 0usize;
        for (i, dq) in self.deques.iter().enumerate() {
            if i != worker_id && dq.len() > best_len {
                best_len = dq.len();
                best_victim = Some(i);
            }
        }
        best_victim.and_then(|victim| self.deques[victim].pop_back())
    }

    /// Insert `node_id` into `worker_id`'s deque ordered by descending `critical_path_depth`.
    fn push_prioritized(&mut self, worker_id: usize, node_id: usize, dag: &BuildDag) {
        let depth = dag.nodes[node_id].critical_path_depth;
        let dq = &mut self.deques[worker_id];
        let pos = dq
            .iter()
            .position(|&existing| dag.nodes[existing].critical_path_depth < depth)
            .unwrap_or(dq.len());
        dq.insert(pos, node_id);
    }

    /// Mark all transitive dependents of a failed node as blocked (for `--keep-going`).
    fn mark_dependents_blocked(&mut self, failed_id: usize, dag: &BuildDag) {
        let mut queue = VecDeque::new();
        for &dep_of in &dag.nodes[failed_id].dependents {
            queue.push_back(dep_of);
        }
        while let Some(v) = queue.pop_front() {
            if self.blocked_nodes.insert(v) {
                self.pending_nodes = self.pending_nodes.saturating_sub(1);
                for &next in &dag.nodes[v].dependents {
                    queue.push_back(next);
                }
            }
        }
    }
}

impl BuildScheduler {
    pub fn new(store: Arc<LocalBuildStore>, config: BuildConfig) -> Self {
        Self { store, config }
    }

    pub fn store(&self) -> &Arc<LocalBuildStore> {
        &self.store
    }

    pub fn config(&self) -> &BuildConfig {
        &self.config
    }

    /// Resolve and build all `targets` in parallel, verifying and registering outputs.
    pub fn build(&self, targets: &[BuildTarget]) -> BuildResult<BuildReport> {
        let start = Instant::now();
        let dag = Arc::new(BuildDag::resolve(
            &self.store,
            targets,
            self.config.force_rebuild,
        )?);

        let host_cores = thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(4);
        let max_jobs = if self.config.max_jobs == 0 {
            host_cores
        } else {
            self.config.max_jobs
        }
        .max(1);
        let worker_count = max_jobs.min(dag.pending_build_count().max(1));

        // Seed initial state: already-valid nodes are immediately marked skipped and
        // unblock their dependents.
        let mut remaining_deps: Vec<usize> = dag.nodes.iter().map(|n| n.deps.len()).collect();
        let mut skipped = BTreeSet::new();
        let mut initial_ready: Vec<usize> = Vec::new();
        let mut pending_nodes = 0usize;

        for node in &dag.nodes {
            if node.already_valid {
                skipped.insert(node.drv_path.clone());
                if let Some(ref hook) = self.config.event_hook {
                    hook(BuildEvent::Skipped {
                        drv_path: node.drv_path.clone(),
                    });
                }
                for &dependent in &node.dependents {
                    remaining_deps[dependent] = remaining_deps[dependent].saturating_sub(1);
                }
            } else {
                pending_nodes += 1;
            }
        }

        for node in &dag.nodes {
            if !node.already_valid && remaining_deps[node.id] == 0 {
                initial_ready.push(node.id);
            }
        }

        // Prioritize deepest critical-path leaves first, round-robin across worker deques
        // so all workers start immediately with zero initial contention.
        initial_ready.sort_by(|&a, &b| {
            dag.nodes[b]
                .critical_path_depth
                .cmp(&dag.nodes[a].critical_path_depth)
                .then_with(|| a.cmp(&b))
        });

        let mut deques = vec![VecDeque::new(); worker_count];
        for (idx, node_id) in initial_ready.into_iter().enumerate() {
            deques[idx % worker_count].push_back(node_id);
        }

        let shared = Arc::new((
            Mutex::new(WorkerState {
                deques,
                remaining_deps,
                active_jobs: 0,
                pending_nodes,
                built: BTreeMap::new(),
                skipped,
                failed: Vec::new(),
                max_concurrency: 0,
                blocked_nodes: BTreeSet::new(),
            }),
            Condvar::new(),
        ));
        let cancel = Arc::new(AtomicBool::new(false));
        let active_atomic = Arc::new(AtomicUsize::new(0));

        if pending_nodes > 0 {
            thread::scope(|scope| {
                for worker_id in 0..worker_count {
                    let dag = Arc::clone(&dag);
                    let shared = Arc::clone(&shared);
                    let store = Arc::clone(&self.store);
                    let config = self.config.clone();
                    let cancel = Arc::clone(&cancel);
                    let active_atomic = Arc::clone(&active_atomic);

                    scope.spawn(move || {
                        worker_loop(
                            worker_id,
                            host_cores,
                            max_jobs,
                            &dag,
                            &shared,
                            &store,
                            &config,
                            &cancel,
                            &active_atomic,
                        );
                    });
                }
            });
        }

        let mut guard = shared.0.lock().unwrap_or_else(|e| e.into_inner());
        let failed = std::mem::take(&mut guard.failed);
        let built = std::mem::take(&mut guard.built);
        let skipped = std::mem::take(&mut guard.skipped);
        let max_concurrency_observed = guard.max_concurrency;
        drop(guard);

        if !failed.is_empty() {
            if failed.len() == 1 {
                return Err(failed.into_iter().next().unwrap().1);
            }
            return Err(BuildError::Multiple(failed));
        }

        // Assemble resolved output store paths for every requested root target.
        let mut resolved_targets = BTreeMap::new();
        for &root_id in &dag.root_ids {
            let node = &dag.nodes[root_id];
            let mut map = BTreeMap::new();
            for out_name in &node.requested_outputs {
                if let Some(out_spec) = node.derivation.outputs.get(out_name) {
                    match out_spec {
                        DrvOutput::InputAddressed(p) | DrvOutput::Fixed { path: p, .. } => {
                            map.insert(out_name.clone(), p.clone());
                        }
                        _ => {}
                    }
                }
            }
            resolved_targets.insert(node.drv_path.clone(), map);
        }

        Ok(BuildReport {
            built,
            skipped,
            failed,
            resolved_targets,
            total_duration: start.elapsed(),
            max_concurrency_observed,
        })
    }
}

#[allow(clippy::too_many_arguments)]
fn worker_loop(
    worker_id: usize,
    host_cores: usize,
    max_jobs: usize,
    dag: &BuildDag,
    shared: &(Mutex<WorkerState>, Condvar),
    store: &LocalBuildStore,
    config: &BuildConfig,
    cancel: &Arc<AtomicBool>,
    active_atomic: &AtomicUsize,
) {
    let (lock, cvar) = shared;

    loop {
        // 1. Acquire next ready derivation or wait on Condvar until work appears or DAG finishes.
        let (node_id, allocated_cores) = {
            let mut st = lock.lock().unwrap_or_else(|e| e.into_inner());
            loop {
                if cancel.load(Ordering::Acquire) && !config.keep_going {
                    return;
                }
                if let Some(id) = st.pop_or_steal(worker_id) {
                    if st.blocked_nodes.contains(&id) {
                        continue;
                    }
                    st.active_jobs += 1;
                    let now_active = active_atomic.fetch_add(1, Ordering::AcqRel) + 1;
                    if now_active > st.max_concurrency {
                        st.max_concurrency = now_active;
                    }
                    let cores = if config.cores_per_job > 0 {
                        config.cores_per_job
                    } else {
                        let demand = (st.active_jobs + st.queued_count()).clamp(1, max_jobs);
                        (host_cores / demand).max(1)
                    };
                    break (id, cores);
                }
                if st.pending_nodes == 0 || (st.active_jobs == 0 && st.queued_count() == 0) {
                    return;
                }
                st = cvar.wait(st).unwrap_or_else(|e| e.into_inner());
            }
        };

        let node = &dag.nodes[node_id];
        if let Some(ref hook) = config.event_hook {
            hook(BuildEvent::Started {
                drv_path: node.drv_path.clone(),
                allocated_cores,
            });
        }

        // 2. Build and verify the derivation outside the scheduler mutex.
        let result = build_single_node(node, dag, store, config, allocated_cores, Arc::clone(cancel));

        // 3. Commit result and unblock downstream dependents.
        active_atomic.fetch_sub(1, Ordering::AcqRel);
        let mut st = lock.lock().unwrap_or_else(|e| e.into_inner());
        st.active_jobs = st.active_jobs.saturating_sub(1);
        st.pending_nodes = st.pending_nodes.saturating_sub(1);

        match result {
            Ok(built_drv) => {
                if let Some(ref hook) = config.event_hook {
                    let outputs = built_drv
                        .outputs
                        .iter()
                        .map(|(k, v)| (k.clone(), v.path.clone()))
                        .collect();
                    hook(BuildEvent::Succeeded {
                        drv_path: node.drv_path.clone(),
                        outputs,
                        duration: built_drv.duration,
                    });
                }
                st.built.insert(node.drv_path.clone(), built_drv);
                for &dependent in &node.dependents {
                    if st.blocked_nodes.contains(&dependent) {
                        continue;
                    }
                    st.remaining_deps[dependent] = st.remaining_deps[dependent].saturating_sub(1);
                    if st.remaining_deps[dependent] == 0 {
                        st.push_prioritized(worker_id, dependent, dag);
                    }
                }
                cvar.notify_all();
            }
            Err(err) => {
                let cancelled = matches!(err, BuildError::Cancelled { .. });
                if !cancelled {
                    if let Some(ref hook) = config.event_hook {
                        hook(BuildEvent::Failed {
                            drv_path: node.drv_path.clone(),
                            error: err.to_string(),
                        });
                    }
                    st.failed.push((node.drv_path.clone(), err));
                }
                if !config.keep_going {
                    cancel.store(true, Ordering::Release);
                    cvar.notify_all();
                    return;
                } else {
                    st.mark_dependents_blocked(node_id, dag);
                    cvar.notify_all();
                }
            }
        }
    }
}

fn build_single_node(
    node: &crate::dag::DrvNode,
    dag: &BuildDag,
    store: &LocalBuildStore,
    config: &BuildConfig,
    allocated_cores: usize,
    cancel: Arc<AtomicBool>,
) -> BuildResult<BuiltDerivation> {
    let drv_path = &node.drv_path;
    let drv = &node.derivation;

    // 1. Collect all direct input store paths (`input_srcs` + required outputs of `input_drvs`).
    let mut direct_inputs: BTreeSet<StorePath> = drv.input_srcs.clone();
    for (dep_drv_path, inp) in &drv.input_drvs {
        let dep_drv = if let Some(&dep_id) = dag.index_by_path.get(dep_drv_path) {
            &dag.nodes[dep_id].derivation
        } else {
            // Shouldn't happen because DAG resolved all input_drvs of non-valid nodes.
            return Err(BuildError::MissingInput {
                drv_path: drv_path.clone(),
                input: dep_drv_path.clone(),
            });
        };
        for out_name in &inp.outputs {
            let out_spec = dep_drv.outputs.get(out_name).ok_or_else(|| {
                BuildError::DerivationLoad {
                    path: dep_drv_path.clone(),
                    reason: format!("missing referenced output '{out_name}'"),
                }
            })?;
            match out_spec {
                DrvOutput::InputAddressed(p) | DrvOutput::Fixed { path: p, .. } => {
                    direct_inputs.insert(p.clone());
                }
                _ => {
                    return Err(BuildError::UnsupportedDerivation {
                        drv_path: drv_path.clone(),
                        reason: format!(
                            "input derivation '{dep_drv_path}' output '{out_name}' has no fixed path"
                        ),
                    });
                }
            }
        }
    }

    // Verify every direct input exists physically in local or backing store.
    for inp in &direct_inputs {
        if store.resolve_physical_path(inp).is_none() {
            return Err(BuildError::MissingInput {
                drv_path: drv_path.clone(),
                input: inp.clone(),
            });
        }
    }

    // 2. Compute complete transitive runtime closure of all direct inputs.
    let input_mounts = store.compute_closure(direct_inputs.iter().cloned())?;
    let input_closure: BTreeSet<StorePath> = input_mounts.keys().cloned().collect();

    let is_fixed_output = drv
        .outputs
        .values()
        .all(|o| matches!(o, DrvOutput::Fixed { .. }));

    let on_log_line: Option<LogLineCallback> = config.event_hook.as_ref().map(|hook| {
        let hook = Arc::clone(hook);
        Arc::new(move |p: &StorePath, line: &str| {
            hook(BuildEvent::LogLine {
                drv_path: p.clone(),
                line: line.to_owned(),
            });
        }) as LogLineCallback
    });

    // 3. Execute builder inside Linux namespace sandbox (or configured SandboxMode).
    let req = SandboxRequest {
        drv_path,
        drv,
        store,
        input_mounts: &input_mounts,
        allocated_cores,
        is_fixed_output,
        timeout: config.timeout,
        max_silent_time: config.max_silent_time,
        cancel,
        on_log_line,
    };
    let outcome = run_builder(&config.sandbox, &req)?;

    // 4. Verify outputs (existence, canonicalization, NAR hash, fixed-output hash,
    //    reference scan, allowed/disallowed references) and atomically publish into store.
    //    `outcome._temp_guard` stays alive throughout verification and cleans up unconditionally on drop.
    let outputs = verify_and_publish_outputs(
        drv_path,
        drv,
        &outcome.sandbox_store_dir,
        &input_closure,
        store,
    )?;

    Ok(BuiltDerivation {
        drv_path: drv_path.clone(),
        outputs,
        log: outcome.log,
        duration: outcome.duration,
    })
}

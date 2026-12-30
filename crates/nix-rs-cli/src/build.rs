//! End-to-end native `nix-rs build` pipeline:
//! 1. Evaluate installables natively via `nix-rs-eval` (default `.`, explicit flake
//!    references `.#pkg` / `path:` / `git+` / `github:`, `--file`/`-f`, `--expr`,
//!    or direct `.drv` store paths, with optional `^out` / `^*` output selectors).
//! 2. Substitute cache hits top-down across the derivation DAG via `nix-rs-store`
//!    (concurrent HTTP/2 `.narinfo` closure lookup + streaming verified NAR unpack
//!    + local SQLite store registration), pruning subtrees of cached derivations.
//! 3. Materialize in-memory evaluation artifacts (`copied_paths`, Git-filtered
//!    flake sources, and `builtins.toFile` text files) into the local store.
//! 4. Realize any remaining uncached derivations in parallel via `nix-rs-build`'s
//!    work-stealing DAG scheduler and Linux namespace sandbox.
//! 5. Create atomic `result` out-link symlinks and emit `--print-out-paths` / `--json`.
//!
//! Activated when `NIX_RS_NATIVE=build` (e.g. `NIX_RS_NATIVE=eval,fetcher,store,build`)
//! or `NIX_RS_SHADOW=build` is set. Registry installables (such as `nixpkgs#hello`)
//! and remote `--store` URLs remain in `Passthrough` mode.

use crate::{
    flags::BuildOptions,
    installable::{Batch, Slot},
};
use nix_rs_build::{
    canonicalize_tree, hash_nar_with_size, remove_dir_all_force, BuildConfig, BuildEvent,
    BuildScheduler, BuildTarget, BuiltPathInfo, LocalBuildStore, SandboxConfig, SandboxMode,
};
use nix_rs_core::{
    derivation::Derivation,
    nar::{self, Event as NarEvent},
    StorePath, DEFAULT_STORE_DIR,
};
use nix_rs_eval::EvalArtifacts;
use nix_rs_fetcher::SourceFilter;
use nix_rs_store::{realize_paths, Deduplication, NarInfo, RealizeConfig, StoreEndpoint};
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

pub(crate) fn split_output_selector(raw: &str) -> (&str, Option<&str>) {
    match raw.split_once('^') {
        Some((left, right)) => (left, Some(right)),
        None => (raw, None),
    }
}

pub(crate) fn looks_like_drv_installable(raw: &str) -> bool {
    let (base, _) = split_output_selector(raw);
    base.ends_with(".drv")
}

pub(crate) fn cache_base_dir() -> PathBuf {
    let raw = if let Some(xdg) = env::var_os("XDG_CACHE_HOME").filter(|v| !v.is_empty()) {
        PathBuf::from(xdg).join("nix-rs")
    } else if let Some(home) = env::var_os("HOME").filter(|v| !v.is_empty()) {
        PathBuf::from(home).join(".cache/nix-rs")
    } else {
        env::temp_dir().join("nix-rs-cache")
    };
    if raw.is_absolute() {
        raw
    } else {
        env::current_dir().map(|cwd| cwd.join(&raw)).unwrap_or(raw)
    }
}

pub fn open_build_store(
    endpoint: Option<&StoreEndpoint>,
    impure: bool,
) -> Result<(Arc<LocalBuildStore>, PathBuf), String> {
    let default;
    let endpoint = match endpoint {
        Some(e) => e,
        None => {
            default = crate::flags::endpoint("local")?;
            &default
        }
    };
    let layout = crate::flags::layout(endpoint)?;
    let store = match endpoint {
        StoreEndpoint::Local {
            root: Some(root), ..
        } => LocalBuildStore::open_local_root_in(root, layout.store_dir)
            .and_then(|store| store.with_host_build_inputs(impure)),
        _ if layout.store_dir != DEFAULT_STORE_DIR => {
            LocalBuildStore::open_directory(&layout.physical_store_dir, layout.store_dir)
        }
        // Only the default unprivileged overlay can consult the host.
        _ => LocalBuildStore::open_local_root(cache_base_dir().join("local-store"))
            .and_then(LocalBuildStore::with_host_backing_store),
    }
    .map_err(|e| e.to_string())?;
    Ok((Arc::new(store), layout.physical_store_dir))
}

pub(crate) fn resolve_requested_outputs(
    drv_path: &StorePath,
    drv: &Derivation,
    explicit_selector: Option<&str>,
    meta: Option<&Value>,
) -> Result<Vec<String>, String> {
    if let Some(sel) = explicit_selector {
        let ordered: Vec<String> = match sel {
            "*" => drv.outputs.keys().cloned().collect(),
            list => list
                .split(',')
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
                .collect(),
        };
        if ordered.is_empty() {
            return Err(format!(
                "empty output selector '^{sel}' for derivation '{drv_path}'"
            ));
        }
        for name in &ordered {
            if !drv.outputs.contains_key(name) {
                return Err(format!(
                    "derivation '{drv_path}' does not have output '{name}'"
                ));
            }
        }
        return Ok(ordered);
    }

    if let Some(v) = meta {
        let output_name = v.get("outputName").and_then(Value::as_str);
        let first_output = v.get("firstOutput").and_then(Value::as_str);
        let outputs_to_install: Option<Vec<String>> = v
            .get("outputsToInstall")
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(|x| x.as_str().map(str::to_owned))
                    .filter(|name| drv.outputs.contains_key(name))
                    .collect()
            })
            .filter(|list: &Vec<String>| !list.is_empty());

        // If user explicitly selected a secondary output attribute (e.g. `.#pkg.dev`),
        // build that specific output; otherwise prefer `meta.outputsToInstall` if present.
        if let Some(name) = output_name {
            if first_output.is_some_and(|first| first != name) && drv.outputs.contains_key(name) {
                return Ok(vec![name.to_owned()]);
            }
        }
        if let Some(list) = outputs_to_install {
            return Ok(list);
        }
        if let Some(name) = output_name {
            if drv.outputs.contains_key(name) {
                return Ok(vec![name.to_owned()]);
            }
        }
    }

    if drv.outputs.contains_key("out") {
        Ok(vec!["out".to_owned()])
    } else if let Some(first) = drv.outputs.keys().next() {
        Ok(vec![first.clone()])
    } else {
        Err(format!("derivation '{drv_path}' declares no outputs"))
    }
}

pub(crate) fn parse_drv_target(
    raw: &str,
    store: &LocalBuildStore,
) -> Result<(BuildTarget, Vec<String>), String> {
    let (drv_part, output_spec) = split_output_selector(raw);
    let store_dir = store.store_dir().to_owned();
    let file = Path::new(drv_part);
    let base = file
        .file_name()
        .and_then(|s| s.to_str())
        .ok_or_else(|| format!("invalid derivation path '{drv_part}'"))?;
    let drv_path = StorePath::parse_in(&store_dir, &format!("{store_dir}/{base}"))
        .map_err(|e| format!("invalid derivation path '{drv_part}': {e}"))?;
    // A user-supplied .drv is an explicit input, even outside the selected root.
    if store.resolve_physical_path(&drv_path).is_none() && file.is_file() {
        let bytes = fs::read(file).map_err(|e| format!("reading '{drv_part}': {e}"))?;
        let drv = Derivation::parse_in(&store_dir, &bytes)?;
        store
            .write_derivation(&drv_path, &drv)
            .map_err(|e| e.to_string())?;
    }
    let drv = store
        .load_shared_derivation(&drv_path)
        .map_err(|e| e.to_string())?;
    let ordered = resolve_requested_outputs(&drv_path, &drv, output_spec, None)?;
    let outputs: BTreeSet<String> = ordered.iter().cloned().collect();
    Ok((BuildTarget { drv_path, outputs }, ordered))
}

fn realize_config(
    store: &LocalBuildStore,
    host_store_dir: &Path,
    opts: &BuildOptions,
) -> Result<RealizeConfig, String> {
    let sub_cfg = if opts.eval.offline || opts.subs.no_substitute {
        None
    } else {
        let cfg = opts.subs.config()?;
        (!cfg.substituters.is_empty() && !cfg.trusted_keys.is_empty()).then_some(cfg)
    };
    let realize_cfg = RealizeConfig {
        host_store_dir: host_store_dir.to_path_buf(),
        writable_store_dir: store.physical_store_dir().to_path_buf(),
        state_dir: store.state_dir().map(Path::to_path_buf),
        store_dir: store.store_dir().to_owned(),
        offline: opts.eval.offline || opts.subs.no_substitute,
        substituter_config: sub_cfg,
        deduplication: Deduplication::default(),
    };

    Ok(realize_cfg)
}

pub fn prepare_sources<'a>(
    sources: impl IntoIterator<Item = &'a StorePath>,
    artifacts: &EvalArtifacts,
    store: &LocalBuildStore,
    host: &Path,
    opts: &BuildOptions,
) -> Result<(), String> {
    let mut missing = Vec::new();
    for sp in sources {
        if store.resolve_physical_path(sp).is_none()
            && !materialize_eval_artifact(sp, artifacts, store)?
        {
            missing.push(sp.clone());
        }
    }
    if !missing.is_empty() {
        let cfg = realize_config(store, host, opts)?;
        if cfg.substituter_config.is_some() {
            substitute_and_register(&cfg, &missing, store, opts.scheduler.print_build_logs)?;
        }
        for sp in missing {
            if store.resolve_physical_path(&sp).is_none() {
                return Err(format!("missing input source '{sp}'"));
            }
        }
    }
    Ok(())
}

/// Top-down DAG substitution + evaluation artifact materialization.
///
/// Walks the derivation DAG breadth-first from the requested root targets:
/// - Queries binary caches for each level's uncached outputs before expanding
///   or building their `input_drvs`.
/// - Registers every substituted path (and its signed closure references) into
///   `LocalBuildStore` so cache hits prune entire subtrees AND substituted build
///   inputs bring their full runtime closures into the Linux namespace sandbox.
/// - Materializes any `input_srcs` originating from in-memory `EvalArtifacts`
///   (including Git-filtered flake trees and `builtins.toFile` files) only for
///   derivations that actually need to run locally.
fn prepare_and_substitute_dag(
    targets: &[BuildTarget],
    artifacts: &EvalArtifacts,
    store: &LocalBuildStore,
    host_store_dir: &Path,
    opts: &BuildOptions,
) -> Result<(), String> {
    let realize_cfg = realize_config(store, host_store_dir, opts)?;
    let mut frontier: BTreeMap<StorePath, BTreeSet<String>> = BTreeMap::new();
    for target in targets {
        frontier
            .entry(target.drv_path.clone())
            .or_default()
            .extend(target.outputs.iter().cloned());
    }

    let mut expanded_outputs: BTreeMap<StorePath, BTreeSet<String>> = BTreeMap::new();
    let mut materialized_srcs: BTreeSet<StorePath> = BTreeSet::new();

    while !frontier.is_empty() {
        // 1. Collect uncached output store paths for the current DAG level.
        let mut level_drvs = Vec::with_capacity(frontier.len());
        let mut sub_candidates: Vec<StorePath> = Vec::new();

        for (drv_path, req_outputs) in frontier {
            let drv = store
                .load_shared_derivation(&drv_path)
                .map_err(|e| e.to_string())?;
            if !opts.scheduler.force_rebuild {
                for out_name in &req_outputs {
                    if let Some(sp) = drv_output_path(&drv, out_name) {
                        if !store.is_valid_path(sp).map_err(|e| e.to_string())? {
                            sub_candidates.push(sp.clone());
                        }
                    }
                }
            }
            level_drvs.push((drv_path, drv, req_outputs));
        }

        // 2. Substitute cache hits for this level before descending into `input_drvs`.
        if !sub_candidates.is_empty() && realize_cfg.substituter_config.is_some() {
            substitute_and_register(
                &realize_cfg,
                &sub_candidates,
                store,
                opts.scheduler.print_build_logs,
            )?;
        }

        // 3. For derivations still requiring a local build, materialize `input_srcs`
        //    and queue unvisited `input_drvs` for the next level.
        let mut next_frontier: BTreeMap<StorePath, BTreeSet<String>> = BTreeMap::new();
        let mut missing_input_srcs: Vec<StorePath> = Vec::new();

        for (drv_path, drv, req_outputs) in level_drvs {
            let mut needs_build = opts.scheduler.force_rebuild;
            for out_name in &req_outputs {
                if needs_build {
                    break;
                }
                needs_build = match drv_output_path(&drv, out_name) {
                    Some(sp) => !store.is_valid_path(sp).map_err(|e| e.to_string())?,
                    None => true,
                };
            }
            if !needs_build {
                continue;
            }

            let seen = expanded_outputs.entry(drv_path).or_default();
            let any_new = req_outputs.iter().any(|o| !seen.contains(o));
            if !any_new {
                continue;
            }
            seen.extend(req_outputs);

            for src_sp in &drv.input_srcs {
                if !materialized_srcs.insert(src_sp.clone()) {
                    continue;
                }
                if store.resolve_physical_path(src_sp).is_some() {
                    continue;
                }
                if materialize_eval_artifact(src_sp, artifacts, store)? {
                    continue;
                }
                missing_input_srcs.push(src_sp.clone());
            }

            for (dep_drv_path, dep_input) in &drv.input_drvs {
                let already = expanded_outputs.get(dep_drv_path);
                let mut pending = BTreeSet::new();
                for out_name in &dep_input.outputs {
                    if !already.is_some_and(|s| s.contains(out_name)) {
                        pending.insert(out_name.to_owned());
                    }
                }
                if !pending.is_empty() {
                    next_frontier
                        .entry(dep_drv_path.clone())
                        .or_default()
                        .extend(pending);
                }
            }
        }

        // Substitute any non-local `input_srcs` (e.g. `builtins.storePath` references).
        if !missing_input_srcs.is_empty() && realize_cfg.substituter_config.is_some() {
            substitute_and_register(
                &realize_cfg,
                &missing_input_srcs,
                store,
                opts.scheduler.print_build_logs,
            )?;
        }

        frontier = next_frontier;
    }

    Ok(())
}

fn drv_output_path<'a>(drv: &'a Derivation, out_name: &str) -> Option<&'a StorePath> {
    drv.outputs.get(out_name)?.fixed_path()
}

fn substitute_and_register(
    realize_cfg: &RealizeConfig,
    candidates: &[StorePath],
    store: &LocalBuildStore,
    print_logs: bool,
) -> Result<(), String> {
    let report = realize_paths(realize_cfg, candidates)?;
    if report.narinfos.is_empty() {
        return Ok(());
    }
    let mut to_register: Vec<NarInfo> = Vec::new();
    for (sp, ni) in &report.narinfos {
        if fs::symlink_metadata(store.local_physical_path(sp)).is_ok() {
            if print_logs && report.substituted.contains(sp) {
                eprintln!("copying path '{sp}' from binary cache...");
            }
            to_register.push(ni.clone());
        }
    }
    if !to_register.is_empty() {
        store
            .register_substituted_from_narinfo(&to_register)
            .map_err(|e| format!("registering substituted store paths: {e}"))?;
    }
    Ok(())
}

fn materialize_eval_artifact(
    sp: &StorePath,
    artifacts: &EvalArtifacts,
    store: &LocalBuildStore,
) -> Result<bool, String> {
    let dest = store.local_physical_path(sp);
    if fs::symlink_metadata(&dest).is_ok() {
        if store.query_built_info(sp).is_none() {
            register_local_source(sp, &dest, store)?;
        }
        return Ok(true);
    }

    if let Some(src) = artifacts.copied_paths.get(sp) {
        fs::create_dir_all(store.physical_store_dir())
            .map_err(|e| format!("creating local store directory: {e}"))?;
        let filter = if artifacts.git_filtered_paths.contains(sp) {
            SourceFilter::Git
        } else {
            SourceFilter::Path
        };
        materialize_path_atomic(src, &dest, filter)?;
        register_local_source(sp, &dest, store)?;
        return Ok(true);
    }

    if let Some(bytes) = artifacts.text_files.get(sp) {
        fs::create_dir_all(store.physical_store_dir())
            .map_err(|e| format!("creating local store directory: {e}"))?;
        materialize_bytes_atomic(bytes, &dest)?;
        register_local_source(sp, &dest, store)?;
        return Ok(true);
    }

    Ok(false)
}

fn register_local_source(
    sp: &StorePath,
    dest: &Path,
    store: &LocalBuildStore,
) -> Result<(), String> {
    let (nar_hash, nar_size) = hash_nar_with_size(dest)
        .map_err(|e| format!("hashing materialized source '{}': {e}", dest.display()))?;
    store
        .register_output(BuiltPathInfo::local(sp.clone(), nar_hash, nar_size))
        .map_err(|e| format!("registering materialized source '{sp}': {e}"))
}

fn materialize_bytes_atomic(bytes: &[u8], dest: &Path) -> Result<(), String> {
    if fs::symlink_metadata(dest).is_ok() {
        return Ok(());
    }
    let parent = dest.parent().ok_or("missing parent directory")?;
    let tmp = tempfile::Builder::new()
        .prefix(".nix-rs-mat-")
        .tempfile_in(parent)
        .map_err(|e| format!("creating temp file: {e}"))?;
    fs::write(tmp.path(), bytes).map_err(|e| format!("writing temp file: {e}"))?;
    canonicalize_tree(tmp.path()).map_err(|e| format!("canonicalizing temp file: {e}"))?;
    if let Err(e) = tmp.persist_noclobber(dest) {
        if fs::symlink_metadata(dest).is_err() {
            return Err(format!("publishing '{}': {}", dest.display(), e.error));
        }
    }
    Ok(())
}

// A private staging directory holds either the directory tree itself (so
// sealed directories are renamed within one parent), or one non-directory
// object. A bounded pipe preserves the NAR walker’s filtering and mode bits.
fn materialize_path_atomic(src: &Path, dest: &Path, filter: SourceFilter) -> Result<(), String> {
    let parent = dest.parent().ok_or("missing parent directory")?;
    let stage = tempfile::Builder::new()
        .prefix(".nix-rs-source-")
        .tempdir_in(parent)
        .map_err(|e| e.to_string())?;
    let directory = src.symlink_metadata().map_err(|e| e.to_string())?.is_dir();
    let root = if directory {
        stage.path().to_owned()
    } else {
        stage.path().join("object")
    };
    std::thread::scope(|scope| -> io::Result<()> {
        let (reader, writer) = io::pipe()?;
        let encoder = scope.spawn(move || {
            let mut out = io::BufWriter::with_capacity(64 * 1024, writer);
            nix_rs_fetcher::encode(src, filter, &mut out)?;
            out.flush()
        });
        let result = restore_nar_stream(&mut io::BufReader::new(reader), &root, directory);
        let encoded = encoder
            .join()
            .map_err(|_| io::Error::other("source encoder panicked"))?;
        result.and(encoded)
    })
    .map_err(|e| format!("materializing '{}': {e}", src.display()))?;
    let published = canonicalize_tree(&root)
        .map_err(|e| e.to_string())
        .and_then(|()| {
            nix_rs_build::verify::publish_atomic(&root, dest).map_err(|e| e.to_string())
        });
    if !matches!(published, Ok(true)) {
        let _ = remove_dir_all_force(&root);
    } else if directory {
        // The temporary path no longer belongs to us after publication.
        let _ = stage.keep();
    }
    published.map(|_| ())
}

fn restore_nar_stream(input: &mut dyn Read, root: &Path, directory: bool) -> io::Result<()> {
    let mut path = root.to_path_buf();
    nar::decode(input, |event| {
        match event {
            NarEvent::Directory => {
                if path != root || !directory {
                    fs::create_dir(&path)?;
                }
                return Ok(());
            }
            NarEvent::Entry(name) => {
                path.push(name);
                return Ok(());
            }
            NarEvent::EndDirectory => {}
            NarEvent::Symlink(target) => symlink(target, &path)?,
            NarEvent::Regular {
                executable,
                contents,
                ..
            } => {
                let mut file = File::create(&path)?;
                io::copy(contents, &mut file)?;
                let mode = if executable { 0o755 } else { 0o644 };
                fs::set_permissions(&path, fs::Permissions::from_mode(mode))?;
            }
        }
        path.pop();
        Ok(())
    })
}

/// Substitute cache hits, materialize eval artifacts, and build any remaining
/// uncached derivation targets in `store` via `BuildScheduler`.
pub(crate) fn realize_targets(
    targets: &[BuildTarget],
    artifacts: &EvalArtifacts,
    store: Arc<LocalBuildStore>,
    host_store_dir: &Path,
    opts: &BuildOptions,
) -> Result<nix_rs_build::BuildReport, String> {
    if targets.is_empty() {
        return Ok(nix_rs_build::BuildReport {
            built: BTreeMap::new(),
            skipped: BTreeSet::new(),
            failed: Vec::new(),
            resolved_targets: BTreeMap::new(),
            total_duration: Duration::ZERO,
            max_concurrency_observed: 0,
        });
    }
    prepare_and_substitute_dag(targets, artifacts, &store, host_store_dir, opts)?;

    let mut sandbox = SandboxConfig::default();
    if opts.scheduler.no_sandbox {
        sandbox.mode = SandboxMode::Disabled;
    }
    sandbox.allow_network_for_fixed_output = !opts.eval.offline;
    sandbox.keep_failed = opts.scheduler.keep_failed;
    sandbox.sandbox_paths = opts.scheduler.sandbox_paths.clone();

    let print_logs = opts.scheduler.print_build_logs;
    let event_hook = if print_logs {
        Some(Arc::new(move |ev: BuildEvent| match ev {
            BuildEvent::Started { drv_path, .. } => {
                eprintln!("building '{}'...", drv_path.base_name());
            }
            BuildEvent::LogLine { drv_path, line } => {
                eprintln!("{}> {line}", drv_path.name());
            }
            BuildEvent::Failed { drv_path, error } => {
                eprintln!("error: build of '{}' failed: {error}", drv_path.base_name());
            }
            _ => {}
        }) as nix_rs_build::BuildEventHook)
    } else {
        None
    };

    let config = BuildConfig {
        max_jobs: opts.scheduler.max_jobs,
        cores_per_job: opts.scheduler.cores,
        keep_going: opts.scheduler.keep_going,
        force_rebuild: opts.scheduler.force_rebuild,
        timeout: opts.scheduler.timeout,
        max_silent_time: opts.scheduler.max_silent_time,
        sandbox,
        event_hook,
    };

    let scheduler = BuildScheduler::new(store, config);
    scheduler.build(targets).map_err(|e| e.to_string())
}

/// Execute native `nix-rs build`.
pub fn run(opts: BuildOptions, out: &mut dyn Write) -> Result<(), String> {
    let (store, host) = open_build_store(opts.stores.store.as_ref(), opts.eval.impure)?;
    let batch = Batch::resolve(&opts, crate::flake::Kind::Build, &store, false)?;
    let report = realize_targets(
        &batch.targets,
        &batch.artifacts,
        Arc::clone(&store),
        &host,
        &opts,
    )?;
    // Collect ordered realized outputs for links / --print-out-paths / --json.
    let mut link_entries: Vec<(String, StorePath)> = Vec::new();
    let mut json_entries: Vec<Value> = Vec::new();

    for slot in &batch.slots {
        let Slot::Drv(drv_path, order) = slot else {
            return Err("expected a derivation".into());
        };
        let resolved = report
            .resolved_targets
            .get(drv_path)
            .cloned()
            .unwrap_or_default();
        let mut out_json = Map::new();
        for name in order {
            if let Some(sp) = resolved.get(name) {
                link_entries.push((name.clone(), sp.clone()));
                out_json.insert(name.clone(), Value::String(sp.as_str().to_owned()));
            }
        }
        json_entries.push(json!({
            "drvPath": drv_path.as_str(),
            "outputs": Value::Object(out_json),
        }));
    }

    if !opts.no_link {
        create_out_links(&opts.out_link, &link_entries, &store)?;
    }

    if opts.json {
        let rendered =
            serde_json::to_string(&Value::Array(json_entries)).map_err(|e| e.to_string())?;
        writeln!(out, "{rendered}").map_err(|e| e.to_string())?;
    } else if opts.print_out_paths {
        for (_, sp) in &link_entries {
            writeln!(out, "{sp}").map_err(|e| e.to_string())?;
        }
    }

    Ok(())
}

fn create_out_links(
    base_link: &Path,
    entries: &[(String, StorePath)],
    store: &LocalBuildStore,
) -> Result<(), String> {
    let mut counts: BTreeMap<&str, usize> = BTreeMap::new();
    for (out_name, sp) in entries {
        let c = counts.entry(out_name.as_str()).or_insert(0);
        *c += 1;
        let suffix = if out_name == "out" {
            if *c == 1 {
                String::new()
            } else {
                format!("-{}", *c - 1)
            }
        } else if *c == 1 {
            format!("-{out_name}")
        } else {
            format!("-{out_name}-{}", *c - 1)
        };
        let mut link_os = base_link.as_os_str().to_os_string();
        link_os.push(suffix);
        let link_path = PathBuf::from(link_os);

        let target = store
            .resolve_physical_path(sp)
            .unwrap_or_else(|| store.local_physical_path(sp));

        crate::atomic_symlink(&target, &link_path)?;
    }
    Ok(())
}

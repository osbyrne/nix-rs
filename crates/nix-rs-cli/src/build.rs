//! Native `nix-rs build` driver backed by `nix-rs-build`'s parallel DAG scheduler
//! and Linux namespace sandbox.
//!
//! Activated when `NIX_RS_NATIVE=build` or `NIX_RS_SHADOW=build` is set and the
//! targets are local `.drv` store paths (optionally with `^out` / `^*` output selectors).
//! Flake installables, `--expr` builds, and remote stores stay in passthrough mode.

use crate::native::Command;
use nix_rs_build::{
    BuildConfig, BuildEvent, BuildScheduler, BuildTarget, LocalBuildStore, SandboxConfig,
    SandboxMode, SandboxPathMapping,
};
use nix_rs_core::{DispatchMode, StorePath, DEFAULT_STORE_DIR};
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::fs;
use std::io::Write;
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

/// Identify whether a `build` invocation should be handled natively.
pub fn identify(args: &[OsString], mode: DispatchMode) -> Option<Command> {
    if mode == DispatchMode::Passthrough {
        return None;
    }

    // Only claim explicit `.drv` builds (or --help / --version). Leave flake
    // installables, `--expr`, `--file`, etc. in passthrough to bootstrap Nix.
    let mut saw_target = false;
    let mut i = 0;
    let mut after_double_dash = false;
    while i < args.len() {
        let Some(s) = args[i].to_str() else {
            return None;
        };
        if after_double_dash {
            if !looks_like_drv_installable(s) {
                return None;
            }
            saw_target = true;
            i += 1;
            continue;
        }
        if s == "--" {
            after_double_dash = true;
            i += 1;
            continue;
        }
        if !s.starts_with('-') {
            if !looks_like_drv_installable(s) {
                return None;
            }
            saw_target = true;
            i += 1;
            continue;
        }
        match s {
            "--help" | "--version" => return Some(Command::Build),
            "--expr" | "--file" | "-f" => return None,
            "-j" | "--max-jobs" | "--cores" | "--timeout" | "--max-build-time"
            | "--max-silent-time" | "-o" | "--out-link" | "--sandbox-path" => {
                i += 2;
            }
            "-k" | "--keep-going" | "--no-link" | "--print-out-paths" | "--json"
            | "--rebuild" | "--check" | "--no-sandbox" | "--keep-failed" => {
                i += 1;
            }
            _ => {
                let arity = crate::global_arity(s).unwrap_or(0);
                i += 1 + arity;
            }
        }
    }

    if saw_target {
        Some(Command::Build)
    } else {
        None
    }
}

fn looks_like_drv_installable(raw: &str) -> bool {
    let base = raw.split_once('^').map_or(raw, |(left, _)| left);
    base.ends_with(".drv")
}

struct BuildOptions {
    store_spec: Option<String>,
    max_jobs: usize,
    cores: usize,
    keep_going: bool,
    force_rebuild: bool,
    timeout: Option<Duration>,
    max_silent_time: Option<Duration>,
    no_link: bool,
    out_link: PathBuf,
    print_out_paths: bool,
    json: bool,
    print_build_logs: bool,
    no_sandbox: bool,
    keep_failed: bool,
    sandbox_paths: Vec<SandboxPathMapping>,
    targets: Vec<String>,
}

fn parse_options(args: &[OsString], out: &mut dyn Write) -> Result<Option<BuildOptions>, String> {
    let mut opts = BuildOptions {
        store_spec: None,
        max_jobs: 0,
        cores: 0,
        keep_going: false,
        force_rebuild: false,
        timeout: None,
        max_silent_time: None,
        no_link: false,
        out_link: PathBuf::from("result"),
        print_out_paths: false,
        json: false,
        print_build_logs: false,
        no_sandbox: false,
        keep_failed: false,
        sandbox_paths: Vec::new(),
        targets: Vec::new(),
    };

    let mut seen_cmd = false;
    let mut after_double_dash = false;
    let mut iter = args.iter();

    while let Some(arg) = iter.next() {
        let s = arg.to_str().ok_or("invalid UTF-8 argument")?;
        if after_double_dash {
            opts.targets.push(s.to_owned());
            continue;
        }
        if s == "--" {
            after_double_dash = true;
            continue;
        }
        if !s.starts_with('-') {
            if !seen_cmd {
                seen_cmd = true; // "build"
            } else {
                opts.targets.push(s.to_owned());
            }
            continue;
        }

        let mut next_val = |flag: &str| {
            iter.next()
                .and_then(|v| v.to_str())
                .map(str::to_owned)
                .ok_or_else(|| format!("missing value for {flag}"))
        };

        match s {
            "--help" => {
                writeln!(
                    out,
                    "Usage: nix-rs build [--store local?root=DIR] [-j N|auto] [--cores N] \
                     [-k|--keep-going] [--timeout SECS] [--max-silent-time SECS] [--no-link] \
                     [-o PATH] [--print-out-paths] [--json] [-L|--print-build-logs] \
                     [--rebuild] [--no-sandbox] [--keep-failed] DRV[^OUTPUTS]..."
                )
                .map_err(|e| e.to_string())?;
                return Ok(None);
            }
            "--version" => {
                writeln!(out, "nix-rs {}", crate::VERSION).map_err(|e| e.to_string())?;
                return Ok(None);
            }
            "--store" => opts.store_spec = Some(next_val(s)?),
            "-j" | "--max-jobs" => {
                let raw = next_val(s)?;
                opts.max_jobs = if raw == "auto" {
                    0
                } else {
                    raw.parse::<usize>()
                        .map_err(|_| format!("invalid --max-jobs value '{raw}'"))?
                };
            }
            "--cores" => {
                let raw = next_val(s)?;
                opts.cores = raw
                    .parse::<usize>()
                    .map_err(|_| format!("invalid --cores value '{raw}'"))?;
            }
            "-k" | "--keep-going" => opts.keep_going = true,
            "--rebuild" | "--check" => opts.force_rebuild = true,
            "--timeout" | "--max-build-time" => {
                let raw = next_val(s)?;
                let secs = raw
                    .parse::<u64>()
                    .map_err(|_| format!("invalid {s} seconds '{raw}'"))?;
                opts.timeout = if secs == 0 {
                    None
                } else {
                    Some(Duration::from_secs(secs))
                };
            }
            "--max-silent-time" => {
                let raw = next_val(s)?;
                let secs = raw
                    .parse::<u64>()
                    .map_err(|_| format!("invalid --max-silent-time seconds '{raw}'"))?;
                opts.max_silent_time = if secs == 0 {
                    None
                } else {
                    Some(Duration::from_secs(secs))
                };
            }
            "--no-link" => opts.no_link = true,
            "-o" | "--out-link" => opts.out_link = PathBuf::from(next_val(s)?),
            "--print-out-paths" => opts.print_out_paths = true,
            "--json" => opts.json = true,
            "-L" | "--print-build-logs" => opts.print_build_logs = true,
            "--no-sandbox" => opts.no_sandbox = true,
            "--keep-failed" => opts.keep_failed = true,
            "--sandbox-path" => {
                let raw = next_val(s)?;
                let (target, source) = match raw.split_once('=') {
                    Some((t, src)) => (PathBuf::from(t), PathBuf::from(src)),
                    None => (PathBuf::from(&raw), PathBuf::from(&raw)),
                };
                opts.sandbox_paths.push(SandboxPathMapping {
                    target,
                    source,
                    read_only: true,
                });
            }
            _ => {
                let arity = crate::global_arity(s)
                    .ok_or_else(|| format!("unrecognised build flag '{s}'"))?;
                for _ in 0..arity {
                    let _ = next_val(s)?;
                }
            }
        }
    }

    if opts.targets.is_empty() {
        return Err("nix-rs build requires at least one .drv target".into());
    }
    Ok(Some(opts))
}

fn open_build_store(spec: Option<&str>) -> Result<LocalBuildStore, String> {
    let store = match spec {
        None | Some("" | "auto" | "local") => {
            let store_dir = std::env::var("NIX_STORE_DIR")
                .ok()
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| DEFAULT_STORE_DIR.to_owned());
            LocalBuildStore::open_directory(&store_dir, &store_dir)
                .map_err(|e| e.to_string())?
                .with_host_backing_store()
        }
        Some(other) => {
            if let Some(query) = other.strip_prefix("local?") {
                let mut root: Option<PathBuf> = None;
                let mut store_dir = DEFAULT_STORE_DIR.to_owned();
                for pair in query.split('&') {
                    if pair.is_empty() {
                        continue;
                    }
                    let (k, v) = pair
                        .split_once('=')
                        .ok_or_else(|| format!("invalid store query parameter '{pair}'"))?;
                    match k {
                        "root" => root = Some(PathBuf::from(v)),
                        "store" => store_dir = v.to_owned(),
                        _ => {
                            return Err(format!(
                                "unsupported store query parameter '{k}' in '{other}'"
                            ));
                        }
                    }
                }
                let root = root.ok_or_else(|| {
                    format!("--store '{other}' requires a root=<dir> parameter")
                })?;
                LocalBuildStore::open_local_root_in(root, store_dir)
                    .map_err(|e| e.to_string())?
                    .with_host_backing_store()
            } else if other.starts_with('/') {
                LocalBuildStore::open_local_root(Path::new(other))
                    .map_err(|e| e.to_string())?
                    .with_host_backing_store()
            } else {
                return Err(format!(
                    "unsupported --store '{other}' for native local build"
                ));
            }
        }
    };
    Ok(store)
}

fn parse_target_spec(
    raw: &str,
    store: &mut LocalBuildStore,
) -> Result<(BuildTarget, Vec<String>), String> {
    let (drv_part, output_spec) = match raw.split_once('^') {
        Some((left, right)) => (left, Some(right)),
        None => (raw, None),
    };

    let store_dir = store.store_dir().to_owned();
    let drv_path = if let Ok(sp) = StorePath::parse_in(&store_dir, drv_part) {
        sp
    } else {
        // Allow local filesystem path pointing to `<some_dir>/<hash>-<name>.drv`.
        let p = Path::new(drv_part);
        let base = p
            .file_name()
            .and_then(|s| s.to_str())
            .ok_or_else(|| format!("invalid derivation path '{drv_part}'"))?;
        let sp = StorePath::parse_in(&store_dir, &format!("{store_dir}/{base}"))
            .map_err(|e| format!("invalid derivation path '{drv_part}': {e}"))?;
        if p.is_file() {
            let bytes = fs::read(p)
                .map_err(|e| format!("failed to read derivation '{}': {e}", p.display()))?;
            let drv = nix_rs_core::derivation::Derivation::parse_in(&store_dir, &bytes)?;
            store.insert_derivation(sp.clone(), drv);
        }
        sp
    };

    let drv = store.load_derivation(&drv_path).map_err(|e| e.to_string())?;
    let requested_order: Vec<String> = match output_spec {
        Some("*") => drv.outputs.keys().cloned().collect(),
        Some(list) => list
            .split(',')
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .collect(),
        None => {
            if drv.outputs.contains_key("out") {
                vec!["out".to_owned()]
            } else if let Some(first) = drv.outputs.keys().next() {
                vec![first.clone()]
            } else {
                return Err(format!("derivation '{drv_path}' declares no outputs"));
            }
        }
    };

    let outputs: BTreeSet<String> = requested_order.iter().cloned().collect();
    Ok((BuildTarget { drv_path, outputs }, requested_order))
}

/// Execute native `nix-rs build`.
pub fn run(args: &[OsString], out: &mut dyn Write) -> Result<(), String> {
    let Some(opts) = parse_options(args, out)? else {
        return Ok(());
    };

    let mut store = open_build_store(opts.store_spec.as_deref())?;

    let mut targets = Vec::with_capacity(opts.targets.len());
    let mut target_output_orders: Vec<(StorePath, Vec<String>)> =
        Vec::with_capacity(opts.targets.len());
    for raw in &opts.targets {
        let (target, order) = parse_target_spec(raw, &mut store)?;
        target_output_orders.push((target.drv_path.clone(), order));
        targets.push(target);
    }

    let store = Arc::new(store);
    let mut sandbox = SandboxConfig::default();
    if opts.no_sandbox {
        sandbox.mode = SandboxMode::Disabled;
    }
    sandbox.keep_failed = opts.keep_failed;
    sandbox.sandbox_paths = opts.sandbox_paths;

    let print_logs = opts.print_build_logs;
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
        max_jobs: opts.max_jobs,
        cores_per_job: opts.cores,
        keep_going: opts.keep_going,
        force_rebuild: opts.force_rebuild,
        timeout: opts.timeout,
        max_silent_time: opts.max_silent_time,
        sandbox,
        event_hook,
    };

    let scheduler = BuildScheduler::new(Arc::clone(&store), config);
    let report = scheduler.build(&targets).map_err(|e| e.to_string())?;

    // Collect ordered realized outputs for links / --print-out-paths / --json.
    let mut link_entries: Vec<(String, StorePath)> = Vec::new();
    let mut json_entries: Vec<Value> = Vec::new();

    for (drv_path, order) in &target_output_orders {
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
        let rendered = serde_json::to_string(&Value::Array(json_entries))
            .map_err(|e| e.to_string())?;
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
    for (idx, (out_name, sp)) in entries.iter().enumerate() {
        let suffix = if idx == 0 && out_name == "out" {
            String::new()
        } else if out_name == "out" {
            format!("-{idx}")
        } else {
            let c = counts.entry(out_name.as_str()).or_insert(0);
            *c += 1;
            if *c == 1 {
                format!("-{out_name}")
            } else {
                format!("-{out_name}-{c}")
            }
        };
        let mut link_os = base_link.as_os_str().to_os_string();
        link_os.push(suffix);
        let link_path = PathBuf::from(link_os);

        let target = store.local_physical_path(sp);
        if fs::symlink_metadata(&link_path).is_ok() {
            fs::remove_file(&link_path)
                .map_err(|e| format!("removing existing out-link '{}': {e}", link_path.display()))?;
        }
        symlink(&target, &link_path).map_err(|e| {
            format!(
                "creating out-link '{}' -> '{}': {e}",
                link_path.display(),
                target.display()
            )
        })?;
    }
    Ok(())
}

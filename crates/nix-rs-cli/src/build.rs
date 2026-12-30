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

use crate::native::Command;
use nix_rs_build::{
    canonicalize_tree, hash_nar_with_size, remove_dir_all_force, BuildConfig, BuildEvent,
    BuildScheduler, BuildTarget, BuiltPathInfo, LocalBuildStore, SandboxConfig, SandboxMode,
    SandboxPathMapping,
};
use nix_rs_core::{
    derivation::Derivation,
    nar::{self, Event as NarEvent},
    DispatchMode, StorePath, DEFAULT_STORE_DIR,
};
use nix_rs_eval::{
    compile, evaluate_flake_with_artifacts, evaluate_with_config_and_artifacts, host_system, parse,
    parse_nix_path, EvalArtifacts, EvalConfig, Output as EvalOutputMode, SearchPathEntry,
};
use nix_rs_fetcher::{
    flake::{fetch, parse_url},
    SourceFilter,
};
use nix_rs_store::{
    narinfo_config_from_nix_conf, realize_paths, Deduplication, NarInfo, NarInfoConfig,
    RealizeConfig, TrustedKey,
};
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::ffi::OsString;
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::{mpsc, Arc};
use std::time::Duration;

/// Identify whether a `build` invocation should be handled natively.
pub fn identify(args: &[OsString], cmd_idx: usize, mode: DispatchMode) -> Option<Command> {
    if mode == DispatchMode::Passthrough {
        return None;
    }

    // Reject unsupported global store specs passed before `build`.
    let mut g = 0;
    while g < cmd_idx {
        let Some(flag) = args[g].to_str() else {
            return None;
        };
        match flag {
            "--store" | "--eval-store" => {
                let val = args.get(g + 1).and_then(|s| s.to_str()).unwrap_or("");
                if !is_supported_store_spec(val) {
                    return None;
                }
                g += 2;
            }
            _ => {
                g += 1 + crate::global_arity(flag).unwrap_or(0);
            }
        }
    }

    let tail = &args[cmd_idx + 1..];
    let mut has_expr_or_file = false;
    let mut targets: Vec<&str> = Vec::new();
    let mut i = 0;
    let mut after_double_dash = false;

    while i < tail.len() {
        let Some(s) = tail[i].to_str() else {
            return None;
        };
        if after_double_dash {
            targets.push(s);
            i += 1;
            continue;
        }
        if s == "--" {
            after_double_dash = true;
            i += 1;
            continue;
        }
        if !s.starts_with('-') {
            targets.push(s);
            i += 1;
            continue;
        }
        match s {
            "--help" | "--version" => return Some(Command::Build),
            "--expr" | "--file" | "-f" => {
                has_expr_or_file = true;
                i += 2;
            }
            "--store" | "--eval-store" => {
                let val = tail.get(i + 1).and_then(|v| v.to_str()).unwrap_or("");
                if !is_supported_store_spec(val) {
                    return None;
                }
                i += 2;
            }
            "--arg" | "--argstr" | "--option" => {
                i += 3;
            }
            "-j" | "--max-jobs" | "--cores" | "--timeout" | "--max-build-time"
            | "--max-silent-time" | "-o" | "--out-link" | "--sandbox-path" | "--system"
            | "-I" | "--include" | "--substituters" | "--extra-substituters"
            | "--trusted-public-keys" | "--extra-trusted-public-keys" | "--apply" => {
                i += 2;
            }
            "-k"
            | "--keep-going"
            | "--no-link"
            | "--print-out-paths"
            | "--json"
            | "--rebuild"
            | "--check"
            | "--no-sandbox"
            | "--keep-failed"
            | "--impure"
            | "--offline"
            | "--refresh"
            | "--no-substitute"
            | "--no-eval-cache"
            | "--eval-cache"
            | "--no-write-lock-file"
            | "--no-update-lock-file"
            | "--no-registries"
            | "--no-use-registries"
            | "--no-warn-dirty"
            | "--warn-dirty"
            | "--show-trace"
            | "--accept-flake-config"
            | "--no-accept-flake-config"
            | "-L"
            | "--print-build-logs"
            | "-v"
            | "--verbose"
            | "--quiet"
            | "--debug" => {
                i += 1;
            }
            _ => {
                let arity = crate::global_arity(s)?;
                i += 1 + arity;
            }
        }
    }

    if has_expr_or_file || targets.is_empty() {
        return Some(Command::Build);
    }

    // Claim explicit flake installables and `.drv` paths; leave registry
    // installables (e.g. `nixpkgs#hello`) in passthrough to bootstrap Nix.
    if targets
        .iter()
        .all(|raw| looks_like_drv_installable(raw) || looks_like_explicit_flake(raw))
    {
        Some(Command::Build)
    } else {
        None
    }
}

pub(crate) fn is_supported_store_spec(spec: &str) -> bool {
    spec.is_empty()
        || spec == "auto"
        || spec == "local"
        || spec.starts_with("local?")
        || spec.starts_with('/')
}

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

pub(crate) fn looks_like_explicit_flake(raw: &str) -> bool {
    let (base, _) = split_output_selector(raw);
    super::flake::explicit(base)
}

pub(crate) struct BuildOptions {
    pub(crate) store_spec: Option<String>,
    pub(crate) system: String,
    pub(crate) file: Option<PathBuf>,
    pub(crate) expr: Option<String>,
    pub(crate) apply: Option<String>,
    pub(crate) args_nix: Vec<(String, String)>,
    pub(crate) args_str: Vec<(String, String)>,
    pub(crate) includes: Vec<SearchPathEntry>,
    pub(crate) impure: bool,
    pub(crate) offline: bool,
    pub(crate) no_update_lock: bool,
    pub(crate) no_substitute: bool,
    pub(crate) override_substituters: Option<Vec<String>>,
    pub(crate) extra_substituters: Vec<String>,
    pub(crate) override_keys: Option<Vec<String>>,
    pub(crate) extra_keys: Vec<String>,
    pub(crate) max_jobs: usize,
    pub(crate) cores: usize,
    pub(crate) keep_going: bool,
    pub(crate) force_rebuild: bool,
    pub(crate) timeout: Option<Duration>,
    pub(crate) max_silent_time: Option<Duration>,
    pub(crate) no_link: bool,
    pub(crate) out_link: PathBuf,
    pub(crate) print_out_paths: bool,
    pub(crate) json: bool,
    pub(crate) print_build_logs: bool,
    pub(crate) no_sandbox: bool,
    pub(crate) keep_failed: bool,
    pub(crate) sandbox_paths: Vec<SandboxPathMapping>,
    pub(crate) targets: Vec<String>,
}

impl BuildOptions {
    pub(crate) fn new_default() -> Self {
        Self {
            store_spec: None,
            system: host_system().to_owned(),
            file: None,
            expr: None,
            apply: None,
            args_nix: Vec::new(),
            args_str: Vec::new(),
            includes: Vec::new(),
            impure: false,
            offline: false,
            no_update_lock: false,
            no_substitute: false,
            override_substituters: None,
            extra_substituters: Vec::new(),
            override_keys: None,
            extra_keys: Vec::new(),
            max_jobs: 0,
            cores: 0,
            keep_going: false,
            force_rebuild: false,
            timeout: None,
            max_silent_time: None,
            no_link: true,
            out_link: PathBuf::from("result"),
            print_out_paths: false,
            json: false,
            print_build_logs: false,
            no_sandbox: false,
            keep_failed: false,
            sandbox_paths: Vec::new(),
            targets: Vec::new(),
        }
    }
}

fn parse_options(args: &[OsString], out: &mut dyn Write) -> Result<Option<BuildOptions>, String> {
    let mut opts = BuildOptions {
        store_spec: None,
        system: host_system().to_owned(),
        file: None,
        expr: None,
        apply: None,
        args_nix: Vec::new(),
        args_str: Vec::new(),
        includes: Vec::new(),
        impure: false,
        offline: false,
        no_update_lock: false,
        no_substitute: false,
        override_substituters: None,
        extra_substituters: Vec::new(),
        override_keys: None,
        extra_keys: Vec::new(),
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
                    "Usage: nix-rs build [--store local?root=DIR] [--system SYS] \
                     [--impure] [--offline] [--no-substitute] [--substituters URLS] \
                     [--trusted-public-keys KEYS] [-f FILE|--expr EXPR] [-j N|auto] \
                     [--cores N] [-k|--keep-going] [--timeout SECS] [--max-silent-time SECS] \
                     [--no-link] [-o PATH] [--print-out-paths] [--json] [-L|--print-build-logs] \
                     [--rebuild] [--no-sandbox] [--keep-failed] [INSTALLABLE[^OUTPUTS]...]"
                )
                .map_err(|e| e.to_string())?;
                return Ok(None);
            }
            "--version" => {
                writeln!(out, "nix-rs {}", crate::VERSION).map_err(|e| e.to_string())?;
                return Ok(None);
            }
            "--store" | "--eval-store" => opts.store_spec = Some(next_val(s)?),
            "--system" => opts.system = next_val(s)?,
            "--file" | "-f" => opts.file = Some(PathBuf::from(next_val(s)?)),
            "--expr" => opts.expr = Some(next_val(s)?),
            "--apply" => opts.apply = Some(next_val(s)?),
            "-I" | "--include" => {
                opts.includes
                    .push(SearchPathEntry::parse_include(&next_val(s)?));
            }
            "--arg" => {
                let k = next_val(s)?;
                let v = next_val(s)?;
                opts.args_nix.push((k, v));
            }
            "--argstr" => {
                let k = next_val(s)?;
                let v = next_val(s)?;
                opts.args_str.push((k, v));
            }
            "--impure" => opts.impure = true,
            "--offline" => opts.offline = true,
            "--no-update-lock-file" => opts.no_update_lock = true,
            "--no-substitute" => opts.no_substitute = true,
            "--refresh"
            | "--no-eval-cache"
            | "--eval-cache"
            | "--no-write-lock-file"
            | "--no-registries"
            | "--no-use-registries"
            | "--no-warn-dirty"
            | "--warn-dirty"
            | "--show-trace"
            | "--accept-flake-config"
            | "--no-accept-flake-config"
            | "--quiet"
            | "--verbose"
            | "-v"
            | "--debug" => {}
            "--substituters" => {
                opts.override_substituters = Some(
                    next_val(s)?
                        .split_ascii_whitespace()
                        .map(str::to_owned)
                        .collect(),
                );
            }
            "--extra-substituters" => {
                opts.extra_substituters
                    .extend(next_val(s)?.split_ascii_whitespace().map(str::to_owned));
            }
            "--trusted-public-keys" => {
                opts.override_keys = Some(
                    next_val(s)?
                        .split_ascii_whitespace()
                        .map(str::to_owned)
                        .collect(),
                );
            }
            "--extra-trusted-public-keys" => {
                opts.extra_keys
                    .extend(next_val(s)?.split_ascii_whitespace().map(str::to_owned));
            }
            "--option" => {
                let key = next_val(s)?;
                let val = next_val(s)?;
                match key.as_str() {
                    "system" => opts.system = val,
                    "substituters" => {
                        opts.override_substituters = Some(
                            val.split_ascii_whitespace()
                                .map(str::to_owned)
                                .collect(),
                        );
                    }
                    "extra-substituters" => {
                        opts.extra_substituters
                            .extend(val.split_ascii_whitespace().map(str::to_owned));
                    }
                    "trusted-public-keys" => {
                        opts.override_keys = Some(
                            val.split_ascii_whitespace()
                                .map(str::to_owned)
                                .collect(),
                        );
                    }
                    "extra-trusted-public-keys" => {
                        opts.extra_keys
                            .extend(val.split_ascii_whitespace().map(str::to_owned));
                    }
                    "substitute" => opts.no_substitute = matches!(val.as_str(), "false" | "0"),
                    "sandbox" => opts.no_sandbox = matches!(val.as_str(), "false" | "0"),
                    "max-jobs" => {
                        opts.max_jobs = if val == "auto" {
                            0
                        } else {
                            val.parse::<usize>()
                                .map_err(|_| format!("invalid max-jobs value '{val}'"))?
                        };
                    }
                    "cores" => {
                        opts.cores = val
                            .parse::<usize>()
                            .map_err(|_| format!("invalid cores value '{val}'"))?;
                    }
                    _ => {}
                }
            }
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

    Ok(Some(opts))
}

fn cache_base_dir() -> PathBuf {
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
        env::current_dir()
            .map(|cwd| cwd.join(&raw))
            .unwrap_or(raw)
    }
}

pub(crate) fn open_build_store(spec: Option<&str>) -> Result<(LocalBuildStore, PathBuf), String> {
    let default_store_dir = env::var("NIX_STORE_DIR")
        .ok()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| DEFAULT_STORE_DIR.to_owned());

    match spec {
        None | Some("" | "auto" | "local") => {
            if default_store_dir != DEFAULT_STORE_DIR {
                let host_dir = PathBuf::from(&default_store_dir);
                let store = LocalBuildStore::open_directory(&host_dir, &default_store_dir)
                    .map_err(|e| e.to_string())?
                    .with_host_backing_store().map_err(|e| e.to_string())?;
                Ok((store, host_dir))
            } else {
                // Keep host `/nix/store` strictly read-only while realizing
                // newly substituted or locally built outputs in the unprivileged
                // local store root (`$XDG_CACHE_HOME/nix-rs/local-store`) with
                // full SQLite metadata registration.
                let local_root = cache_base_dir().join("local-store");
                let store = LocalBuildStore::open_local_root_in(&local_root, &default_store_dir)
                    .map_err(|e| e.to_string())?
                    .with_host_backing_store().map_err(|e| e.to_string())?;
                Ok((store, PathBuf::from(&default_store_dir)))
            }
        }
        Some(other) => {
            if let Some(query) = other.strip_prefix("local?") {
                let mut root: Option<PathBuf> = None;
                let mut store_dir = default_store_dir;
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
                let host_dir = PathBuf::from(&store_dir);
                let store = LocalBuildStore::open_local_root_in(root, store_dir)
                    .map_err(|e| e.to_string())?
                    .with_host_backing_store().map_err(|e| e.to_string())?;
                Ok((store, host_dir))
            } else if other.starts_with('/') {
                let host_dir = PathBuf::from(&default_store_dir);
                let store = LocalBuildStore::open_local_root_in(Path::new(other), default_store_dir)
                    .map_err(|e| e.to_string())?
                    .with_host_backing_store().map_err(|e| e.to_string())?;
                Ok((store, host_dir))
            } else {
                Err(format!(
                    "unsupported --store '{other}' for native local build"
                ))
            }
        }
    }
}

pub(crate) fn parse_attr_path(s: &str) -> Result<Vec<String>, String> {
    let mut path = Vec::new();
    let mut part = String::new();
    let mut quoted = false;
    for ch in s.chars() {
        match ch {
            '"' => quoted = !quoted,
            '.' if !quoted => path.push(std::mem::take(&mut part)),
            _ => part.push(ch),
        }
    }
    path.push(part);
    if quoted || path.iter().any(String::is_empty) {
        return Err(format!("invalid attribute path '{s}'"));
    }
    Ok(path)
}

fn build_flake_candidates(fragment: &str, system: &str) -> Result<Value, String> {
    if fragment.is_empty() {
        return Ok(json!([
            ["packages", system, "default"],
            ["defaultPackage", system]
        ]));
    }
    if let Some(absolute) = fragment.strip_prefix('.') {
        return Ok(json!([parse_attr_path(absolute)?]));
    }
    let path = parse_attr_path(fragment)?;
    let mut paths = Vec::new();
    for prefix in ["packages", "defaultPackage", "legacyPackages"] {
        let mut p = vec![prefix.to_string(), system.to_owned()];
        p.extend_from_slice(&path);
        paths.push(p);
    }
    paths.push(path);
    Ok(json!(paths))
}

pub(crate) fn nix_string_literal(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '$' => out.push_str("\\$"),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn resolve_requested_outputs(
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
    let drv_path = if let Ok(sp) = StorePath::parse_in(&store_dir, drv_part) {
        sp
    } else {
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
            let drv = Derivation::parse_in(&store_dir, &bytes)?;
            store.insert_derivation(sp.clone(), drv);
        }
        sp
    };

    let drv = store.load_derivation(&drv_path).map_err(|e| e.to_string())?;
    let ordered = resolve_requested_outputs(&drv_path, &drv, output_spec, None)?;
    let outputs: BTreeSet<String> = ordered.iter().cloned().collect();
    Ok((BuildTarget { drv_path, outputs }, ordered))
}

pub(crate) fn make_eval_config(opts: &BuildOptions) -> EvalConfig {
    let mut config = EvalConfig::default()
        .with_output(EvalOutputMode::Json)
        .with_impure(opts.impure)
        .with_current_system(opts.system.clone());
    if opts.impure {
        let mut nix_path = opts.includes.clone();
        if let Ok(env_path) = env::var("NIX_PATH") {
            nix_path.extend(parse_nix_path(&env_path));
        }
        config.nix_path = nix_path;
    } else if !opts.includes.is_empty() {
        config.nix_path = opts.includes.clone();
    }
    config
}

pub(crate) fn evaluate_file_or_expr_target(
    opts: &BuildOptions,
    raw_attr: Option<&str>,
    store: &LocalBuildStore,
    artifacts: &mut EvalArtifacts,
) -> Result<(BuildTarget, Vec<String>), String> {
    let (attr_part, output_spec) = match raw_attr {
        Some(raw) => {
            let (a, o) = split_output_selector(raw);
            (if a.is_empty() { None } else { Some(a) }, o)
        }
        None => (None, None),
    };

    let mut config = make_eval_config(opts);
    let base_expr = if let Some(file_path) = &opts.file {
        let mut target = file_path.clone();
        if target.is_dir() {
            target = target.join("default.nix");
        }
        let canon = fs::canonicalize(&target)
            .map_err(|e| format!("cannot resolve '{}': {e}", target.display()))?;
        config.base_dir = canon.parent().map(PathBuf::from);
        config.source_name = Some(canon.to_string_lossy().into_owned());
        config.is_file = true;
        format!("import {}", nix_string_literal(&canon.to_string_lossy()))
    } else {
        format!("({})", opts.expr.as_deref().unwrap())
    };

    let mut arg_bindings = String::new();
    for (k, v) in &opts.args_nix {
        arg_bindings.push_str(&format!("{} = ({}); ", nix_string_literal(k), v));
    }
    for (k, v) in &opts.args_str {
        arg_bindings.push_str(&format!(
            "{} = {}; ",
            nix_string_literal(k),
            nix_string_literal(v)
        ));
    }

    let attr_select = if let Some(attr) = attr_part {
        let parts = parse_attr_path(attr)?;
        let mut sel = String::new();
        for p in parts {
            sel.push_str(&format!(".{}", nix_string_literal(&p)));
        }
        sel
    } else {
        String::new()
    };

    let apply_wrap = match &opts.apply {
        Some(f) => format!("({f}) (selected)"),
        None => "selected".to_owned(),
    };

    let wrapper = format!(
        "let\n  raw = {base_expr};\n  \
         val = if builtins.isFunction raw then raw {{ {arg_bindings} }} else raw;\n  \
         sel = val{attr_select};\n  \
         selected = if builtins.isFunction sel then sel {{ {arg_bindings} }} else sel;\n  \
         target = {apply_wrap};\n\
         in if builtins.isAttrs target && builtins.hasAttr \"drvPath\" target then {{\n  \
           drvPath = target.drvPath;\n  \
           outputName = if builtins.hasAttr \"outputName\" target then target.outputName else null;\n  \
           firstOutput = if builtins.hasAttr \"outputs\" target && builtins.isList target.outputs && target.outputs != [] then builtins.head target.outputs else null;\n  \
           outputsToInstall = if builtins.hasAttr \"meta\" target && builtins.isAttrs target.meta && builtins.hasAttr \"outputsToInstall\" target.meta && builtins.isList target.meta.outputsToInstall then target.meta.outputsToInstall else null;\n\
         }} else throw \"expression did not evaluate to a derivation\""
    );

    let ast = parse(&wrapper).map_err(|e| e.to_string())?;
    let program = compile(&ast);
    let output = evaluate_with_config_and_artifacts(&program, &config)?;
    let meta: Value =
        serde_json::from_str(&output.rendered).map_err(|e| format!("parsing eval result: {e}"))?;
    let drv_str = meta
        .get("drvPath")
        .and_then(Value::as_str)
        .ok_or("evaluation result missing drvPath")?;
    let drv_path = StorePath::parse_in(store.store_dir(), drv_str)
        .map_err(|e| format!("invalid drvPath '{drv_str}': {e}"))?;

    artifacts.extend(output.artifacts);
    for (sp, drv) in &artifacts.derivations {
        store.insert_derivation(sp.clone(), drv.clone());
    }

    let drv = store.load_derivation(&drv_path).map_err(|e| e.to_string())?;
    let ordered = resolve_requested_outputs(&drv_path, &drv, output_spec, Some(&meta))?;
    let outputs: BTreeSet<String> = ordered.iter().cloned().collect();
    Ok((BuildTarget { drv_path, outputs }, ordered))
}

pub(crate) fn evaluate_flake_target(
    opts: &BuildOptions,
    raw: &str,
    store: &LocalBuildStore,
    artifacts: &mut EvalArtifacts,
) -> Result<(BuildTarget, Vec<String>), String> {
    let (installable, output_spec) = split_output_selector(raw);
    let (reference, fragment) = installable.split_once('#').unwrap_or((installable, ""));
    let reference = if reference.is_empty() { "." } else { reference };

    let (root, read_lock, _label) =
        if reference.starts_with(['.', '/']) || reference.starts_with("path:") {
            super::metadata::evaluation_root(reference)?
        } else {
            let attrs = parse_url(reference).map_err(|e| e.to_string())?;
            let root = fetch(
                &attrs,
                &env::current_dir().map_err(|e| e.to_string())?,
                opts.offline,
            )
            .map_err(|e| e.to_string())?;
            (root, true, reference.to_owned())
        };

    let config = make_eval_config(opts);
    let paths = build_flake_candidates(fragment, &opts.system)?;
    let req = json!({
        "readLock": read_lock,
        "noUpdate": opts.no_update_lock,
        "system": opts.system,
        "fragment": if fragment.is_empty() { "packages.default" } else { fragment },
        "paths": paths,
    });

    let projection = match &opts.apply {
        Some(f) => {
            let select = include_str!("select.nix");
            format!(
                "request: outputs: let target = ({f}) (({select}) request outputs); in \
                 if builtins.isAttrs target && builtins.hasAttr \"drvPath\" target then {{ \
                   drvPath = target.drvPath; \
                   outputName = if builtins.hasAttr \"outputName\" target then target.outputName else null; \
                   firstOutput = if builtins.hasAttr \"outputs\" target && builtins.isList target.outputs && target.outputs != [] then builtins.head target.outputs else null; \
                   outputsToInstall = if builtins.hasAttr \"meta\" target && builtins.isAttrs target.meta && builtins.hasAttr \"outputsToInstall\" target.meta && builtins.isList target.meta.outputsToInstall then target.meta.outputsToInstall else null; \
                 }} else throw \"applied value is not a derivation\""
            )
        }
        None => include_str!("build_select.nix").to_owned(),
    };

    let output = evaluate_flake_with_artifacts(root, &config, opts.offline, req, &projection)?;
    let meta: Value =
        serde_json::from_str(&output.rendered).map_err(|e| format!("parsing eval result: {e}"))?;
    let drv_str = meta
        .get("drvPath")
        .and_then(Value::as_str)
        .ok_or("evaluation result missing drvPath")?;
    let drv_path = StorePath::parse_in(store.store_dir(), drv_str)
        .map_err(|e| format!("invalid drvPath '{drv_str}': {e}"))?;

    artifacts.extend(output.artifacts);
    for (sp, drv) in &artifacts.derivations {
        store.insert_derivation(sp.clone(), drv.clone());
    }

    let drv = store.load_derivation(&drv_path).map_err(|e| e.to_string())?;
    let ordered = resolve_requested_outputs(&drv_path, &drv, output_spec, Some(&meta))?;
    let outputs: BTreeSet<String> = ordered.iter().cloned().collect();
    Ok((BuildTarget { drv_path, outputs }, ordered))
}

fn build_substituter_config(opts: &BuildOptions) -> Result<Option<NarInfoConfig>, String> {
    if opts.offline || opts.no_substitute {
        return Ok(None);
    }
    let mut cfg = narinfo_config_from_nix_conf();
    if let Some(override_subs) = &opts.override_substituters {
        cfg.substituters = override_subs.clone();
    }
    for extra in &opts.extra_substituters {
        if !cfg.substituters.contains(extra) {
            cfg.substituters.push(extra.clone());
        }
    }
    if let Some(override_keys) = &opts.override_keys {
        let mut parsed = Vec::with_capacity(override_keys.len());
        for raw in override_keys {
            parsed.push(
                TrustedKey::parse(raw)
                    .map_err(|e| format!("invalid trusted public key '{raw}': {e}"))?,
            );
        }
        cfg.trusted_keys = parsed;
    }
    for extra in &opts.extra_keys {
        cfg.trusted_keys.push(
            TrustedKey::parse(extra)
                .map_err(|e| format!("invalid extra trusted public key '{extra}': {e}"))?,
        );
    }
    if cfg.substituters.is_empty() || cfg.trusted_keys.is_empty() {
        Ok(None)
    } else {
        Ok(Some(cfg))
    }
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
pub(crate) fn prepare_and_substitute_dag(
    targets: &[BuildTarget],
    artifacts: &EvalArtifacts,
    store: &LocalBuildStore,
    host_store_dir: &Path,
    opts: &BuildOptions,
) -> Result<(), String> {
    let sub_cfg = build_substituter_config(opts)?;
    let realize_cfg = RealizeConfig {
        host_store_dir: host_store_dir.to_path_buf(),
        writable_store_dir: store.physical_store_dir().to_path_buf(),
        state_dir: store.state_dir().map(Path::to_path_buf),
        store_dir: store.store_dir().to_owned(),
        offline: opts.offline || opts.no_substitute,
        substituter_config: sub_cfg,
        deduplication: Deduplication::default(),
    };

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
        let mut level_drvs: Vec<(StorePath, Derivation, BTreeSet<String>)> =
            Vec::with_capacity(frontier.len());
        let mut sub_candidates: Vec<StorePath> = Vec::new();

        for (drv_path, req_outputs) in frontier {
            let drv = store.load_derivation(&drv_path).map_err(|e| e.to_string())?;
            if !opts.force_rebuild {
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
            substitute_and_register(&realize_cfg, &sub_candidates, store, opts.print_build_logs)?;
        }

        // 3. For derivations still requiring a local build, materialize `input_srcs`
        //    and queue unvisited `input_drvs` for the next level.
        let mut next_frontier: BTreeMap<StorePath, BTreeSet<String>> = BTreeMap::new();
        let mut missing_input_srcs: Vec<StorePath> = Vec::new();

        for (drv_path, drv, req_outputs) in level_drvs {
            let mut needs_build = opts.force_rebuild;
            for out_name in &req_outputs {
                if needs_build { break; }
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
                opts.print_build_logs,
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
        if artifacts.git_filtered_paths.contains(sp) {
            materialize_git_filtered_atomic(src, &dest)?;
        } else {
            materialize_path_atomic(src, &dest)?;
        }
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

fn unique_staging_path(parent: &Path, prefix: &str) -> PathBuf {
    use std::sync::atomic::{AtomicU64, Ordering};
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let seq = SEQ.fetch_add(1, Ordering::Relaxed);
    parent.join(format!(".{prefix}-{}-{seq}", std::process::id()))
}

fn materialize_path_atomic(src: &Path, dest: &Path) -> Result<(), String> {
    if fs::symlink_metadata(dest).is_ok() {
        return Ok(());
    }
    let parent = dest.parent().ok_or("missing parent directory")?;
    // Stage directly in `parent` so renaming a read-only (`0o555`) directory
    // stays within the same parent directory and does not need to update `..`.
    let staged_root = unique_staging_path(parent, "nix-rs-copy");
    if let Err(e) = copy_recursive(src, &staged_root)
        .and_then(|()| canonicalize_tree(&staged_root).map_err(|e| format!("canonicalizing source tree: {e}")))
    {
        let _ = remove_dir_all_force(&staged_root);
        return Err(e);
    }
    if let Err(e) = fs::rename(&staged_root, dest) {
        let _ = remove_dir_all_force(&staged_root);
        if fs::symlink_metadata(dest).is_err() {
            return Err(format!("publishing '{}': {e}", dest.display()));
        }
    }
    Ok(())
}

/// Stream a Git-filtered working tree through `nix_rs_fetcher::encode(..., SourceFilter::Git)`
/// directly into `nar::decode` in O(1) memory so `.git/` and untracked files are never copied
/// into the store or exposed inside the build sandbox.
fn materialize_git_filtered_atomic(src: &Path, dest: &Path) -> Result<(), String> {
    if fs::symlink_metadata(dest).is_ok() {
        return Ok(());
    }
    let parent = dest.parent().ok_or("missing parent directory")?;
    let staged_root = unique_staging_path(parent, "nix-rs-git");

    let build_res = std::thread::scope(|scope| {
        let (tx, rx) = mpsc::sync_channel::<Vec<u8>>(8);
        let encoder = scope.spawn(move || -> io::Result<()> {
            let mut sink = ChannelWriter {
                tx,
                buf: Vec::with_capacity(64 * 1024),
            };
            nix_rs_fetcher::encode(src, SourceFilter::Git, &mut sink)?;
            sink.flush()
        });

        let mut reader = ChannelReader {
            rx,
            cur: Vec::new(),
            pos: 0,
        };
        let decode_res = restore_nar_stream(&mut reader, &staged_root);
        drop(reader);
        let encode_res = encoder
            .join()
            .map_err(|_| "git source NAR encoder panicked".to_owned())?;
        decode_res.map_err(|e| format!("materializing git source '{}': {e}", src.display()))?;
        encode_res.map_err(|e| format!("encoding git source '{}': {e}", src.display()))?;
        Ok::<(), String>(())
    })
    .and_then(|()| {
        canonicalize_tree(&staged_root).map_err(|e| format!("canonicalizing git source tree: {e}"))
    });

    if let Err(e) = build_res {
        let _ = remove_dir_all_force(&staged_root);
        return Err(e);
    }

    if let Err(e) = fs::rename(&staged_root, dest) {
        let _ = remove_dir_all_force(&staged_root);
        if fs::symlink_metadata(dest).is_err() {
            return Err(format!("publishing '{}': {e}", dest.display()));
        }
    }
    Ok(())
}

struct ChannelWriter {
    tx: mpsc::SyncSender<Vec<u8>>,
    buf: Vec<u8>,
}

impl Write for ChannelWriter {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        self.buf.extend_from_slice(data);
        if self.buf.len() >= 64 * 1024 {
            let chunk = std::mem::replace(&mut self.buf, Vec::with_capacity(64 * 1024));
            self.tx
                .send(chunk)
                .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "NAR decoder closed"))?;
        }
        Ok(data.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        if !self.buf.is_empty() {
            let chunk = std::mem::take(&mut self.buf);
            self.tx
                .send(chunk)
                .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "NAR decoder closed"))?;
        }
        Ok(())
    }
}

struct ChannelReader {
    rx: mpsc::Receiver<Vec<u8>>,
    cur: Vec<u8>,
    pos: usize,
}

impl Read for ChannelReader {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if self.pos >= self.cur.len() {
            match self.rx.recv() {
                Ok(next) => {
                    self.cur = next;
                    self.pos = 0;
                }
                Err(_) => return Ok(0),
            }
        }
        let n = (self.cur.len() - self.pos).min(out.len());
        out[..n].copy_from_slice(&self.cur[self.pos..self.pos + n]);
        self.pos += n;
        Ok(n)
    }
}

fn restore_nar_stream(input: &mut dyn Read, root: &Path) -> io::Result<()> {
    let mut path = root.to_path_buf();
    nar::decode(input, |event| {
        match event {
            NarEvent::Directory => {
                fs::create_dir(&path)?;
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

fn copy_recursive(src: &Path, dst: &Path) -> Result<(), String> {
    let meta = fs::symlink_metadata(src).map_err(|e| format!("stat '{}': {e}", src.display()))?;
    let ft = meta.file_type();
    if ft.is_symlink() {
        let target =
            fs::read_link(src).map_err(|e| format!("readlink '{}': {e}", src.display()))?;
        symlink(&target, dst).map_err(|e| format!("symlink '{}': {e}", dst.display()))?;
    } else if ft.is_dir() {
        fs::create_dir_all(dst).map_err(|e| format!("mkdir '{}': {e}", dst.display()))?;
        for entry in fs::read_dir(src).map_err(|e| format!("readdir '{}': {e}", src.display()))? {
            let entry = entry.map_err(|e| e.to_string())?;
            copy_recursive(&entry.path(), &dst.join(entry.file_name()))?;
        }
    } else {
        fs::copy(src, dst)
            .map_err(|e| format!("copy '{}' -> '{}': {e}", src.display(), dst.display()))?;
        let mode = if meta.permissions().mode() & 0o111 != 0 {
            0o755
        } else {
            0o644
        };
        let _ = fs::set_permissions(dst, fs::Permissions::from_mode(mode));
    }
    Ok(())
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
    if opts.no_sandbox {
        sandbox.mode = SandboxMode::Disabled;
    }
    sandbox.allow_network_for_fixed_output = !opts.offline;
    sandbox.keep_failed = opts.keep_failed;
    sandbox.sandbox_paths = opts.sandbox_paths.clone();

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

    let scheduler = BuildScheduler::new(store, config);
    scheduler.build(targets).map_err(|e| e.to_string())
}

/// Execute native `nix-rs build`.
pub fn run(args: &[OsString], out: &mut dyn Write) -> Result<(), String> {
    let Some(opts) = parse_options(args, out)? else {
        return Ok(());
    };

    let (store, host_store_dir) = open_build_store(opts.store_spec.as_deref())?;
    let mut artifacts = EvalArtifacts::default();
    let mut targets = Vec::new();
    let mut target_output_orders: Vec<(StorePath, Vec<String>)> = Vec::new();

    if opts.file.is_some() || opts.expr.is_some() {
        if opts.targets.is_empty() {
            let (target, order) =
                evaluate_file_or_expr_target(&opts, None, &store, &mut artifacts)?;
            target_output_orders.push((target.drv_path.clone(), order));
            targets.push(target);
        } else {
            for raw in &opts.targets {
                let (target, order) =
                    evaluate_file_or_expr_target(&opts, Some(raw), &store, &mut artifacts)?;
                target_output_orders.push((target.drv_path.clone(), order));
                targets.push(target);
            }
        }
    } else {
        let raw_targets: Vec<String> = if opts.targets.is_empty() {
            vec![".".to_owned()]
        } else {
            opts.targets.clone()
        };
        for raw in &raw_targets {
            let (target, order) = if looks_like_drv_installable(raw) {
                parse_drv_target(raw, &store)?
            } else {
                evaluate_flake_target(&opts, raw, &store, &mut artifacts)?
            };
            target_output_orders.push((target.drv_path.clone(), order));
            targets.push(target);
        }
    }

    // Standalone builds have no upstream evaluator to populate the .drv
    // files referenced by build --json and the local store's deriver records.
    if nix_rs_core::no_bootstrap() {
        for (path, drv) in &artifacts.derivations {
            store.write_derivation(path, drv).map_err(|e| e.to_string())?;
        }
    }

    // Substitute cache hits top-down across the DAG and materialize eval artifacts
    // before handing any remaining uncached derivations to the Linux sandbox scheduler.
    prepare_and_substitute_dag(&targets, &artifacts, &store, &host_store_dir, &opts)?;

    let store = Arc::new(store);
    let mut sandbox = SandboxConfig::default();
    if opts.no_sandbox {
        sandbox.mode = SandboxMode::Disabled;
    }
    sandbox.allow_network_for_fixed_output = !opts.offline;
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

        let parent = link_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let base_name = link_path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("result");
        let tmp_link = parent.join(format!(".{base_name}.tmp.{}.{idx}", std::process::id()));
        let _ = fs::remove_file(&tmp_link);
        symlink(&target, &tmp_link).map_err(|e| {
            format!(
                "creating temporary out-link '{}' -> '{}': {e}",
                tmp_link.display(),
                target.display()
            )
        })?;
        fs::rename(&tmp_link, &link_path).map_err(|e| {
            let _ = fs::remove_file(&tmp_link);
            format!(
                "creating out-link '{}' -> '{}': {e}",
                link_path.display(),
                target.display()
            )
        })?;
    }
    Ok(())
}

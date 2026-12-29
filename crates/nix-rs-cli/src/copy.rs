//! Native `nix-rs copy` implementation supporting local stores, `file://`
//! binary caches, HTTP(S) binary caches, Unix daemons and SSH stores.

use crate::build::{
    evaluate_file_or_expr_target, evaluate_flake_target, looks_like_drv_installable,
    looks_like_explicit_flake, open_build_store, parse_drv_target, realize_targets, BuildOptions,
};
use crate::native::Command as NativeCommand;
use nix_rs_build::BuildTarget;
use nix_rs_core::{DispatchMode, StorePath, DEFAULT_STORE_DIR};
use nix_rs_eval::{EvalArtifacts, SearchPathEntry};
use nix_rs_store::{
    copy_paths, follow_links_to_store_path, narinfo_config_from_nix_conf, query_all_local_paths,
    CopyConfig, StoreEndpoint, TrustedKey,
};
use std::collections::BTreeSet;
use std::env;
use std::ffi::OsString;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::ChildStdin;
use std::sync::Arc;

/// Identify whether a `copy` invocation should be handled natively.
pub fn identify(args: &[OsString], cmd_idx: usize, mode: DispatchMode) -> Option<NativeCommand> {
    if mode == DispatchMode::Passthrough {
        return None;
    }

    let default_store_dir = env::var("NIX_STORE_DIR")
        .ok()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| DEFAULT_STORE_DIR.to_owned());

    let mut g = 0;
    while g < cmd_idx {
        let Some(flag) = args[g].to_str() else {
            return None;
        };
        if matches!(flag, "--store" | "--eval-store") {
            let val = args.get(g + 1).and_then(|s| s.to_str()).unwrap_or("");
            if StoreEndpoint::parse(val, &default_store_dir).is_err() {
                return None;
            }
            g += 2;
        } else {
            g += 1 + crate::global_arity(flag).unwrap_or(0);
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
            "--help" | "--version" => return Some(NativeCommand::Copy),
            "--from" | "--to" | "--store" | "--eval-store" => {
                let val = tail.get(i + 1).and_then(|v| v.to_str()).unwrap_or("");
                if StoreEndpoint::parse(val, &default_store_dir).is_err() {
                    return None;
                }
                i += 2;
            }
            "--expr" | "--file" | "-f" => {
                has_expr_or_file = true;
                i += 2;
            }
            "--arg" | "--argstr" | "--option" => i += 3,
            "--system" | "-I" | "--include" | "--substituters" | "--extra-substituters"
            | "--trusted-public-keys" | "--extra-trusted-public-keys" | "--apply" | "-j"
            | "--max-jobs" | "--cores" => i += 2,
            "--no-check-sigs"
            | "--check-sigs"
            | "--no-recursive"
            | "--all"
            | "--stdin"
            | "-s"
            | "--substitute-on-destination"
            | "--derivation"
            | "--impure"
            | "--offline"
            | "--refresh"
            | "--no-substitute"
            | "--no-sandbox"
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
            | "--debug" => i += 1,
            _ => {
                let arity = crate::global_arity(s)?;
                i += 1 + arity;
            }
        }
    }

    if has_expr_or_file || targets.is_empty() {
        return Some(NativeCommand::Copy);
    }

    // Handle store paths, local files/symlinks, .drv files, and explicit flakes
    // natively; leave registry installables (e.g. `nixpkgs#hello`) in Passthrough.
    if targets.iter().all(|raw| {
        !raw.contains('#') || looks_like_explicit_flake(raw) || looks_like_drv_installable(raw)
    }) {
        Some(NativeCommand::Copy)
    } else {
        None
    }
}

struct CopyCliOptions {
    from_uri: Option<String>,
    to_uri: Option<String>,
    store_uri: Option<String>,
    check_sigs: bool,
    recursive: bool,
    all: bool,
    stdin: bool,
    substitute_on_destination: bool,
    derivation: bool,
    build: BuildOptions,
}

fn parse_options(
    args: &[OsString],
    out: &mut dyn Write,
) -> Result<Option<CopyCliOptions>, String> {
    let mut from_uri = None;
    let mut to_uri = None;
    let mut store_uri = None;
    let mut check_sigs = true;
    let mut recursive = true;
    let mut all = false;
    let mut stdin = false;
    let mut substitute_on_destination = false;
    let mut derivation = false;
    let mut build = BuildOptions::new_default();

    let mut seen_cmd = false;
    let mut after_double_dash = false;
    let mut iter = args.iter();

    while let Some(arg) = iter.next() {
        let s = arg.to_str().ok_or("invalid UTF-8 argument")?;
        if after_double_dash {
            build.targets.push(s.to_owned());
            continue;
        }
        if s == "--" {
            after_double_dash = true;
            continue;
        }
        if !s.starts_with('-') {
            if !seen_cmd {
                seen_cmd = true; // "copy"
            } else {
                build.targets.push(s.to_owned());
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
                    "Usage: nix-rs copy [--from STORE_URI] [--to STORE_URI] [--store STORE_URI] \
                     [--no-check-sigs] [--no-recursive] [--all] [--stdin] \
                     [-s|--substitute-on-destination] [--derivation] [PATHS/INSTALLABLES...]"
                )
                .map_err(|e| e.to_string())?;
                return Ok(None);
            }
            "--version" => {
                writeln!(out, "nix-rs {}", crate::VERSION).map_err(|e| e.to_string())?;
                return Ok(None);
            }
            "--from" => from_uri = Some(next_val(s)?),
            "--to" => to_uri = Some(next_val(s)?),
            "--store" => store_uri = Some(next_val(s)?),
            "--eval-store" => {
                let _ = next_val(s)?;
            }
            "--no-check-sigs" => check_sigs = false,
            "--check-sigs" => check_sigs = true,
            "--no-recursive" => recursive = false,
            "--all" => all = true,
            "--stdin" => stdin = true,
            "-s" | "--substitute-on-destination" => substitute_on_destination = true,
            "--derivation" => derivation = true,
            "--system" => build.system = next_val(s)?,
            "--file" | "-f" => build.file = Some(PathBuf::from(next_val(s)?)),
            "--expr" => build.expr = Some(next_val(s)?),
            "--apply" => build.apply = Some(next_val(s)?),
            "-I" | "--include" => {
                build
                    .includes
                    .push(SearchPathEntry::parse_include(&next_val(s)?));
            }
            "--arg" => {
                let k = next_val(s)?;
                let v = next_val(s)?;
                build.args_nix.push((k, v));
            }
            "--argstr" => {
                let k = next_val(s)?;
                let v = next_val(s)?;
                build.args_str.push((k, v));
            }
            "--impure" => build.impure = true,
            "--offline" => build.offline = true,
            "--no-update-lock-file" => build.no_update_lock = true,
            "--no-substitute" => build.no_substitute = true,
            "--no-sandbox" => build.no_sandbox = true,
            "-L" | "--print-build-logs" => build.print_build_logs = true,
            "-j" | "--max-jobs" => {
                let raw = next_val(s)?;
                build.max_jobs = if raw == "auto" {
                    0
                } else {
                    raw.parse::<usize>()
                        .map_err(|_| format!("invalid --max-jobs value '{raw}'"))?
                };
            }
            "--cores" => {
                let raw = next_val(s)?;
                build.cores = raw
                    .parse::<usize>()
                    .map_err(|_| format!("invalid --cores value '{raw}'"))?;
            }
            "--substituters" => {
                build.override_substituters = Some(
                    next_val(s)?
                        .split_ascii_whitespace()
                        .map(str::to_owned)
                        .collect(),
                );
            }
            "--extra-substituters" => {
                build
                    .extra_substituters
                    .extend(next_val(s)?.split_ascii_whitespace().map(str::to_owned));
            }
            "--trusted-public-keys" => {
                build.override_keys = Some(
                    next_val(s)?
                        .split_ascii_whitespace()
                        .map(str::to_owned)
                        .collect(),
                );
            }
            "--extra-trusted-public-keys" => {
                build
                    .extra_keys
                    .extend(next_val(s)?.split_ascii_whitespace().map(str::to_owned));
            }
            "--option" => {
                let key = next_val(s)?;
                let val = next_val(s)?;
                match key.as_str() {
                    "system" => build.system = val,
                    "trusted-public-keys" => {
                        build.override_keys = Some(
                            val.split_ascii_whitespace()
                                .map(str::to_owned)
                                .collect(),
                        );
                    }
                    "extra-trusted-public-keys" => {
                        build
                            .extra_keys
                            .extend(val.split_ascii_whitespace().map(str::to_owned));
                    }
                    "require-sigs" => check_sigs = !matches!(val.as_str(), "false" | "0"),
                    "substitute" => build.no_substitute = matches!(val.as_str(), "false" | "0"),
                    "sandbox" => build.no_sandbox = matches!(val.as_str(), "false" | "0"),
                    _ => {}
                }
            }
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
            _ => {
                let arity = crate::global_arity(s)
                    .ok_or_else(|| format!("unrecognised copy flag '{s}'"))?;
                for _ in 0..arity {
                    let _ = next_val(s)?;
                }
            }
        }
    }

    Ok(Some(CopyCliOptions {
        from_uri,
        to_uri,
        store_uri,
        check_sigs,
        recursive,
        all,
        stdin,
        substitute_on_destination,
        derivation,
        build,
    }))
}

/// Execute native `nix-rs copy`.
pub fn run(
    args: &[OsString],
    out: &mut dyn Write,
    shadow_stdin: Option<ChildStdin>,
) -> Result<(), String> {
    let Some(mut opts) = parse_options(args, out)? else {
        return Ok(());
    };

    if opts.stdin {
        let text = io::read_to_string(io::stdin()).map_err(|e| e.to_string())?;
        if let Some(mut pipe) = shadow_stdin {
            pipe.write_all(text.as_bytes()).map_err(|e| e.to_string())?;
        }
        opts.build
            .targets
            .extend(text.split_whitespace().map(str::to_owned));
    } else {
        drop(shadow_stdin);
    }

    let default_store_dir = env::var("NIX_STORE_DIR")
        .ok()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| DEFAULT_STORE_DIR.to_owned());

    let default_local = opts.store_uri.as_deref().unwrap_or("local");
    let from = StoreEndpoint::parse(
        opts.from_uri.as_deref().unwrap_or(default_local),
        &default_store_dir,
    )?;
    let to = StoreEndpoint::parse(
        opts.to_uri.as_deref().unwrap_or(default_local),
        &default_store_dir,
    )?;

    let store_dir = match (&from, &to) {
        (StoreEndpoint::Local { store_dir, .. }, _) => store_dir.clone(),
        (_, StoreEndpoint::Local { store_dir, .. }) => store_dir.clone(),
        _ => default_store_dir,
    };

    // Resolve trusted public keys from nix.conf + CLI overrides.
    let mut trusted_keys = if opts.check_sigs {
        let mut cfg = narinfo_config_from_nix_conf();
        if let Some(override_keys) = &opts.build.override_keys {
            cfg.trusted_keys.clear();
            for raw in override_keys {
                cfg.trusted_keys.push(
                    TrustedKey::parse(raw)
                        .map_err(|e| format!("invalid trusted public key '{raw}': {e}"))?,
                );
            }
        }
        for extra in &opts.build.extra_keys {
            cfg.trusted_keys.push(
                TrustedKey::parse(extra)
                    .map_err(|e| format!("invalid extra trusted public key '{extra}': {e}"))?,
            );
        }
        cfg.trusted_keys
    } else {
        Vec::new()
    };
    if !opts.check_sigs {
        trusted_keys.clear();
    }

    let store_paths = resolve_copy_targets(&opts, &from, &store_dir)?;
    if store_paths.is_empty() {
        return Ok(());
    }

    let mut copy_cfg = CopyConfig::new(from, to);
    copy_cfg.store_dir = store_dir;
    copy_cfg.recursive = opts.recursive;
    copy_cfg.check_sigs = opts.check_sigs;
    copy_cfg.substitute_on_destination = opts.substitute_on_destination;
    copy_cfg.trusted_keys = trusted_keys;

    let _report = copy_paths(&copy_cfg, &store_paths)?;
    Ok(())
}

fn resolve_copy_targets(
    opts: &CopyCliOptions,
    from: &StoreEndpoint,
    store_dir: &str,
) -> Result<Vec<StorePath>, String> {
    if opts.all {
        if let StoreEndpoint::Unix(socket) = from {
            let mut client = nix_rs_store::daemon::connect(socket)?;
            let dir = client.daemon_store_dir()?;
            return Ok(client
                .daemon_path_infos(&dir, nix_rs_store::daemon::PathQuery::All, &[])?
                .into_keys()
                .collect());
        }
        return query_all_local_paths(from);
    }

    let needs_eval = opts.build.file.is_some()
        || opts.build.expr.is_some()
        || opts
            .build
            .targets
            .iter()
            .any(|t| is_flake_target_not_store_path(t, store_dir) || (opts.derivation && looks_like_drv_installable(t)));

    if needs_eval {
        let src_store_spec = match from {
            StoreEndpoint::Local { root: Some(r), .. } => {
                Some(format!("local?root={}", r.display()))
            }
            StoreEndpoint::Local { root: None, .. } => opts.store_uri.clone(),
            _ => {
                return Err(
                    "evaluating flake/file/expr installables in copy requires a local --from store"
                        .into(),
                );
            }
        };
        let (store, host_store_dir) = open_build_store(src_store_spec.as_deref())?;
        let mut artifacts = EvalArtifacts::default();
        let mut build_targets: Vec<BuildTarget> = Vec::new();
        let mut output_orders: Vec<(StorePath, Vec<String>)> = Vec::new();

        if opts.build.file.is_some() || opts.build.expr.is_some() {
            if opts.build.targets.is_empty() {
                let (t, order) =
                    evaluate_file_or_expr_target(&opts.build, None, &store, &mut artifacts)?;
                output_orders.push((t.drv_path.clone(), order));
                build_targets.push(t);
            } else {
                for raw in &opts.build.targets {
                    let (t, order) = evaluate_file_or_expr_target(
                        &opts.build,
                        Some(raw),
                        &store,
                        &mut artifacts,
                    )?;
                    output_orders.push((t.drv_path.clone(), order));
                    build_targets.push(t);
                }
            }
        } else {
            for raw in &opts.build.targets {
                let (t, order) = if looks_like_drv_installable(raw) {
                    parse_drv_target(raw, &store)?
                } else {
                    evaluate_flake_target(&opts.build, raw, &store, &mut artifacts)?
                };
                output_orders.push((t.drv_path.clone(), order));
                build_targets.push(t);
            }
        }

        if opts.derivation {
            let mut drvs = Vec::new();
            for (drv_sp, _) in output_orders {
                let drv = store.load_derivation(&drv_sp).map_err(|e| e.to_string())?;
                store.write_derivation(&drv_sp, &drv).map_err(|e| e.to_string())?;
                drvs.push(drv_sp);
            }
            return Ok(drvs);
        }

        let store = Arc::new(store);
        let report = realize_targets(
            &build_targets,
            &artifacts,
            Arc::clone(&store),
            &host_store_dir,
            &opts.build,
        )?;
        let mut out_paths = Vec::new();
        for (drv_sp, order) in output_orders {
            if let Some(resolved) = report.resolved_targets.get(&drv_sp) {
                for name in order {
                    if let Some(sp) = resolved.get(&name) {
                        out_paths.push(sp.clone());
                    }
                }
            }
        }
        return Ok(out_paths);
    }

    if opts.build.targets.is_empty() {
        return Err("nix-rs copy expects store paths, installables, --all, or --stdin".into());
    }

    let from_phys_dir = match from {
        StoreEndpoint::Local { root: Some(r), store_dir: sd } => {
            Some(r.join(sd.trim_start_matches('/')))
        }
        _ => None,
    };

    let mut paths = Vec::with_capacity(opts.build.targets.len());
    let mut seen = BTreeSet::new();
    for raw in &opts.build.targets {
        let sp = resolve_path_arg(store_dir, from_phys_dir.as_deref(), raw)?;
        if seen.insert(sp.clone()) {
            paths.push(sp);
        }
    }
    Ok(paths)
}

fn is_flake_target_not_store_path(raw: &str, store_dir: &str) -> bool {
    if !raw.contains('#') {
        if StorePath::parse_in(store_dir, raw).is_ok() {
            return false;
        }
        if follow_links_to_store_path(store_dir, Path::new(raw)).is_ok() {
            return false;
        }
        // Only treat a bare path like `.` or `/path/to/dir` as a flake if it has a `flake.nix`.
        if raw.starts_with(['.', '/']) && !Path::new(raw).join("flake.nix").is_file() {
            return false;
        }
    }
    looks_like_explicit_flake(raw)
}

fn resolve_path_arg(
    store_dir: &str,
    from_phys_dir: Option<&Path>,
    raw: &str,
) -> Result<StorePath, String> {
    if let Ok(sp) = StorePath::parse_in(store_dir, raw) {
        return Ok(sp);
    }
    if let Ok(sp) = follow_links_to_store_path(store_dir, Path::new(raw)) {
        return Ok(sp);
    }
    if let Some(phys_dir) = from_phys_dir {
        let p = Path::new(raw);
        let target = std::fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf());
        if let Ok(rel) = target.strip_prefix(phys_dir) {
            if let Some(base) = rel.components().next().and_then(|c| c.as_os_str().to_str()) {
                return StorePath::parse_in(store_dir, &format!("{store_dir}/{base}"))
                    .map_err(|e| format!("invalid store path '{raw}': {e}"));
            }
        }
    }
    Err(format!("path '{raw}' is not a valid store path"))
}

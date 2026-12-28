//! Native `nix-rs shell` implementation.
//!
//! Evaluates and realizes one or more installables (explicit flakes, `-f`/`--file`,
//! `--expr`, `.drv` paths, or existing store paths), follows
//! `nix-support/propagated-user-env-packages`, prepends their `<out>/bin`
//! directories to `PATH`, and executes `-c`/`--command` or `$SHELL` with
//! inherited stdio and exact exit code propagation.

use crate::build::{
    evaluate_file_or_expr_target, evaluate_flake_target, is_supported_store_spec,
    looks_like_drv_installable, looks_like_explicit_flake, open_build_store, parse_drv_target,
    realize_targets, BuildOptions,
};
use crate::native::Command as NativeCommand;
use nix_rs_build::{BuildTarget, LocalBuildStore};
use nix_rs_core::{DispatchMode, StorePath};
use nix_rs_eval::{EvalArtifacts, SearchPathEntry};
use nix_rs_store::follow_links_to_store_path;
use std::collections::{BTreeSet, VecDeque};
use std::env;
use std::ffi::OsString;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;

/// Identify whether a `shell` invocation should be handled natively.
pub fn identify(args: &[OsString], cmd_idx: usize, mode: DispatchMode) -> Option<NativeCommand> {
    if mode == DispatchMode::Passthrough {
        return None;
    }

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
            _ => g += 1 + crate::global_arity(flag).unwrap_or(0),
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
        if s == "-c" || s == "--command" {
            break;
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
            "--help" | "--version" => return Some(NativeCommand::Shell),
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
            "--arg" | "--argstr" | "--option" => i += 3,
            "--system" | "-I" | "--include" | "--substituters" | "--extra-substituters"
            | "--trusted-public-keys" | "--extra-trusted-public-keys" | "--apply" | "-j"
            | "--max-jobs" | "--cores" | "-k" | "--keep" | "-u" | "--unset" => i += 2,
            "-i"
            | "--ignore-environment"
            | "--impure"
            | "--offline"
            | "--refresh"
            | "--no-substitute"
            | "--no-sandbox"
            | "--keep-failed"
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
        return Some(NativeCommand::Shell);
    }

    if targets
        .iter()
        .all(|raw| looks_like_drv_installable(raw) || looks_like_explicit_flake(raw) || looks_like_store_path(raw))
    {
        Some(NativeCommand::Shell)
    } else {
        None
    }
}

fn looks_like_store_path(raw: &str) -> bool {
    !raw.contains('#') && (raw.starts_with("/nix/store/") || Path::new(raw).exists())
}

struct ShellOptions {
    build: BuildOptions,
    ignore_env: bool,
    keep_vars: Vec<String>,
    unset_vars: Vec<String>,
    command: Option<Vec<OsString>>,
}

enum ParseOutcome {
    Run(ShellOptions),
    ExitZero,
}

fn parse_options(args: &[OsString]) -> Result<ParseOutcome, String> {
    let mut build = BuildOptions::new_default();
    let mut ignore_env = false;
    let mut keep_vars = Vec::new();
    let mut unset_vars = Vec::new();
    let mut command: Option<Vec<OsString>> = None;

    let mut seen_cmd = false;
    let mut after_double_dash = false;
    let mut i = 0;

    while i < args.len() {
        if after_double_dash {
            let s = args[i].to_str().ok_or("invalid UTF-8 argument")?;
            build.targets.push(s.to_owned());
            i += 1;
            continue;
        }
        let s = args[i].to_str().ok_or("invalid UTF-8 argument")?;
        if s == "--" {
            after_double_dash = true;
            i += 1;
            continue;
        }
        if seen_cmd && (s == "-c" || s == "--command") {
            let rest: Vec<OsString> = args[i + 1..].to_vec();
            if rest.is_empty() {
                return Err(format!("{s} requires a command to execute"));
            }
            command = Some(rest);
            break;
        }
        if !s.starts_with('-') {
            if !seen_cmd {
                seen_cmd = true; // "shell"
            } else {
                build.targets.push(s.to_owned());
            }
            i += 1;
            continue;
        }

        let next_val = |idx: &mut usize, flag: &str| -> Result<String, String> {
            *idx += 1;
            args.get(*idx)
                .and_then(|v| v.to_str())
                .map(str::to_owned)
                .ok_or_else(|| format!("missing value for {flag}"))
        };

        match s {
            "--help" => {
                println!(
                    "Usage: nix-rs shell [--store local?root=DIR] [--system SYS] \
                     [--impure] [--offline] [--no-substitute] [-i|--ignore-environment] \
                     [-k|--keep VAR] [-u|--unset VAR] [-f FILE|--expr EXPR] \
                     [INSTALLABLE...] [-c|--command CMD ARGS...]"
                );
                return Ok(ParseOutcome::ExitZero);
            }
            "--version" => {
                println!("nix-rs {}", crate::VERSION);
                return Ok(ParseOutcome::ExitZero);
            }
            "--store" | "--eval-store" => build.store_spec = Some(next_val(&mut i, s)?),
            "--system" => build.system = next_val(&mut i, s)?,
            "--file" | "-f" => build.file = Some(PathBuf::from(next_val(&mut i, s)?)),
            "--expr" => build.expr = Some(next_val(&mut i, s)?),
            "--apply" => build.apply = Some(next_val(&mut i, s)?),
            "-I" | "--include" => {
                build
                    .includes
                    .push(SearchPathEntry::parse_include(&next_val(&mut i, s)?));
            }
            "--arg" => {
                let k = next_val(&mut i, s)?;
                let v = next_val(&mut i, s)?;
                build.args_nix.push((k, v));
            }
            "--argstr" => {
                let k = next_val(&mut i, s)?;
                let v = next_val(&mut i, s)?;
                build.args_str.push((k, v));
            }
            "-i" | "--ignore-environment" => ignore_env = true,
            "-k" | "--keep" => keep_vars.push(next_val(&mut i, s)?),
            "-u" | "--unset" => unset_vars.push(next_val(&mut i, s)?),
            "--impure" => build.impure = true,
            "--offline" => build.offline = true,
            "--no-update-lock-file" => build.no_update_lock = true,
            "--no-substitute" => build.no_substitute = true,
            "--no-sandbox" => build.no_sandbox = true,
            "--keep-failed" => build.keep_failed = true,
            "-L" | "--print-build-logs" => build.print_build_logs = true,
            "-j" | "--max-jobs" => {
                let raw = next_val(&mut i, s)?;
                build.max_jobs = if raw == "auto" {
                    0
                } else {
                    raw.parse::<usize>()
                        .map_err(|_| format!("invalid --max-jobs value '{raw}'"))?
                };
            }
            "--cores" => {
                let raw = next_val(&mut i, s)?;
                build.cores = raw
                    .parse::<usize>()
                    .map_err(|_| format!("invalid --cores value '{raw}'"))?;
            }
            "--substituters" => {
                build.override_substituters = Some(
                    next_val(&mut i, s)?
                        .split_ascii_whitespace()
                        .map(str::to_owned)
                        .collect(),
                );
            }
            "--extra-substituters" => {
                build
                    .extra_substituters
                    .extend(next_val(&mut i, s)?.split_ascii_whitespace().map(str::to_owned));
            }
            "--trusted-public-keys" => {
                build.override_keys = Some(
                    next_val(&mut i, s)?
                        .split_ascii_whitespace()
                        .map(str::to_owned)
                        .collect(),
                );
            }
            "--extra-trusted-public-keys" => {
                build
                    .extra_keys
                    .extend(next_val(&mut i, s)?.split_ascii_whitespace().map(str::to_owned));
            }
            "--option" => {
                let key = next_val(&mut i, s)?;
                let val = next_val(&mut i, s)?;
                match key.as_str() {
                    "system" => build.system = val,
                    "substitute" => build.no_substitute = matches!(val.as_str(), "false" | "0"),
                    "sandbox" => build.no_sandbox = matches!(val.as_str(), "false" | "0"),
                    "substituters" => {
                        build.override_substituters = Some(
                            val.split_ascii_whitespace()
                                .map(str::to_owned)
                                .collect(),
                        );
                    }
                    "trusted-public-keys" => {
                        build.override_keys = Some(
                            val.split_ascii_whitespace()
                                .map(str::to_owned)
                                .collect(),
                        );
                    }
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
                    .ok_or_else(|| format!("unrecognised shell flag '{s}'"))?;
                for _ in 0..arity {
                    let _ = next_val(&mut i, s)?;
                }
            }
        }
        i += 1;
    }

    Ok(ParseOutcome::Run(ShellOptions {
        build,
        ignore_env,
        keep_vars,
        unset_vars,
        command,
    }))
}

/// Execute native `nix-rs shell`, returning the child process's exit code.
pub fn run_shell(args: &[OsString]) -> Result<i32, String> {
    let opts = match parse_options(args)? {
        ParseOutcome::Run(o) => o,
        ParseOutcome::ExitZero => return Ok(0),
    };

    let (store, host_store_dir) = open_build_store(opts.build.store_spec.as_deref())?;
    let mut artifacts = EvalArtifacts::default();
    let mut build_targets: Vec<BuildTarget> = Vec::new();
    let mut target_slots: Vec<ShellTargetSlot> = Vec::new();

    if opts.build.file.is_some() || opts.build.expr.is_some() {
        if opts.build.targets.is_empty() {
            let (target, order) =
                evaluate_file_or_expr_target(&opts.build, None, &store, &mut artifacts)?;
            target_slots.push(ShellTargetSlot::Drv(target.drv_path.clone(), order));
            build_targets.push(target);
        } else {
            for raw in &opts.build.targets {
                let (target, order) =
                    evaluate_file_or_expr_target(&opts.build, Some(raw), &store, &mut artifacts)?;
                target_slots.push(ShellTargetSlot::Drv(target.drv_path.clone(), order));
                build_targets.push(target);
            }
        }
    } else {
        let raw_targets: Vec<String> = if opts.build.targets.is_empty() {
            vec![".".to_owned()]
        } else {
            opts.build.targets.clone()
        };
        for raw in &raw_targets {
            if looks_like_drv_installable(raw) {
                let (target, order) = parse_drv_target(raw, &store)?;
                target_slots.push(ShellTargetSlot::Drv(target.drv_path.clone(), order));
                build_targets.push(target);
            } else if !raw.contains('#')
                && resolve_direct_store_path(raw, &store).is_some()
            {
                let sp = resolve_direct_store_path(raw, &store).unwrap();
                target_slots.push(ShellTargetSlot::Direct(sp));
            } else if looks_like_explicit_flake(raw) {
                let (target, order) =
                    evaluate_flake_target(&opts.build, raw, &store, &mut artifacts)?;
                target_slots.push(ShellTargetSlot::Drv(target.drv_path.clone(), order));
                build_targets.push(target);
            } else {
                return Err(format!("unable to resolve shell installable '{raw}'"));
            }
        }
    }

    let store = Arc::new(store);
    let report = realize_targets(
        &build_targets,
        &artifacts,
        Arc::clone(&store),
        &host_store_dir,
        &opts.build,
    )?;

    let mut initial_paths: Vec<PathBuf> = Vec::new();
    for slot in target_slots {
        match slot {
            ShellTargetSlot::Direct(sp) => {
                let phys = store
                    .resolve_physical_path(&sp)
                    .ok_or_else(|| format!("store path '{sp}' does not exist locally"))?;
                initial_paths.push(phys);
            }
            ShellTargetSlot::Drv(drv_path, order) => {
                let resolved = report
                    .resolved_targets
                    .get(&drv_path)
                    .ok_or_else(|| format!("missing build result for '{drv_path}'"))?;
                for name in order {
                    if let Some(sp) = resolved.get(&name) {
                        let phys = store
                            .resolve_physical_path(sp)
                            .unwrap_or_else(|| store.local_physical_path(sp));
                        initial_paths.push(phys);
                    }
                }
            }
        }
    }

    let bin_dirs = collect_bin_dirs(&initial_paths, &store);
    let new_path = build_updated_path(&bin_dirs, opts.ignore_env, &opts.keep_vars);

    let (program, prog_args): (PathBuf, Vec<OsString>) = match &opts.command {
        Some(parts) => {
            let cmd_str = parts[0].to_string_lossy();
            let resolved = resolve_program_in_path(&cmd_str, &new_path);
            (resolved, parts[1..].to_vec())
        }
        None => {
            let shell = env::var_os("SHELL")
                .filter(|s| !s.is_empty())
                .map(PathBuf::from)
                .unwrap_or_else(|| PathBuf::from("/bin/sh"));
            (shell, Vec::new())
        }
    };

    let mut child = Command::new(&program);
    child.args(&prog_args);
    if opts.ignore_env {
        child.env_clear();
        for key in &opts.keep_vars {
            if key != "PATH" {
                if let Some(val) = env::var_os(key) {
                    child.env(key, val);
                }
            }
        }
    } else {
        for key in &opts.unset_vars {
            child.env_remove(key);
        }
    }
    child.env("PATH", &new_path);

    let status = child
        .status()
        .map_err(|e| format!("failed to execute '{}': {e}", program.display()))?;
    Ok(status.code().unwrap_or(1))
}

enum ShellTargetSlot {
    Direct(StorePath),
    Drv(StorePath, Vec<String>),
}

fn resolve_direct_store_path(raw: &str, store: &LocalBuildStore) -> Option<StorePath> {
    if let Ok(sp) = StorePath::parse_in(store.store_dir(), raw) {
        return Some(sp);
    }
    if let Ok(sp) = follow_links_to_store_path(store.store_dir(), Path::new(raw)) {
        return Some(sp);
    }
    // Also support physical paths inside a local chroot store root.
    let p = Path::new(raw);
    if let Ok(rel) = p.strip_prefix(store.physical_store_dir()) {
        if let Some(base) = rel.components().next().and_then(|c| c.as_os_str().to_str()) {
            return StorePath::parse_in(store.store_dir(), &format!("{}/{base}", store.store_dir()))
                .ok();
        }
    }
    None
}

/// Collect `<out>/bin` directories in order, recursively expanding
/// `nix-support/propagated-user-env-packages` like upstream `nix shell`.
fn collect_bin_dirs(initial_paths: &[PathBuf], store: &LocalBuildStore) -> Vec<PathBuf> {
    let mut visited: BTreeSet<PathBuf> = BTreeSet::new();
    let mut queue: VecDeque<PathBuf> = VecDeque::new();
    let mut bin_dirs: Vec<PathBuf> = Vec::new();

    for p in initial_paths {
        if visited.insert(p.clone()) {
            queue.push_back(p.clone());
        }
    }

    while let Some(phys) = queue.pop_front() {
        let bin = phys.join("bin");
        if bin.is_dir() && !bin_dirs.contains(&bin) {
            bin_dirs.push(bin);
        }
        let prop_file = phys.join("nix-support/propagated-user-env-packages");
        if let Ok(text) = fs::read_to_string(&prop_file) {
            for tok in text.split_ascii_whitespace() {
                if let Ok(sp) = StorePath::parse_in(store.store_dir(), tok) {
                    if let Some(dep_phys) = store.resolve_physical_path(&sp) {
                        if visited.insert(dep_phys.clone()) {
                            queue.push_back(dep_phys);
                        }
                    }
                } else {
                    let dep_p = PathBuf::from(tok);
                    if dep_p.exists() && visited.insert(dep_p.clone()) {
                        queue.push_back(dep_p);
                    }
                }
            }
        }
    }

    bin_dirs
}

fn build_updated_path(
    bin_dirs: &[PathBuf],
    ignore_env: bool,
    keep_vars: &[String],
) -> OsString {
    let mut entries: Vec<PathBuf> = bin_dirs.to_vec();
    let preserve_old = !ignore_env || keep_vars.iter().any(|k| k == "PATH");
    if preserve_old {
        if let Some(old_path) = env::var_os("PATH") {
            entries.extend(env::split_paths(&old_path));
        }
    }
    env::join_paths(&entries).unwrap_or_default()
}

fn resolve_program_in_path(cmd: &str, path_env: &OsString) -> PathBuf {
    if cmd.contains('/') {
        return PathBuf::from(cmd);
    }
    for dir in env::split_paths(path_env) {
        let candidate = dir.join(cmd);
        if let Ok(meta) = fs::metadata(&candidate) {
            if meta.is_file() && (meta.permissions().mode() & 0o111 != 0) {
                return candidate;
            }
        }
    }
    PathBuf::from(cmd)
}

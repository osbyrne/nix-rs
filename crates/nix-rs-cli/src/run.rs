//! Native `nix-rs run` implementation.
//!
//! Evaluates and realizes a Nix flake app (`apps.<system>.<name>` /
//! `defaultApp.<system>`) or derivation (`packages.<system>.<name>`,
//! `-f`/`--file`, `--expr`, `.drv`, or store path) and executes its program
//! with forwarded arguments, inherited stdio, and exact exit code propagation.

use crate::build::{
    is_supported_store_spec, looks_like_drv_installable, looks_like_explicit_flake,
    make_eval_config, nix_string_literal, open_build_store, parse_attr_path, parse_drv_target,
    realize_targets, split_output_selector, BuildOptions,
};
use crate::native::Command as NativeCommand;
use nix_rs_build::{BuildTarget, LocalBuildStore};
use nix_rs_core::{DispatchMode, StorePath};
use nix_rs_eval::{
    compile, evaluate_flake_with_artifacts, evaluate_with_config_and_artifacts, parse,
    EvalArtifacts, SearchPathEntry,
};
use nix_rs_fetcher::flake::{fetch, parse_url};
use nix_rs_store::follow_links_to_store_path;
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;

/// Identify whether a `run` invocation should be handled natively.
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
    let mut installable: Option<&str> = None;
    let mut i = 0;

    while i < tail.len() {
        let Some(s) = tail[i].to_str() else {
            return None;
        };
        if s == "--" {
            // In `nix run`, the first positional argument after `--` is the
            // installable ONLY if no installable was given before `--`.
            if installable.is_none() && !has_expr_or_file {
                if let Some(first) = tail.get(i + 1).and_then(|v| v.to_str()) {
                    installable = Some(first);
                }
            }
            break;
        }
        if !s.starts_with('-') {
            if installable.is_none() {
                installable = Some(s);
            }
            // Any further args may be flags or app args; keep scanning only if
            // no `--` yet? In upstream `nix run`, flags before `--` still parse.
            i += 1;
            continue;
        }
        match s {
            "--help" | "--version" => return Some(NativeCommand::Run),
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
            | "--max-jobs" | "--cores" => i += 2,
            "--impure"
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

    if has_expr_or_file {
        return Some(NativeCommand::Run);
    }
    let Some(raw) = installable else {
        return Some(NativeCommand::Run);
    };

    if looks_like_drv_installable(raw)
        || looks_like_explicit_flake(raw)
        || (!raw.contains('#') && (raw.starts_with("/nix/store/") || Path::new(raw).exists()))
    {
        Some(NativeCommand::Run)
    } else {
        None
    }
}

struct RunOptions {
    build: BuildOptions,
    installable: Option<String>,
    app_args: Vec<OsString>,
}

enum ParseOutcome {
    Run(RunOptions),
    ExitZero,
}

fn parse_options(args: &[OsString]) -> Result<ParseOutcome, String> {
    let mut build = BuildOptions::new_default();
    let mut installable: Option<String> = None;
    let mut app_args: Vec<OsString> = Vec::new();

    let mut seen_cmd = false;
    let mut i = 0;

    while i < args.len() {
        let s = args[i].to_str().ok_or("invalid UTF-8 argument")?;
        if seen_cmd && s == "--" {
            let mut rest_idx = i + 1;
            if installable.is_none() && build.file.is_none() && build.expr.is_none() {
                if let Some(first) = args.get(rest_idx) {
                    installable = Some(
                        first
                            .to_str()
                            .ok_or("invalid UTF-8 installable")?
                            .to_owned(),
                    );
                    rest_idx += 1;
                }
            }
            app_args.extend_from_slice(&args[rest_idx..]);
            break;
        }
        if !s.starts_with('-') {
            if !seen_cmd {
                seen_cmd = true; // "run"
            } else if installable.is_none() {
                installable = Some(s.to_owned());
            } else {
                app_args.push(args[i].clone());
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
                    "Usage: nix-rs run [--store local?root=DIR] [--system SYS] \
                     [--impure] [--offline] [--no-substitute] [-f FILE|--expr EXPR] \
                     [INSTALLABLE] [-- ARGS...]"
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
                    .ok_or_else(|| format!("unrecognised run flag '{s}'"))?;
                for _ in 0..arity {
                    let _ = next_val(&mut i, s)?;
                }
            }
        }
        i += 1;
    }

    Ok(ParseOutcome::Run(RunOptions {
        build,
        installable,
        app_args,
    }))
}

fn run_flake_candidates(fragment: &str, system: &str) -> Result<Value, String> {
    if fragment.is_empty() {
        return Ok(json!([
            ["apps", system, "default"],
            ["defaultApp", system],
            ["packages", system, "default"],
            ["defaultPackage", system]
        ]));
    }
    if let Some(absolute) = fragment.strip_prefix('.') {
        return Ok(json!([parse_attr_path(absolute)?]));
    }
    let path = parse_attr_path(fragment)?;
    let mut paths = Vec::new();
    for prefix in ["apps", "packages", "legacyPackages"] {
        let mut p = vec![prefix.to_string(), system.to_owned()];
        p.extend_from_slice(&path);
        paths.push(p);
    }
    paths.push(path);
    Ok(json!(paths))
}

enum ResolvedRunnable {
    App {
        program: String,
        context_targets: Vec<BuildTarget>,
    },
    Drv {
        target: BuildTarget,
        primary_output: String,
        main_program: Option<String>,
        pname: Option<String>,
        name: Option<String>,
    },
    DirectStore {
        store_path: StorePath,
    },
}

/// Execute native `nix-rs run`, returning the child process's exit code.
pub fn run_app(args: &[OsString]) -> Result<i32, String> {
    let opts = match parse_options(args)? {
        ParseOutcome::Run(o) => o,
        ParseOutcome::ExitZero => return Ok(0),
    };

    let (store, host_store_dir) = open_build_store(opts.build.store_spec.as_deref())?;
    let mut artifacts = EvalArtifacts::default();

    let resolved = if opts.build.file.is_some() || opts.build.expr.is_some() {
        evaluate_file_or_expr_runnable(
            &opts.build,
            opts.installable.as_deref(),
            &store,
            &mut artifacts,
        )?
    } else {
        let raw = opts.installable.as_deref().unwrap_or(".");
        if looks_like_drv_installable(raw) {
            let (target, order) = parse_drv_target(raw, &store)?;
            let drv = store
                .load_derivation(&target.drv_path)
                .map_err(|e| e.to_string())?;
            let name = drv
                .env
                .get(b"name".as_slice())
                .map(|b| String::from_utf8_lossy(b).into_owned());
            let pname = drv
                .env
                .get(b"pname".as_slice())
                .map(|b| String::from_utf8_lossy(b).into_owned());
            let primary_output = order.into_iter().next().unwrap_or_else(|| "out".to_owned());
            ResolvedRunnable::Drv {
                target,
                primary_output,
                main_program: None,
                pname,
                name,
            }
        } else if !raw.contains('#') && resolve_direct_store_path(raw, &store).is_some() {
            let sp = resolve_direct_store_path(raw, &store).unwrap();
            ResolvedRunnable::DirectStore { store_path: sp }
        } else if looks_like_explicit_flake(raw) {
            evaluate_flake_runnable(&opts.build, raw, &store, &mut artifacts)?
        } else {
            return Err(format!("unable to resolve run installable '{raw}'"));
        }
    };

    let store = Arc::new(store);
    let executable: PathBuf = match resolved {
        ResolvedRunnable::App {
            program,
            context_targets,
        } => {
            if !context_targets.is_empty() {
                let _ = realize_targets(
                    &context_targets,
                    &artifacts,
                    Arc::clone(&store),
                    &host_store_dir,
                    &opts.build,
                )?;
            }
            remap_program_path(&program, &store)
        }
        ResolvedRunnable::Drv {
            target,
            primary_output,
            main_program,
            pname,
            name,
        } => {
            let drv_path = target.drv_path.clone();
            let report = realize_targets(
                &[target],
                &artifacts,
                Arc::clone(&store),
                &host_store_dir,
                &opts.build,
            )?;
            let out_sp = report
                .resolved_targets
                .get(&drv_path)
                .and_then(|m| m.get(&primary_output))
                .ok_or_else(|| {
                    format!("derivation '{drv_path}' did not produce output '{primary_output}'")
                })?;
            let phys_out = store
                .resolve_physical_path(out_sp)
                .unwrap_or_else(|| store.local_physical_path(out_sp));
            let prog_name = select_program_name(
                main_program.as_deref(),
                pname.as_deref(),
                name.as_deref(),
                out_sp.name(),
            );
            let candidate = phys_out.join("bin").join(&prog_name);
            if !candidate.exists() {
                return Err(format!(
                    "unable to run '{out_sp}': executable '{}' does not exist (set meta.mainProgram to override)",
                    candidate.display()
                ));
            }
            candidate
        }
        ResolvedRunnable::DirectStore { store_path } => {
            let phys_out = store
                .resolve_physical_path(&store_path)
                .ok_or_else(|| format!("store path '{store_path}' does not exist locally"))?;
            let prog_name = parse_drv_name(store_path.name());
            let candidate = phys_out.join("bin").join(&prog_name);
            if !candidate.exists() {
                return Err(format!(
                    "unable to run '{store_path}': executable '{}' does not exist",
                    candidate.display()
                ));
            }
            candidate
        }
    };

    let status = Command::new(&executable)
        .args(&opts.app_args)
        .status()
        .map_err(|e| format!("failed to execute '{}': {e}", executable.display()))?;
    Ok(status.code().unwrap_or(1))
}

fn evaluate_flake_runnable(
    opts: &BuildOptions,
    raw: &str,
    store: &LocalBuildStore,
    artifacts: &mut EvalArtifacts,
) -> Result<ResolvedRunnable, String> {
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
    let paths = run_flake_candidates(fragment, &opts.system)?;
    let req = json!({
        "readLock": read_lock,
        "noUpdate": opts.no_update_lock,
        "system": opts.system,
        "fragment": if fragment.is_empty() { "apps.default" } else { fragment },
        "paths": paths,
    });

    let projection = include_str!("run_select.nix");
    let output = evaluate_flake_with_artifacts(root, &config, opts.offline, req, projection)?;
    let val: Value =
        serde_json::from_str(&output.rendered).map_err(|e| format!("parsing run eval result: {e}"))?;

    artifacts.extend(output.artifacts);
    for (sp, drv) in &artifacts.derivations {
        store.insert_derivation(sp.clone(), drv.clone());
    }

    parse_runnable_json(&val, output_spec, store)
}

fn evaluate_file_or_expr_runnable(
    opts: &BuildOptions,
    raw_attr: Option<&str>,
    store: &LocalBuildStore,
    artifacts: &mut EvalArtifacts,
) -> Result<ResolvedRunnable, String> {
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

    let wrapper = format!(
        "let\n  raw = {base_expr};\n  \
         val = if builtins.isFunction raw then raw {{ {arg_bindings} }} else raw;\n  \
         sel = val{attr_select};\n  \
         target = if builtins.isFunction sel then sel {{ {arg_bindings} }} else sel;\n\
         in if builtins.isAttrs target && builtins.hasAttr \"type\" target && target.type == \"app\" && builtins.hasAttr \"program\" target && builtins.isString target.program then {{\n  \
           kind = \"app\";\n  \
           program = builtins.unsafeDiscardStringContext target.program;\n  \
           context = builtins.getContext target.program;\n\
         }} else if builtins.isAttrs target && builtins.hasAttr \"drvPath\" target then {{\n  \
           kind = \"drv\";\n  \
           drvPath = target.drvPath;\n  \
           outputName = if builtins.hasAttr \"outputName\" target then target.outputName else null;\n  \
           firstOutput = if builtins.hasAttr \"outputs\" target && builtins.isList target.outputs && target.outputs != [] then builtins.head target.outputs else null;\n  \
           mainProgram = if builtins.hasAttr \"meta\" target && builtins.isAttrs target.meta && builtins.hasAttr \"mainProgram\" target.meta && builtins.isString target.meta.mainProgram then target.meta.mainProgram else null;\n  \
           pname = if builtins.hasAttr \"pname\" target && builtins.isString target.pname then target.pname else null;\n  \
           name = if builtins.hasAttr \"name\" target && builtins.isString target.name then target.name else null;\n\
         }} else throw \"expression is neither an app nor a derivation\""
    );

    let ast = parse(&wrapper).map_err(|e| e.to_string())?;
    let program = compile(&ast);
    let output = evaluate_with_config_and_artifacts(&program, &config)?;
    let val: Value =
        serde_json::from_str(&output.rendered).map_err(|e| format!("parsing run eval result: {e}"))?;

    artifacts.extend(output.artifacts);
    for (sp, drv) in &artifacts.derivations {
        store.insert_derivation(sp.clone(), drv.clone());
    }

    parse_runnable_json(&val, output_spec, store)
}

fn parse_runnable_json(
    val: &Value,
    output_spec: Option<&str>,
    store: &LocalBuildStore,
) -> Result<ResolvedRunnable, String> {
    match val.get("kind").and_then(Value::as_str) {
        Some("app") => {
            let program = val
                .get("program")
                .and_then(Value::as_str)
                .ok_or("app missing program string")?
                .to_owned();
            let mut by_drv: BTreeMap<StorePath, BTreeSet<String>> = BTreeMap::new();
            if let Some(ctx) = val.get("context").and_then(Value::as_object) {
                for (path_str, entry) in ctx {
                    if let Some(outputs) = entry.get("outputs").and_then(Value::as_array) {
                        if let Ok(drv_sp) = StorePath::parse_in(store.store_dir(), path_str) {
                            let set = by_drv.entry(drv_sp).or_default();
                            for out in outputs {
                                if let Some(name) = out.as_str() {
                                    set.insert(name.to_owned());
                                }
                            }
                        }
                    }
                }
            }
            let context_targets = by_drv
                .into_iter()
                .map(|(drv_path, outputs)| BuildTarget { drv_path, outputs })
                .collect();
            Ok(ResolvedRunnable::App {
                program,
                context_targets,
            })
        }
        Some("drv") => {
            let drv_str = val
                .get("drvPath")
                .and_then(Value::as_str)
                .ok_or("runnable derivation missing drvPath")?;
            let drv_path = StorePath::parse_in(store.store_dir(), drv_str)
                .map_err(|e| format!("invalid drvPath '{drv_str}': {e}"))?;
            let drv = store.load_derivation(&drv_path).map_err(|e| e.to_string())?;
            let primary_output = if let Some(sel) = output_spec {
                let first = sel.split(',').next().unwrap_or("out");
                if !drv.outputs.contains_key(first) {
                    return Err(format!(
                        "derivation '{drv_path}' does not have output '{first}'"
                    ));
                }
                first.to_owned()
            } else if let Some(out_name) = val.get("outputName").and_then(Value::as_str) {
                out_name.to_owned()
            } else if drv.outputs.contains_key("out") {
                "out".to_owned()
            } else if let Some(first) = val.get("firstOutput").and_then(Value::as_str) {
                first.to_owned()
            } else {
                drv.outputs
                    .keys()
                    .next()
                    .cloned()
                    .ok_or_else(|| format!("derivation '{drv_path}' declares no outputs"))?
            };
            let target = BuildTarget {
                drv_path,
                outputs: BTreeSet::from([primary_output.clone()]),
            };
            Ok(ResolvedRunnable::Drv {
                target,
                primary_output,
                main_program: val
                    .get("mainProgram")
                    .and_then(Value::as_str)
                    .map(str::to_owned),
                pname: val.get("pname").and_then(Value::as_str).map(str::to_owned),
                name: val.get("name").and_then(Value::as_str).map(str::to_owned),
            })
        }
        other => Err(format!("unexpected runnable kind '{other:?}'")),
    }
}

fn remap_program_path(program: &str, store: &LocalBuildStore) -> PathBuf {
    let prefix = format!("{}/", store.store_dir().trim_end_matches('/'));
    if let Some(rest) = program.strip_prefix(&prefix) {
        let (base, tail) = match rest.split_once('/') {
            Some((b, t)) => (b, Some(t)),
            None => (rest, None),
        };
        if let Ok(sp) = StorePath::parse_in(store.store_dir(), &format!("{prefix}{base}")) {
            if let Some(phys) = store.resolve_physical_path(&sp) {
                return match tail {
                    Some(t) => phys.join(t),
                    None => phys,
                };
            }
        }
    }
    PathBuf::from(program)
}

fn resolve_direct_store_path(raw: &str, store: &LocalBuildStore) -> Option<StorePath> {
    if let Ok(sp) = StorePath::parse_in(store.store_dir(), raw) {
        return Some(sp);
    }
    if let Ok(sp) = follow_links_to_store_path(store.store_dir(), Path::new(raw)) {
        return Some(sp);
    }
    let p = Path::new(raw);
    if let Ok(rel) = p.strip_prefix(store.physical_store_dir()) {
        if let Some(base) = rel.components().next().and_then(|c| c.as_os_str().to_str()) {
            return StorePath::parse_in(store.store_dir(), &format!("{}/{base}", store.store_dir()))
                .ok();
        }
    }
    None
}

fn select_program_name(
    main_program: Option<&str>,
    pname: Option<&str>,
    name: Option<&str>,
    fallback_store_name: &str,
) -> String {
    if let Some(mp) = main_program.filter(|s| !s.is_empty()) {
        return mp.to_owned();
    }
    if let Some(pn) = pname.filter(|s| !s.is_empty()) {
        return pn.to_owned();
    }
    if let Some(n) = name.filter(|s| !s.is_empty()) {
        return parse_drv_name(n);
    }
    parse_drv_name(fallback_store_name)
}

/// Split a Nix derivation name into its package name part (exact Nix
/// `DrvName` rule: version starts at the first `-` followed by a non-letter).
fn parse_drv_name(full: &str) -> String {
    let bytes = full.as_bytes();
    for i in 0..bytes.len().saturating_sub(1) {
        if bytes[i] == b'-' && !bytes[i + 1].is_ascii_alphabetic() {
            return full[..i].to_owned();
        }
    }
    full.to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_nix_drv_names_for_default_program() {
        assert_eq!(parse_drv_name("hello-2.12.1"), "hello");
        assert_eq!(parse_drv_name("my-tool-0.1.0"), "my-tool");
        assert_eq!(parse_drv_name("plain-pkg"), "plain-pkg");
        assert_eq!(parse_drv_name("foo"), "foo");
    }
}

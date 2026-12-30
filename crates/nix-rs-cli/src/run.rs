//! Native `nix-rs run` implementation.
//!
//! Evaluates and realizes a Nix flake app (`apps.<system>.<name>` /
//! `defaultApp.<system>`) or derivation (`packages.<system>.<name>`,
//! `-f`/`--file`, `--expr`, `.drv`, or store path) and executes its program
//! with forwarded arguments, inherited stdio, and exact exit code propagation.

use crate::{
    build::{
        looks_like_drv_installable, open_build_store, parse_drv_target, realize_targets,
        split_output_selector,
    },
    flags::{BuildOptions, EnvFilterFlags},
    installable::{direct_path, runnable},
};
use nix_rs_build::{BuildTarget, LocalBuildStore};
use nix_rs_core::StorePath;
use nix_rs_eval::EvalArtifacts;
use serde_json::Value;
use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::OsString,
    path::PathBuf,
    process::Command,
    sync::Arc,
};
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
pub fn run_app(
    opts: BuildOptions,
    filter: EnvFilterFlags,
    app_args: Vec<OsString>,
    capture: Option<&mut dyn std::io::Write>,
) -> Result<i32, String> {
    let (store, host_store_dir) = open_build_store(opts.stores.store.as_ref(), opts.eval.impure)?;
    let mut artifacts = EvalArtifacts::default();
    let raw = opts.targets.first().map(String::as_str).unwrap_or(".");
    let resolved = if !opts.eval.uses_expression() && looks_like_drv_installable(raw) {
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
    } else if let Some(sp) = (!opts.eval.uses_expression() && !raw.contains('#'))
        .then(|| direct_path(raw, store.store_dir(), Some(store.physical_store_dir())))
        .flatten()
    {
        ResolvedRunnable::DirectStore { store_path: sp }
    } else {
        let meta = runnable(&opts, &store, &mut artifacts)?;
        parse_runnable_json(&meta, split_output_selector(raw).1, &store)?
    };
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
                    &opts,
                )?;
            }
            remap_program_path(&program, &store)?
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
                &opts,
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

    drop(store);
    drop(artifacts);
    let mut child = Command::new(executable);
    filter.apply(&mut child);
    crate::run_child(child.args(app_args), capture)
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
            let drv = store
                .load_derivation(&drv_path)
                .map_err(|e| e.to_string())?;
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

fn remap_program_path(program: &str, store: &LocalBuildStore) -> Result<PathBuf, String> {
    let path = std::path::Path::new(program);
    let Ok(relative) = path.strip_prefix(store.store_dir()) else {
        return Ok(path.into());
    };
    let mut parts = relative.components();
    let base = parts
        .next()
        .and_then(|c| c.as_os_str().to_str())
        .ok_or("missing app store path")?;
    let sp = StorePath::parse_in(store.store_dir(), &format!("{}/{base}", store.store_dir()))
        .map_err(|e| e.to_string())?;
    if parts.clone().any(|c| c == std::path::Component::ParentDir) {
        return Err("invalid app store path".into());
    }
    let phys = store
        .resolve_physical_path(&sp)
        .ok_or_else(|| format!("missing app store path '{sp}'"))?;
    Ok(phys.join(parts.as_path()))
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

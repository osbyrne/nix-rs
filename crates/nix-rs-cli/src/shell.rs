//! Native `nix-rs shell` implementation.
//!
//! Evaluates and realizes one or more installables (explicit flakes, `-f`/`--file`,
//! `--expr`, `.drv` paths, or existing store paths), follows
//! `nix-support/propagated-user-env-packages`, prepends their `<out>/bin`
//! directories to `PATH`, and executes `-c`/`--command` or `$SHELL` with
//! inherited stdio and exact exit code propagation.

use crate::{
    build::{open_build_store, realize_targets},
    flags::{BuildOptions, EnvFilterFlags},
    installable::Batch,
};
use nix_rs_build::LocalBuildStore;
use nix_rs_core::StorePath;
use std::collections::{BTreeSet, VecDeque};
use std::env;
use std::ffi::OsString;
use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::sync::Arc;

pub fn run_shell(
    opts: BuildOptions,
    filter: EnvFilterFlags,
    command: Option<Vec<OsString>>,
    capture: Option<&mut dyn std::io::Write>,
) -> Result<i32, String> {
    let (store, host) = open_build_store(opts.stores.store.as_ref(), opts.eval.impure)?;
    let batch = Batch::resolve(&opts, crate::flake::Kind::Build, &store, true)?;
    let report = realize_targets(
        &batch.targets,
        &batch.artifacts,
        Arc::clone(&store),
        &host,
        &opts,
    )?;
    let initial_paths = batch
        .paths(&report)?
        .into_iter()
        .map(|sp| {
            store
                .resolve_physical_path(&sp)
                .ok_or_else(|| format!("store path '{sp}' does not exist locally"))
        })
        .collect::<Result<Vec<_>, String>>()?;
    let bin_dirs = collect_bin_dirs(&initial_paths, &store);
    let new_path = build_updated_path(&bin_dirs, &filter)?;
    let mut child = match command {
        Some(parts) => {
            let (program, args) = parts.split_first().ok_or("missing shell command")?;
            let mut child = Command::new(program);
            child.args(args);
            child
        }
        None => Command::new(
            env::var_os("SHELL")
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "/bin/sh".into()),
        ),
    };
    filter.apply(&mut child);
    child.env("PATH", &new_path);
    drop(store);
    drop(batch);
    crate::run_child(&mut child, capture)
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

fn build_updated_path(bin_dirs: &[PathBuf], filter: &EnvFilterFlags) -> Result<OsString, String> {
    let mut entries = bin_dirs.to_vec();
    let preserve = (!filter.ignore_env || filter.keep_vars.iter().any(|k| k == "PATH"))
        && !filter.unset_vars.iter().any(|k| k == "PATH");
    if preserve {
        if let Some(old) = env::var_os("PATH") {
            entries.extend(env::split_paths(&old));
        }
    }
    env::join_paths(entries).map_err(|e| format!("constructing shell PATH: {e}"))
}

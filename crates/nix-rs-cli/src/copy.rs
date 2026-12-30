//! Native copying from store paths or a batch of evaluated installables.
use crate::{
    build::{cache_base_dir, open_build_store, prepare_sources, realize_targets},
    flags::{self, BuildOptions, CopyFlags},
    flake::Kind,
    installable::{direct_path, Batch, Slot},
};
use nix_rs_build::{hash_nar_with_size, BuiltPathInfo, LocalBuildStore};
use nix_rs_core::{StorePath, DEFAULT_STORE_DIR};
use nix_rs_store::{copy_paths, query_all_local_paths, CopyConfig, StoreEndpoint};
use std::{collections::BTreeSet, path::Path, process::ChildStdin, sync::Arc};

pub fn run(
    mut build: BuildOptions,
    opts: CopyFlags,
    pipe: Option<ChildStdin>,
) -> Result<(), String> {
    if opts.stdin {
        build.targets.extend(crate::native::read_paths(pipe)?);
    } else {
        drop(pipe);
    }
    let default = build
        .stores
        .store
        .clone()
        .unwrap_or(flags::endpoint("local")?);
    let mut from = opts.from.unwrap_or_else(|| default.clone());
    let to = opts.to.unwrap_or(default);
    let store_dir = match (&from, &to) {
        (StoreEndpoint::Local { store_dir, .. }, _)
        | (_, StoreEndpoint::Local { store_dir, .. }) => store_dir.clone(),
        _ => nix_rs_store::StoreLayout::from_env().store_dir,
    };
    let roots = if opts.all {
        if let StoreEndpoint::Unix(socket) = &from {
            let mut client = nix_rs_store::daemon::connect(socket)?;
            let dir = client.daemon_store_dir()?;
            client
                .daemon_path_infos(&dir, nix_rs_store::daemon::PathQuery::All, &[])?
                .into_keys()
                .collect()
        } else {
            query_all_local_paths(&from)?
        }
    } else {
        targets(&build, &mut from, &store_dir, opts.derivation)?
    };
    if roots.is_empty() {
        return Ok(());
    }
    let mut cfg = CopyConfig::new(from, to);
    cfg.store_dir = store_dir;
    cfg.recursive = !opts.no_recursive;
    cfg.check_sigs = !opts.no_check_sigs;
    cfg.substitute_on_destination = opts.substitute_on_destination;
    if cfg.check_sigs {
        cfg.trusted_keys = build.subs.config()?.trusted_keys;
    }
    copy_paths(&cfg, &roots)?;
    Ok(())
}

fn targets(
    build: &BuildOptions,
    from: &mut StoreEndpoint,
    dir: &str,
    derivation: bool,
) -> Result<Vec<StorePath>, String> {
    let layout = flags::layout(from).ok();
    let physical = layout.as_ref().map(|l| l.physical_store_dir.as_path());
    if !build.eval.from_expression() {
        if build.targets.is_empty() {
            return Err("copy expects store paths, installables, --all, or --stdin".into());
        }
        let mut paths = Vec::new();
        for raw in &build.targets {
            if raw.contains('#')
                || (derivation && raw.ends_with(".drv"))
                || Path::new(raw).join("flake.nix").is_file()
            {
                break;
            }
            if let Some(sp) = direct_path(raw, dir, physical) {
                paths.push(sp);
            } else if crate::flake::explicit(raw) {
                break;
            } else {
                return Err(format!("invalid store path '{raw}'"));
            }
        }
        if paths.len() == build.targets.len() {
            return Ok(paths);
        }
    }
    let (store, host) = open_build_store(Some(from), build.eval.impure)?;
    let batch = Batch::resolve(build, Kind::Build, &store, true)?;
    let paths = if derivation {
        register_derivations(&batch, &store, &host, build)?;
        batch
            .slots
            .iter()
            .map(|slot| match slot {
                Slot::Direct(sp) | Slot::Drv(sp, _) => sp.clone(),
            })
            .collect()
    } else {
        let report = realize_targets(
            &batch.targets,
            &batch.artifacts,
            Arc::clone(&store),
            &host,
            build,
        )?;
        batch.paths(&report)?
    };
    // Default builds publish to the writable overlay, not the host DB.
    if matches!(from,StoreEndpoint::Local{root:None,store_dir} if store_dir==DEFAULT_STORE_DIR) {
        *from = StoreEndpoint::Local {
            root: Some(cache_base_dir().join("local-store")),
            store_dir: dir.into(),
        };
    }
    Ok(paths)
}

// Register the .drv reference graph as a batch, without building any outputs.
fn register_derivations(
    batch: &Batch,
    store: &LocalBuildStore,
    host: &Path,
    opts: &BuildOptions,
) -> Result<(), String> {
    let mut pending: Vec<_> = batch.targets.iter().map(|t| t.drv_path.clone()).collect();
    let mut seen = BTreeSet::new();
    let mut infos = vec![];
    while let Some(path) = pending.pop() {
        if !seen.insert(path.clone()) {
            continue;
        }
        let drv = store
            .load_shared_derivation(&path)
            .map_err(|e| e.to_string())?;
        pending.extend(drv.input_drvs.keys().cloned());
        prepare_sources(&drv.input_srcs, &batch.artifacts, store, host, opts)?;
        let file = store
            .write_derivation(&path, &drv)
            .map_err(|e| e.to_string())?;
        let (hash, size) = hash_nar_with_size(&file).map_err(|e| e.to_string())?;
        let mut info = BuiltPathInfo::local(path, hash, size);
        info.references = drv
            .input_drvs
            .keys()
            .chain(&drv.input_srcs)
            .cloned()
            .collect();
        infos.push(info);
    }
    store.register_outputs(&infos).map_err(|e| e.to_string())
}

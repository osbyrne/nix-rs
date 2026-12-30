//! Evaluate each source once, keeping the order and output selector of every request.
use crate::{
    build::{
        looks_like_drv_installable, parse_drv_target, resolve_requested_outputs,
        split_output_selector,
    },
    flags::BuildOptions,
    flake::{self, Kind},
};
use nix_rs_build::{BuildTarget, LocalBuildStore};
use nix_rs_core::StorePath;
use nix_rs_eval::{
    compile, evaluate_flake_with_artifacts, evaluate_with_config_and_artifacts, parse,
    EvalArtifacts, Output,
};
use serde_json::{json, Value};
use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
};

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

pub fn direct_path(raw: &str, dir: &str, physical: Option<&Path>) -> Option<StorePath> {
    if let Ok(sp) = StorePath::parse_in(dir, raw) {
        return Some(sp);
    }
    let path = Path::new(raw);
    if let Ok(sp) = nix_rs_store::follow_links_to_store_path(dir, path) {
        return Some(sp);
    }
    let resolved = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    let base = resolved
        .strip_prefix(physical?)
        .ok()?
        .components()
        .next()?
        .as_os_str()
        .to_str()?;
    StorePath::parse_in(dir, &format!("{dir}/{base}")).ok()
}

fn source(raw: &str) -> (&str, &str) {
    let (base, _) = split_output_selector(raw);
    let (reference, fragment) = base.split_once('#').unwrap_or((base, ""));
    (if reference.is_empty() { "." } else { reference }, fragment)
}

fn evaluate(
    build: &BuildOptions,
    kind: Kind,
    reference: &str,
    fragments: &[&str],
    store: &LocalBuildStore,
    artifacts: &mut EvalArtifacts,
) -> Result<Vec<Value>, String> {
    let opts = &build.eval;
    let mut config = opts.config(Output::Json);
    let project = include_str!("project.nix");
    let select = include_str!("select.nix");
    let apply = opts.apply.as_deref().unwrap_or("x: x");
    let projection = format!("({project}) \"{}\" (({apply}) selected)", kind.name());
    let output = if opts.uses_expression() {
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
            format!("({})", opts.expr.as_deref().ok_or("missing expression")?)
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

        let requests = fragments
            .iter()
            .map(|&fragment| {
                let path = if fragment.is_empty() {
                    vec![]
                } else {
                    flake::attr_path(fragment)?
                };
                Ok(json!({"paths":[path],"fragment":fragment}))
            })
            .collect::<Result<Vec<_>, String>>()?;
        let requests = nix_string_literal(&json!(requests).to_string());
        let wrapper = format!(
            "let
          raw = {base_expr};
          call = x: if builtins.isFunction x then x {{ {arg_bindings} }} else x;
          val = call raw;
          each = request: let selected = call (({select}) request val); in {projection};
          in builtins.map each (builtins.fromJSON {requests})"
        );
        let ast = parse(&wrapper).map_err(|e| e.to_string())?;
        evaluate_with_config_and_artifacts(&compile(&ast), &config)?
    } else {
        let (root, read_lock, _) = flake::root(reference, opts.offline)?;
        let targets = fragments
            .iter()
            .map(|&fragment| {
                Ok(json!({"fragment":fragment,"paths":kind.candidates(fragment,&opts.system)?}))
            })
            .collect::<Result<Vec<_>, String>>()?;
        let req = json!({"readLock":read_lock,"noUpdate":opts.no_update_lock,"system":opts.system,"targets":targets});
        let wrapper=format!("request: outputs: builtins.map (item: let selected = ({select}) item outputs; in {projection}) request.targets");
        evaluate_flake_with_artifacts(root, &config, opts.offline, req, &wrapper)?
    };
    let values: Vec<Value> =
        serde_json::from_str(&output.rendered).map_err(|e| format!("parsing installables: {e}"))?;
    if values.len() != fragments.len() {
        return Err("unexpected installable result count".into());
    }
    // Distinct local roots share logical paths. Publish the ATerms in the
    // requested evaluation store too, keeping built outputs in --store.
    let eval_store = if matches!(
        build.stores.eval_store,
        Some(nix_rs_store::StoreEndpoint::Local { root: Some(_), .. })
    ) && opts.layout.physical_store_dir != store.physical_store_dir()
    {
        Some(
            LocalBuildStore::open_directory(
                &opts.layout.physical_store_dir,
                &opts.layout.store_dir,
            )
            .map_err(|e| e.to_string())?,
        )
    } else {
        None
    };
    for (sp, drv) in &output.artifacts.derivations {
        if let Some(eval_store) = &eval_store {
            eval_store
                .write_derivation(sp, drv)
                .map_err(|e| e.to_string())?;
        }
        store.write_derivation(sp, drv).map_err(|e| e.to_string())?;
    }
    // write_derivation already installed the derivations in the shared store.
    let mut evaluated = output.artifacts;
    evaluated.derivations.clear();
    artifacts.extend(evaluated);
    Ok(values)
}

pub fn runnable(
    opts: &BuildOptions,
    store: &LocalBuildStore,
    artifacts: &mut EvalArtifacts,
) -> Result<Value, String> {
    let raw = opts.targets.first().map(String::as_str).unwrap_or_default();
    let (reference, fragment) = if opts.eval.uses_expression() {
        ("", split_output_selector(raw).0)
    } else {
        source(raw)
    };
    Ok(evaluate(opts, Kind::Run, reference, &[fragment], store, artifacts)?.remove(0))
}

pub enum Slot {
    Direct(StorePath),
    Drv(StorePath, Vec<String>),
}
#[derive(Default)]
pub struct Batch {
    pub targets: Vec<BuildTarget>,
    pub artifacts: EvalArtifacts,
    pub slots: Vec<Slot>,
}
impl Batch {
    pub fn resolve(
        opts: &BuildOptions,
        kind: Kind,
        store: &LocalBuildStore,
        allow_direct: bool,
    ) -> Result<Self, String> {
        let mut batch = Self::default();
        let fallback = [String::new()];
        let raw = if opts.targets.is_empty() {
            &fallback[..]
        } else {
            &opts.targets
        };
        let mut groups: BTreeMap<&str, Vec<(usize, &str)>> = BTreeMap::new();
        let mut slots: Vec<Option<Slot>> = (0..raw.len()).map(|_| None).collect();
        for (i, s) in raw.iter().enumerate() {
            let (reference, fragment) = if opts.eval.uses_expression() {
                ("", split_output_selector(s).0)
            } else if looks_like_drv_installable(s) {
                let (target, order) = parse_drv_target(s, store)?;
                slots[i] = Some(Slot::Drv(target.drv_path.clone(), order));
                batch.targets.push(target);
                continue;
            } else if allow_direct && !s.contains('#') && !s.is_empty() {
                if let Some(sp) =
                    direct_path(s, store.store_dir(), Some(store.physical_store_dir()))
                {
                    slots[i] = Some(Slot::Direct(sp));
                    continue;
                }
                source(s)
            } else {
                source(s)
            };
            groups.entry(reference).or_default().push((i, fragment));
        }
        for (reference, requests) in groups {
            let fragments: Vec<_> = requests.iter().map(|(_, f)| *f).collect();
            let results = evaluate(
                opts,
                kind,
                reference,
                &fragments,
                store,
                &mut batch.artifacts,
            )?;
            for ((i, _), meta) in requests.into_iter().zip(results) {
                let drv_path = StorePath::parse_in(
                    store.store_dir(),
                    meta["drvPath"].as_str().ok_or("missing drvPath")?,
                )
                .map_err(|e| e.to_string())?;
                let drv = store
                    .load_shared_derivation(&drv_path)
                    .map_err(|e| e.to_string())?;
                let order = resolve_requested_outputs(
                    &drv_path,
                    &drv,
                    split_output_selector(&raw[i]).1,
                    Some(&meta),
                )?;
                batch.targets.push(BuildTarget {
                    drv_path: drv_path.clone(),
                    outputs: order.iter().cloned().collect(),
                });
                slots[i] = Some(Slot::Drv(drv_path, order));
            }
        }
        batch.slots = slots
            .into_iter()
            .collect::<Option<_>>()
            .ok_or("unresolved installable")?;
        Ok(batch)
    }
    pub fn paths(&self, report: &nix_rs_build::BuildReport) -> Result<Vec<StorePath>, String> {
        let mut paths = vec![];
        for slot in &self.slots {
            match slot {
                Slot::Direct(sp) => paths.push(sp.clone()),
                Slot::Drv(drv, order) => {
                    for name in order {
                        paths.push(
                            report
                                .resolved_targets
                                .get(drv)
                                .and_then(|resolved| resolved.get(name))
                                .ok_or_else(|| format!("missing output '{name}' of '{drv}'"))?
                                .clone(),
                        );
                    }
                }
            }
        }
        Ok(paths)
    }
}

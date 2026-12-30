//! Local .drv files to the Nix 2.35 derivation-show JSON schema.
use nix_rs_core::{
    derivation::{Derivation, Input, Output},
    StorePath,
};
use serde_json::{json, Map, Value};
use std::fs;
use std::io::Write;
use std::path::PathBuf;

const VERSION: u32 = 4;

fn input_json(input: &Input) -> Value {
    let children: Map<_, _> = input
        .dynamic_outputs_map()
        .into_iter()
        .flat_map(|m| m.iter())
        .map(|(name, child)| (name.clone(), input_json(child)))
        .collect();
    let outputs: Vec<&str> = input.outputs.iter().collect();
    json!({"dynamicOutputs": children, "outputs": outputs})
}

fn output_json(output: &Output) -> Value {
    match output {
        Output::InputAddressed(path) => json!({"path": path.base_name()}),
        Output::Deferred => json!({}),
        Output::Fixed(fixed) => {
            json!({"hash": fixed.algo.sri(&fixed.digest), "method": fixed.algo.method_str()})
        }
        Output::Floating(algo) => {
            json!({"hashAlgo": algo.algorithm_str(), "method": algo.method_str()})
        }
        Output::Impure(algo) => {
            json!({"hashAlgo": algo.algorithm_str(), "impure": true, "method": algo.method_str()})
        }
    }
}

fn string(bytes: Vec<u8>) -> Result<String, String> {
    String::from_utf8(bytes).map_err(|e| format!("invalid UTF-8 in derivation JSON: {e}"))
}

fn derivation_json(name: &str, drv: Derivation) -> Result<Value, String> {
    let inputs: Map<_, _> = drv
        .input_drvs
        .iter()
        .map(|(path, node)| (path.base_name().to_owned(), input_json(node)))
        .collect();
    let srcs = drv
        .input_srcs
        .iter()
        .map(StorePath::base_name)
        .collect::<Vec<_>>();
    let outputs: Map<_, _> = drv
        .outputs
        .into_iter()
        .map(|(key, output)| (key, output_json(&output)))
        .collect();
    let mut value = json!({
        "name": name,
        "system": string(drv.platform)?,
        "builder": string(drv.builder)?,
        "inputs": {"drvs": inputs, "srcs": srcs},
        "outputs": outputs,
        "version": VERSION,
    });
    let mut env = Map::new();
    for (key, bytes) in drv.env {
        if key == b"__json" {
            let attrs: Map<String, Value> = serde_json::from_slice(&bytes)
                .map_err(|e| format!("invalid structured attributes: {e}"))?;
            value["structuredAttrs"] = Value::Object(attrs);
        } else {
            env.insert(string(key)?, Value::String(string(bytes)?));
        }
    }
    value["env"] = Value::Object(env);
    value["args"] = Value::Array(
        drv.args
            .into_iter()
            .map(|arg| string(arg).map(Value::String))
            .collect::<Result<_, _>>()?,
    );
    Ok(value)
}

pub fn show(
    mut paths: Vec<PathBuf>,
    recursive: bool,
    pretty: bool,
    layout: &nix_rs_store::StoreLayout,
    out: &mut dyn Write,
) -> Result<(), String> {
    let mut drvs = Map::new();
    while let Some(mut path) = paths.pop() {
        // Explicit output selectors still show the complete derivation.
        if let Some((drv, _)) = path.to_str().and_then(|s| s.split_once(".drv^")) {
            path = PathBuf::from(format!("{drv}.drv"));
        }
        if let Some(sp) = path
            .to_str()
            .and_then(|s| StorePath::parse_in(&layout.store_dir, s).ok())
        {
            path = layout.physical_path(&sp);
        }
        let path = path
            .canonicalize()
            .map_err(|e| format!("{}: {e}", path.display()))?;
        let base = path
            .file_name()
            .and_then(|s| s.to_str())
            .ok_or("expected a derivation file name")?;
        let stem = base
            .strip_suffix(".drv")
            .ok_or_else(|| format!("expected a local .drv file, got {}", path.display()))?;
        if drvs.contains_key(base) {
            continue;
        }
        // Keep the upstream name when inspecting a copy outside the store.
        let store_path =
            StorePath::parse_in(&layout.store_dir, &format!("{}/{base}", layout.store_dir)).ok();
        let name = store_path
            .as_ref()
            .and_then(|p| p.name().strip_suffix(".drv"))
            .unwrap_or(stem);
        let bytes = fs::read(&path).map_err(|e| format!("{}: {e}", path.display()))?;
        let drv =
            Derivation::parse_in(&layout.store_dir, &bytes).map_err(|e| format!("{base}: {e}"))?;
        if recursive {
            paths.extend(drv.input_drvs.keys().map(|p| PathBuf::from(p.as_str())));
        }
        drvs.insert(
            base.into(),
            derivation_json(name, drv).map_err(|e| format!("{base}: {e}"))?,
        );
    }
    let mut value = json!({"version": VERSION});
    value["derivations"] = Value::Object(drvs);
    if pretty {
        serde_json::to_writer_pretty(&mut *out, &value)
    } else {
        serde_json::to_writer(&mut *out, &value)
    }
    .map_err(|e| e.to_string())?;
    writeln!(out).map_err(|e| e.to_string())
}

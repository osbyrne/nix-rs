//! Read only literal flake declarations. Outputs are parsed, never evaluated.

use nix_rs_eval::{
    ast::{Ast, Attr, Binding, Expr, NodeId},
    parse, Fragment,
};
use nix_rs_fetcher::lock::LockFile;
use serde_json::Value;
use std::collections::BTreeSet;

fn literal(ast: &Ast<'_>, id: NodeId) -> Result<String, String> {
    if !matches!(ast[id].expr, Expr::String { .. }) {
        return Err("expected a literal string".into());
    }
    ast.fragments(id)
        .ok_or("missing literal fragments")?
        .map(|part| match part {
            Fragment::Text(text) => Ok(text),
            Fragment::Interpolation(_) => {
                Err("interpolated flake attributes require evaluation".into())
            }
        })
        .collect()
}

fn assignment(ast: &Ast<'_>, binding: Binding) -> Result<(Vec<String>, NodeId), String> {
    let Binding::Assign { path, value } = binding else {
        return Err("inherited flake attributes require evaluation".into());
    };
    let keys = ast[path]
        .iter()
        .map(|attr| match *attr {
            Attr::Ident(span) => Ok(ast[span].to_owned()),
            Attr::Quoted(id) => literal(ast, id),
            Attr::Dynamic { .. } => Err("dynamic flake attribute requires evaluation".into()),
        })
        .collect::<Result<_, String>>()?;
    Ok((keys, value))
}

pub fn description(text: &str, locks: &LockFile) -> Result<Option<String>, String> {
    let ast = parse(text).map_err(|e| e.to_string())?;
    let Expr::Set { bindings, .. } = ast[ast.root].expr else {
        return Err("expected a literal flake attribute set".into());
    };
    let mut description = None;
    let mut outputs = false;
    let mut inputs = BTreeSet::new();
    for &entry in &ast[bindings] {
        let (path, value) = assignment(&ast, entry)?;
        match path[0].as_str() {
            "description" if path.len() == 1 && description.is_none() => {
                description = Some(literal(&ast, value)?);
            }
            "outputs" if path.len() == 1 && !outputs => {
                let Expr::Lambda { param, .. } = ast[value].expr else {
                    return Err("expected an outputs function".into());
                };
                if let Some(pattern) = param.as_pattern() {
                    for formal in &ast[ast[pattern].formals] {
                        inputs.insert(ast[formal.name].to_owned());
                    }
                }
                outputs = true;
            }
            "inputs" => check_inputs(&ast, &path[1..], value, &mut inputs, locks)?,
            "nixConfig" => {}
            key => return Err(format!("unexpected or duplicate flake attribute '{key}'")),
        }
    }
    if !outputs {
        return Err("flake lacks attribute 'outputs'".into());
    }
    inputs.remove("self");
    if !inputs.iter().eq(locks.inputs(locks.root_id()).keys()) {
        return Err(
            "flake inputs differ from flake.lock, update the lock before using native metadata"
                .into(),
        );
    }
    Ok(description)
}

// Dotted attributes and nested sets describe the same input. Inspect the
// root declarations only, without fetching or evaluating child flakes.
fn check_inputs(
    ast: &Ast<'_>,
    path: &[String],
    value: NodeId,
    names: &mut BTreeSet<String>,
    locks: &LockFile,
) -> Result<(), String> {
    if path.len() < 2 {
        let Expr::Set { bindings, .. } = ast[value].expr else {
            return Err("expected literal flake inputs".into());
        };
        for &entry in &ast[bindings] {
            let (keys, child_value) = assignment(ast, entry)?;
            let mut child = path.to_vec();
            child.extend(keys);
            check_inputs(ast, &child, child_value, names, locks)?;
        }
    }
    let Some(input) = path.first() else {
        return Ok(());
    };
    names.insert(input.clone());
    if input == "self" || path.len() != 2 {
        return Ok(());
    }

    let edge = locks.raw_input(locks.root_id(), input);
    let stale = || {
        format!(
            "input '{input}' differs from flake.lock, update the lock before using native metadata"
        )
    };
    match path[1].as_str() {
        "follows" => {
            let target = literal(ast, value)?;
            let parts: Vec<_> = target.split('/').filter(|p| !p.is_empty()).collect();
            if edge != Some(serde_json::json!(parts)) {
                return Err(stale());
            }
        }
        "url" => {
            let url = literal(ast, value)?;
            let node = edge.as_ref().and_then(Value::as_str).ok_or_else(stale)?;
            let original = locks
                .node(node)
                .and_then(|node| node.get("original"))
                .ok_or_else(stale)?;
            if !matches_url(&url, original) {
                return Err(stale());
            }
        }
        "flake" => {
            let node = edge.as_ref().and_then(Value::as_str).ok_or_else(stale)?;
            let expected = locks
                .node(node)
                .and_then(|node| node.get("flake"))
                .and_then(Value::as_bool)
                .unwrap_or(true);
            if ast[ast[value].span] != expected.to_string() {
                return Err(stale());
            }
        }
        _ => {}
    }
    Ok(())
}

fn matches_url(url: &str, original: &Value) -> bool {
    // Compare simple, unambiguous forms. Query options and registry
    // resolution depend on fetcher configuration outside the lock file.
    if url.contains('?') {
        return true;
    }
    match url.split_once(':') {
        Some(("path", path)) => original["type"] == "path" && original["path"] == path,
        Some((kind @ ("github" | "gitlab" | "sourcehut"), rest)) => {
            let mut parts = rest.splitn(3, '/');
            let owner = parts.next();
            let repo = parts.next();
            let reference = parts.next();
            original["type"] == kind
                && original["owner"].as_str() == owner
                && original["repo"].as_str() == repo
                && original["ref"].as_str().or(original["rev"].as_str()) == reference
        }
        Some(("https" | "http", _)) => original["url"] == url,
        _ => true,
    }
}

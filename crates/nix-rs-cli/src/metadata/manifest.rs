//! Read only literal flake declarations. Outputs are parsed, never evaluated.

use nix_rs_fetcher::lock::LockFile;
use rnix::ast::{self, Expr, HasEntry, InterpolPart};
use serde_json::Value;
use std::collections::BTreeSet;

fn literal(s: ast::Str) -> Result<String, String> {
    s.normalized_parts()
        .into_iter()
        .map(|part| match part {
            InterpolPart::Literal(text) => Ok(text),
            InterpolPart::Interpolation(_) => {
                Err("interpolated flake attributes require evaluation".into())
            }
        })
        .collect()
}

fn keys(entry: &ast::AttrpathValue) -> Result<Vec<String>, String> {
    entry
        .attrpath()
        .ok_or("missing attribute name")?
        .attrs()
        .map(|attr| match attr {
            ast::Attr::Ident(id) => Ok(id.to_string()),
            ast::Attr::Str(s) => literal(s),
            ast::Attr::Dynamic(_) => Err("dynamic flake attribute requires evaluation".into()),
        })
        .collect()
}

pub fn description(text: &str, locks: &LockFile) -> Result<Option<String>, String> {
    let root = rnix::Root::parse(text).ok().map_err(|e| e.to_string())?;
    let Some(Expr::AttrSet(set)) = root.expr() else {
        return Err("expected a literal flake attribute set".into());
    };
    let mut description = None;
    let mut outputs = false;
    let mut inputs = BTreeSet::new();
    if set.inherits().next().is_some() {
        return Err("inherited flake attributes require evaluation".into());
    }
    for entry in set.attrpath_values() {
        let path = keys(&entry)?;
        let value = entry.value().ok_or("missing flake attribute value")?;
        match path[0].as_str() {
            "description" if description.is_none() => {
                let Expr::Str(s) = value else {
                    return Err("expected a literal flake description".into());
                };
                description = Some(literal(s)?);
            }
            "outputs" if !outputs => {
                let Expr::Lambda(lambda) = value else {
                    return Err("expected an outputs function".into());
                };
                if let Some(ast::Param::Pattern(pattern)) = lambda.param() {
                    for entry in pattern.pat_entries() {
                        let name = entry
                            .ident()
                            .ok_or("missing outputs parameter")?
                            .to_string();
                        if name != "self" {
                            inputs.insert(name);
                        }
                    }
                }
                outputs = true;
            }
            "inputs" => check_inputs(&path[1..], value, &mut inputs, locks)?,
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
    path: &[String],
    value: Expr,
    names: &mut BTreeSet<String>,
    locks: &LockFile,
) -> Result<(), String> {
    if path.len() < 2 {
        let Expr::AttrSet(ref set) = value else {
            return Err("expected literal flake inputs".into());
        };
        if set.inherits().next().is_some() {
            return Err("inherited inputs require evaluation".into());
        }
        for entry in set.attrpath_values() {
            let mut child = path.to_vec();
            child.extend(keys(&entry)?);
            check_inputs(
                &child,
                entry.value().ok_or("missing input attribute")?,
                names,
                locks,
            )?;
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
            let Expr::Str(s) = value else {
                return Err("expected a literal follows path".into());
            };
            let target = literal(s)?;
            let parts: Vec<_> = target.split('/').filter(|p| !p.is_empty()).collect();
            if edge != Some(serde_json::json!(parts)) {
                return Err(stale());
            }
        }
        "url" => {
            let Expr::Str(s) = value else {
                return Err("expected a literal input URL".into());
            };
            let url = literal(s)?;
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
            if value.to_string() != expected.to_string() {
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

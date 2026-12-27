//! Version 7 flake locks. Keep follows paths for serialization and resolve
//! them separately so callers can traverse even cyclic flake dependencies.

use base64::{engine::general_purpose::STANDARD, Engine};
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::str::FromStr;

#[derive(Debug)]
pub struct LockFile {
    document: Value,
    resolved: BTreeMap<String, BTreeMap<String, String>>,
}

type Object = Map<String, Value>;

fn name(value: &Value) -> Result<&str, String> {
    value
        .as_str()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| format!("expected a nonempty string, got {value}"))
}

fn path(value: &Value) -> Result<Vec<&str>, String> {
    value
        .as_array()
        .ok_or("expected an input path array")?
        .iter()
        .map(name)
        .collect()
}

fn validate_ref(value: &Value) -> Result<(), String> {
    let attrs = value
        .as_object()
        .ok_or("expected a fetcher attribute set")?;
    let kind = name(&value["type"])?;
    for (key, attr) in attrs {
        let valid = match key.as_str() {
            "lastModified" | "revCount" => attr.is_u64(),
            "narHash" => attr
                .as_str()
                .and_then(|s| s.strip_prefix("sha256-"))
                .is_some_and(|s| STANDARD.decode(s).is_ok_and(|bytes| bytes.len() == 32)),
            "rev" if matches!(kind, "git" | "github" | "gitlab" | "sourcehut" | "hg") => {
                attr.as_str().is_some_and(|s| {
                    matches!(s.len(), 40 | 64) && s.bytes().all(|b| b.is_ascii_hexdigit())
                })
            }
            "rev" | "ref" | "url" | "path" | "owner" | "repo" | "id" => name(attr).is_ok(),
            _ => attr.is_string() || attr.is_u64() || attr.is_boolean(),
        };
        if !valid {
            return Err(format!("invalid fetcher attribute '{key}'"));
        }
    }
    let required: &[&str] = match kind {
        "github" | "gitlab" | "sourcehut" => &["owner", "repo"],
        "indirect" => &["id"],
        "path" => &["path"],
        "git" | "hg" | "tarball" | "file" => &["url"],
        _ => &[], // Fetcher schemes are extensible.
    };
    for key in required {
        if !attrs.contains_key(*key) {
            return Err(format!("'{kind}' input lacks '{key}'"));
        }
    }
    Ok(())
}

impl FromStr for LockFile {
    type Err = String;

    fn from_str(text: &str) -> Result<Self, String> {
        Self::parse(serde_json::from_str(text).map_err(|e| e.to_string())?)
    }
}

impl LockFile {
    pub fn parse(document: Value) -> Result<Self, String> {
        if document["version"] != 7 {
            return Err(format!(
                "unsupported flake.lock version {} (expected 7)",
                document["version"]
            ));
        }
        let root = name(&document["root"])?;
        let nodes = document["nodes"]
            .as_object()
            .ok_or("expected 'nodes' object")?;
        if !nodes.contains_key(root) {
            return Err(format!("missing root node '{root}'"));
        }
        let mut resolved = BTreeMap::new();
        let mut follows = HashMap::new();
        for (id, node) in nodes {
            if id.is_empty() || !node.is_object() {
                return Err(format!("invalid node '{id}'"));
            }
            if id != root {
                for key in ["locked", "original"] {
                    validate_ref(&node[key]).map_err(|e| format!("{id}.{key}: {e}"))?;
                }
                let locked = &node["locked"];
                let relative = locked["type"] == "path"
                    && locked["path"].as_str().is_some_and(|p| !p.starts_with('/'));
                if !relative && locked.get("narHash").is_none() && locked.get("rev").is_none() {
                    return Err(format!("{id}.locked: input lacks a revision or NAR hash"));
                }
            }
            if node.get("flake").is_some_and(|v| !v.is_boolean()) {
                return Err(format!("{id}.flake must be boolean"));
            }
            let mut direct = BTreeMap::new();
            if let Some(inputs) = node.get("inputs") {
                for (input, value) in inputs
                    .as_object()
                    .ok_or_else(|| format!("{id}.inputs must be an object"))?
                {
                    if input.is_empty() {
                        return Err(format!("empty input name in '{id}'"));
                    }
                    if value.is_array() {
                        follows.insert(
                            (id.as_str(), input.as_str()),
                            path(value).map_err(|e| format!("{id}.{input}: {e}"))?,
                        );
                    } else {
                        let target = name(value).map_err(|e| format!("{id}.{input}: {e}"))?;
                        if !nodes.contains_key(target) {
                            return Err(format!("{id}.{input} references missing node '{target}'"));
                        }
                        if target == root {
                            return Err(format!("direct input cycle to root at '{id}.{input}'"));
                        }
                        direct.insert(input.as_str(), target);
                    }
                }
            }
            resolved.insert(id.as_str(), direct);
        }
        // Direct edges form a DAG. Only follows can point back to an
        // ancestor (including [] for self). Check before adding aliases.
        check_cycles(&resolved)?;
        for &edge in follows.keys() {
            resolve_follow(root, edge, &follows, &mut resolved)?;
        }
        for (id, node) in nodes {
            if let Some(parent) = node.get("parent") {
                let mut pos = root;
                for part in path(parent)? {
                    pos = resolved[pos]
                        .get(part)
                        .ok_or_else(|| format!("{id}: missing parent input '{part}'"))?;
                }
            }
        }
        let resolved = resolved
            .into_iter()
            .map(|(id, inputs)| {
                (
                    id.to_owned(),
                    inputs
                        .into_iter()
                        .map(|(k, v)| (k.to_owned(), v.to_owned()))
                        .collect(),
                )
            })
            .collect();
        Ok(Self { document, resolved })
    }

    pub fn root(&self) -> &str {
        self.document["root"].as_str().unwrap()
    }

    pub fn nodes(&self) -> &Object {
        self.document["nodes"].as_object().unwrap()
    }

    /// Input names mapped to their final node IDs, including follows.
    pub fn inputs(&self, node: &str) -> Option<&BTreeMap<String, String>> {
        self.resolved.get(node)
    }

    pub fn resolve(&self, path: &[&str]) -> Option<&str> {
        path.iter().try_fold(self.root(), |id, part| {
            self.inputs(id)?.get(*part).map(String::as_str)
        })
    }

    // Visit each directly reachable node once in Nix's depth-first key order.
    fn walk(&self, mut visit: impl FnMut(&str, &str, &str)) {
        let mut seen = HashSet::new();
        let mut stack = vec![(self.root(), "", "root")];
        while let Some((id, parent, input)) = stack.pop() {
            if seen.insert(id) {
                visit(id, parent, input);
                if let Some(inputs) = self.nodes()[id]["inputs"].as_object() {
                    for (key, edge) in inputs.iter().rev() {
                        if let Some(child) = edge.as_str() {
                            stack.push((child, id, key));
                        }
                    }
                }
            }
        }
    }

    /// Re-key nodes by first input name, retaining the original follows arrays.
    pub fn to_json(&self) -> Value {
        let mut keys = HashMap::new();
        let mut used = HashSet::new();
        let mut counters = HashMap::new();
        self.walk(|id, _, input| {
            let mut key = input.to_owned();
            while !used.insert(key.clone()) {
                let n = counters.entry(input.to_owned()).or_insert(1);
                *n += 1;
                key = format!("{input}_{n}");
            }
            keys.insert(id.to_owned(), key);
        });
        let mut nodes = Object::new();
        for (id, key) in &keys {
            let node = &self.nodes()[id];
            let mut out = Object::new();
            if id != self.root() {
                for field in ["locked", "original", "parent", "flake"] {
                    if let Some(value) = node.get(field) {
                        if field != "flake" || value == false {
                            out.insert(field.into(), value.clone());
                        }
                    }
                }
            }
            if let Some(inputs) = node["inputs"].as_object().filter(|m| !m.is_empty()) {
                let mut inputs = inputs.clone();
                for edge in inputs.values_mut() {
                    if let Some(child) = edge.as_str() {
                        *edge = Value::String(keys[child].clone());
                    }
                }
                out.insert("inputs".into(), Value::Object(inputs));
            }
            nodes.insert(key.clone(), Value::Object(out));
        }
        json!({"nodes":nodes, "root":"root", "version":7})
    }

    /// Suggest overrides only for distinct nodes, preferring a direct
    /// nixpkgs input. Different revisions may be intentional.
    pub fn deduplication_hints(&self) -> Vec<String> {
        let mut parents = HashMap::new();
        let mut candidates = Vec::new();
        self.walk(|id, parent, input| {
            if parent.is_empty() {
                return;
            }
            parents.insert(id.to_owned(), (parent.to_owned(), input.to_owned()));
            let node = &self.nodes()[id];
            if input == "nixpkgs"
                || ["locked", "original"].iter().any(|key| {
                    let attrs = &node[key];
                    attrs["repo"]
                        .as_str()
                        .is_some_and(|r| r.eq_ignore_ascii_case("nixpkgs"))
                        || attrs["id"] == "nixpkgs"
                        || attrs["url"].as_str().is_some_and(|u| {
                            u.trim_end_matches('/')
                                .trim_end_matches(".git")
                                .ends_with("/nixpkgs")
                                || u.starts_with("https://channels.nixos.org/")
                                    && u.contains("/nixexprs.tar.")
                        })
                })
            {
                candidates.push(id.to_owned());
            }
        });
        let input_path = |id: &String| {
            let mut pos = id;
            let mut parts = Vec::new();
            while let Some((parent, input)) = parents.get(pos) {
                parts.push(input.as_str());
                pos = parent;
            }
            parts.reverse();
            parts.join("/")
        };
        let mut paths: Vec<_> = candidates.iter().map(input_path).collect();
        paths.sort_by_key(|p| (p != "nixpkgs", p.matches('/').count()));
        let Some((preferred, others)) = paths.split_first() else {
            return vec![];
        };
        others.iter().map(|p| format!(
            "duplicate nixpkgs input '{p}': if compatible, consider inputs.{}.follows = \"{preferred}\";",
            p.replace('/', ".inputs.")
        )).collect()
    }
}

type Graph<'a> = BTreeMap<&'a str, BTreeMap<&'a str, &'a str>>;
type Edge<'a> = (&'a str, &'a str);

fn check_cycles(graph: &Graph) -> Result<(), String> {
    let mut done = HashSet::new();
    let mut active = HashSet::new();
    for start in graph.keys() {
        let mut stack = vec![(start, false)];
        while let Some((id, leaving)) = stack.pop() {
            if leaving {
                active.remove(id);
                done.insert(id);
            } else if !done.contains(id) {
                if !active.insert(id) {
                    return Err(format!("direct input cycle at '{id}'"));
                }
                stack.push((id, true));
                stack.extend(graph[*id].values().map(|child| (child, false)));
            }
        }
    }
    Ok(())
}

// An explicit stack avoids recursion on long chains. Resume the current
// path at the same component once its dependency has been memoized.
fn resolve_follow<'a>(
    root: &'a str,
    edge: Edge<'a>,
    aliases: &HashMap<Edge<'a>, Vec<&'a str>>,
    graph: &mut Graph<'a>,
) -> Result<(), String> {
    if graph[edge.0].contains_key(edge.1) {
        return Ok(());
    }
    let mut stack = vec![(edge, root, 0)];
    let mut active = HashSet::from([edge]);
    while let Some((key, pos, i)) = stack.last_mut() {
        let Some(&part) = aliases[key].get(*i) else {
            let ((id, input), target, _) = stack.pop().unwrap();
            graph.get_mut(id).unwrap().insert(input, target);
            active.remove(&(id, input));
            continue;
        };
        if let Some(next) = graph[*pos].get(part) {
            *pos = next;
            *i += 1;
        } else {
            let dep = (*pos, part);
            if !aliases.contains_key(&dep) {
                return Err(format!(
                    "{}.{} follows missing input '{pos}.{part}'",
                    key.0, key.1
                ));
            };
            if !active.insert(dep) {
                return Err(format!("follows cycle at '{}.{}'", dep.0, dep.1));
            }
            stack.push((dep, root, 0));
        }
    }
    Ok(())
}

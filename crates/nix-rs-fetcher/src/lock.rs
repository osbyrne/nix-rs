//! Version 7 flake locks. Keep follows paths for serialization and resolve
//! them separately so callers can traverse even cyclic flake dependencies.
//!
//! Nodes and edges live in an arena indexed by [`NodeId`]. Raw lock values are
//! retained per node for serialization, while resolved edges point directly at
//! arena indices instead of duplicating a second string-keyed DOM.

use nix_rs_core::{Hash, HashAlgorithm};
use rustc_hash::FxHashMap;
use rustc_hash::FxHashSet;
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::str::FromStr;

#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct NodeId(u32);

impl NodeId {
    pub fn index(self) -> usize {
        self.0 as usize
    }
}

#[derive(Clone, Debug)]
enum RawInput {
    Direct(NodeId),
    Follow(Vec<String>),
}

#[derive(Debug)]
pub struct LockFile {
    root: NodeId,
    names: Vec<String>,
    values: Vec<Object>,
    raw_inputs: Vec<BTreeMap<String, RawInput>>,
    resolved: Vec<BTreeMap<String, NodeId>>,
    by_name: FxHashMap<String, NodeId>,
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
            "narHash" => attr.as_str().is_some_and(|s| {
                s.starts_with("sha256-")
                    && matches!(
                        Hash::parse_nix(Some(HashAlgorithm::Sha256), s),
                        Ok(Hash::Sha256(_))
                    )
            }),
            "rev" if matches!(
                kind,
                "git" | "github" | "gitlab" | "sourcehut" | "mercurial"
            ) =>
            {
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
        "git" | "mercurial" | "tarball" | "file" => &["url"],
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
        let root_name = name(&document["root"])?.to_owned();
        let nodes = document["nodes"]
            .as_object()
            .ok_or("expected 'nodes' object")?;
        if !nodes.contains_key(&root_name) {
            return Err(format!("missing root node '{root_name}'"));
        }

        if nodes.len() > crate::limits::LOCK_NODES {
            return Err("flake lock node limit exceeded".into());
        }
        let mut names = Vec::with_capacity(nodes.len());
        let mut by_name = FxHashMap::with_capacity_and_hasher(nodes.len(), Default::default());
        for (id, node) in nodes {
            if id.is_empty() || !node.is_object() {
                return Err(format!("invalid node '{id}'"));
            }
            if id != &root_name {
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
            let node_id = NodeId(u32::try_from(names.len()).map_err(|_| "too many lock nodes")?);
            names.push(id.clone());
            by_name.insert(id.clone(), node_id);
        }
        let root = *by_name
            .get(&root_name)
            .ok_or("missing root node in lock arena")?;

        let mut values = Vec::with_capacity(nodes.len());
        let mut raw_inputs = Vec::with_capacity(nodes.len());
        let mut resolved = Vec::with_capacity(nodes.len());
        let mut follows: BTreeMap<(NodeId, String), Vec<String>> = BTreeMap::new();
        for (id, node) in nodes {
            let node_id = by_name[id];
            let mut value = node.as_object().cloned().unwrap_or_default();
            value.remove("inputs");
            let mut raw = BTreeMap::new();
            let mut direct = BTreeMap::new();
            if let Some(inputs) = node.get("inputs") {
                for (input, edge) in inputs
                    .as_object()
                    .ok_or_else(|| format!("{id}.inputs must be an object"))?
                {
                    if input.is_empty() {
                        return Err(format!("empty input name in '{id}'"));
                    }
                    if edge.is_array() {
                        let parts: Vec<String> = path(edge)
                            .map_err(|e| format!("{id}.{input}: {e}"))?
                            .into_iter()
                            .map(str::to_owned)
                            .collect();
                        follows.insert((node_id, input.clone()), parts.clone());
                        raw.insert(input.clone(), RawInput::Follow(parts));
                    } else {
                        let target = name(edge).map_err(|e| format!("{id}.{input}: {e}"))?;
                        let target_id = *by_name
                            .get(target)
                            .ok_or_else(|| format!("{id}.{input} references missing node '{target}'"))?;
                        if target_id == root {
                            return Err(format!(
                                "direct input cycle to root at '{id}.{input}'"
                            ));
                        }
                        direct.insert(input.clone(), target_id);
                        raw.insert(input.clone(), RawInput::Direct(target_id));
                    }
                }
            }
            values.push(value);
            raw_inputs.push(raw);
            resolved.push(direct);
        }

        // Direct edges form a DAG. Only follows can point back to an
        // ancestor (including [] for self). Check before adding aliases.
        check_cycles(&resolved, &names)?;
        let edges: Vec<_> = follows.keys().cloned().collect();
        for (id, input) in edges {
            resolve_follow(root, (id, input), &follows, &mut resolved, &names)?;
        }
        for (index, value) in values.iter().enumerate() {
            if let Some(parent) = value.get("parent") {
                let mut pos = root;
                for part in path(parent)? {
                    pos = *resolved[pos.index()]
                        .get(part)
                        .ok_or_else(|| format!("{}: missing parent input '{part}'", names[index]))?;
                }
            }
        }
        Ok(Self {
            root,
            names,
            values,
            raw_inputs,
            resolved,
            by_name,
        })
    }

    pub fn root(&self) -> &str {
        &self.names[self.root.index()]
    }

    pub fn root_id(&self) -> NodeId {
        self.root
    }

    pub fn node_id(&self, node: &str) -> Option<NodeId> {
        self.by_name.get(node).copied()
    }

    pub fn node_ids(&self) -> impl Iterator<Item = NodeId> + '_ {
        (0u32..).take(self.names.len()).map(NodeId)
    }

    pub fn node_name(&self, id: NodeId) -> &str {
        &self.names[id.index()]
    }

    pub fn node_value(&self, id: NodeId) -> &Object {
        &self.values[id.index()]
    }

    pub fn node(&self, name: &str) -> Option<&Object> {
        self.node_id(name).map(|id| self.node_value(id))
    }

    /// Raw serialized input edge (`"target"` or an array of follows parts).
    pub fn raw_input(&self, node: NodeId, input: &str) -> Option<Value> {
        match self.raw_inputs[node.index()].get(input)? {
            RawInput::Direct(target) => Some(Value::String(self.node_name(*target).to_owned())),
            RawInput::Follow(parts) => Some(json!(parts)),
        }
    }

    /// Input names mapped to their resolved target node IDs, including follows.
    pub fn inputs(&self, node: NodeId) -> &BTreeMap<String, NodeId> {
        &self.resolved[node.index()]
    }

    /// Input names mapped to their final node names, including follows.
    pub fn input_names(&self, node: NodeId) -> BTreeMap<String, String> {
        self.resolved[node.index()]
            .iter()
            .map(|(input, target)| (input.clone(), self.node_name(*target).to_owned()))
            .collect()
    }

    pub fn resolve_id(&self, path: &[&str]) -> Option<NodeId> {
        path.iter().try_fold(self.root, |id, part| {
            self.resolved[id.index()].get(*part).copied()
        })
    }

    pub fn resolve(&self, path: &[&str]) -> Option<&str> {
        self.resolve_id(path).map(|id| self.node_name(id))
    }

    // Visit each directly reachable node once in Nix's depth-first key order.
    fn walk(&self, mut visit: impl FnMut(NodeId, Option<(NodeId, &str)>, &str)) {
        let mut seen = vec![false; self.names.len()];
        let mut stack = vec![(self.root, None, "root")];
        while let Some((id, parent, input)) = stack.pop() {
            if seen[id.index()] {
                continue;
            }
            seen[id.index()] = true;
            visit(id, parent, input);
            for (key, edge) in self.raw_inputs[id.index()].iter().rev() {
                if let RawInput::Direct(child) = edge {
                    stack.push((*child, Some((id, key.as_str())), key.as_str()));
                }
            }
        }
    }

    /// Re-key nodes by first input name, retaining the original follows arrays.
    pub fn to_json(&self) -> Value {
        let mut keys = FxHashMap::default();
        let mut used = FxHashSet::default();
        let mut counters = FxHashMap::default();
        self.walk(|id, _, input| {
            let mut key = input.to_owned();
            while !used.insert(key.clone()) {
                let n = counters.entry(input.to_owned()).or_insert(1);
                *n += 1;
                key = format!("{input}_{n}");
            }
            keys.insert(id, key);
        });
        let mut nodes = Object::new();
        for id in self.node_ids() {
            let Some(key) = keys.get(&id) else {
                continue;
            };
            let value = &self.values[id.index()];
            let mut out = Object::new();
            if id != self.root {
                for field in ["locked", "original", "parent", "flake"] {
                    if let Some(value) = value.get(field) {
                        if field != "flake" || value == false {
                            out.insert(field.into(), value.clone());
                        }
                    }
                }
            }
            if !self.raw_inputs[id.index()].is_empty() {
                let mut inputs = Object::new();
                for (name, edge) in &self.raw_inputs[id.index()] {
                    let edge = match edge {
                        RawInput::Direct(child) => Value::String(keys[child].clone()),
                        RawInput::Follow(parts) => json!(parts),
                    };
                    inputs.insert(name.clone(), edge);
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
        let mut parents: FxHashMap<NodeId, (NodeId, String)> = FxHashMap::default();
        let mut candidates = Vec::new();
        self.walk(|id, parent, input| {
            let Some((parent_id, parent_input)) = parent else {
                return;
            };
            parents.insert(id, (parent_id, parent_input.to_owned()));
            let node = &self.values[id.index()];
            if input == "nixpkgs"
                || ["locked", "original"].iter().any(|key| {
                    let attrs = &node[*key];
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
                candidates.push(id);
            }
        });
        let mut paths: Vec<Vec<String>> = candidates
            .iter()
            .map(|id| {
                let mut parts = Vec::new();
                let mut pos = *id;
                while let Some((parent, input)) = parents.get(&pos) {
                    parts.push(input.clone());
                    pos = *parent;
                }
                parts.reverse();
                parts
            })
            .collect();
        paths.sort_by(|a, b| {
            let a_preferred = a.len() == 1 && a[0] == "nixpkgs";
            let b_preferred = b.len() == 1 && b[0] == "nixpkgs";
            (!a_preferred, a.len(), a).cmp(&(!b_preferred, b.len(), b))
        });
        let Some((preferred, others)) = paths.split_first() else {
            return vec![];
        };
        let preferred = preferred.join("/");
        others
            .iter()
            .map(|path| {
                let display = path.join("/");
                let attr = path.join(".inputs.");
                format!(
                    "duplicate nixpkgs input '{display}': if compatible, consider inputs.{attr}.follows = \"{preferred}\";"
                )
            })
            .collect()
    }
}

fn check_cycles(
    graph: &[BTreeMap<String, NodeId>],
    names: &[String],
) -> Result<(), String> {
    let mut done = vec![false; graph.len()];
    let mut active = vec![false; graph.len()];
    for start in 0..graph.len() {
        let mut stack = vec![(start, false)];
        while let Some((id, leaving)) = stack.pop() {
            if leaving {
                active[id] = false;
                done[id] = true;
            } else if !done[id] {
                if active[id] {
                    return Err(format!("direct input cycle at '{}'", names[id]));
                }
                active[id] = true;
                stack.push((id, true));
                stack.extend(graph[id].values().map(|child| (child.index(), false)));
            }
        }
    }
    Ok(())
}

// An explicit stack avoids recursion on long chains. Resume the current
// path at the same component once its dependency has been memoized.
fn resolve_follow(
    root: NodeId,
    edge: (NodeId, String),
    aliases: &BTreeMap<(NodeId, String), Vec<String>>,
    graph: &mut [BTreeMap<String, NodeId>],
    names: &[String],
) -> Result<(), String> {
    if graph[edge.0.index()].contains_key(&edge.1) {
        return Ok(());
    }
    struct Frame {
        node: NodeId,
        input: String,
        pos: NodeId,
        index: usize,
    }
    let mut stack = vec![Frame {
        node: edge.0,
        input: edge.1.clone(),
        pos: root,
        index: 0,
    }];
    let mut active = BTreeSet::from([edge]);
    while let Some(top) = stack.last_mut() {
        let key = (top.node, top.input.clone());
        let part = aliases
            .get(&key)
            .and_then(|parts| parts.get(top.index))
            .cloned();
        let Some(part) = part else {
            let finished = stack.pop().ok_or("missing follows frame")?;
            graph[finished.node.index()].insert(finished.input.clone(), finished.pos);
            active.remove(&(finished.node, finished.input));
            continue;
        };
        let pos = top.pos;
        if let Some(next) = graph[pos.index()].get(&part).copied() {
            let frame = top;
            frame.pos = next;
            frame.index += 1;
        } else {
            let dependency = (pos, part.clone());
            if !aliases.contains_key(&dependency) {
                return Err(format!(
                    "{}.{} follows missing input '{}.{}'",
                    names[top.node.index()],
                    top.input,
                    names[pos.index()],
                    part
                ));
            }
            if !active.insert(dependency.clone()) {
                return Err(format!(
                    "follows cycle at '{}.{}'",
                    names[dependency.0.index()], dependency.1
                ));
            }
            stack.push(Frame {
                node: dependency.0,
                input: dependency.1,
                pos: root,
                index: 0,
            });
        }
    }
    Ok(())
}

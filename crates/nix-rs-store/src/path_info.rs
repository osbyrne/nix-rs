//! Store path metadata types, content-address parsing, symlink resolution, and
//! graph algorithms (topological sort and closure size computation).

use base64::{engine::general_purpose::STANDARD, Engine};
use nix_rs_core::{nixbase32, StorePath, StorePathError};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt;
use std::fs;
use std::path::{Component, Path, PathBuf};

/// A digest stored in the Nix SQLite database or content-address assertion.
///
/// Supports all algorithms that may appear in existing Nix store databases
/// (`md5`, `sha1`, `sha256`, `sha512`, `blake3`) and formats them as SRI
/// strings (`<algo>-<base64>`) matching upstream Nix.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StoreHash {
    algorithm: &'static str,
    bytes: Vec<u8>,
}

impl StoreHash {
    pub fn new(algorithm: &'static str, bytes: Vec<u8>) -> Result<Self, String> {
        let expected = algo_digest_len(algorithm)
            .ok_or_else(|| format!("unsupported hash algorithm '{algorithm}'"))?;
        if bytes.len() != expected {
            return Err(format!(
                "invalid {algorithm} digest length: expected {expected} bytes, got {}",
                bytes.len()
            ));
        }
        Ok(Self { algorithm, bytes })
    }

    /// Parse a hash in `<algo>:<hex>`, `<algo>:<nix32>`, or SRI `<algo>-<base64>` form.
    pub fn parse(input: &str) -> Result<Self, String> {
        if let Some((algo_raw, rest)) = input.split_once(':') {
            let (algorithm, expected_len) = parse_algo(algo_raw)?;
            let hex_len = expected_len * 2;
            let nix32_len = (expected_len * 8).div_ceil(5);
            let bytes = if rest.len() == hex_len {
                decode_hex(rest)?
            } else if rest.len() == nix32_len {
                let decoded = nixbase32::decode(rest).map_err(|e| e.to_string())?;
                if decoded.len() != expected_len {
                    return Err(format!("invalid nix32 length for {algorithm}"));
                }
                decoded
            } else {
                // Fall back to base64 if length matches base64 encoding.
                let decoded = STANDARD
                    .decode(rest)
                    .map_err(|_| format!("unrecognized {algorithm} digest encoding '{input}'"))?;
                if decoded.len() != expected_len {
                    return Err(format!(
                        "invalid {algorithm} digest length in '{input}': got {} bytes",
                        decoded.len()
                    ));
                }
                decoded
            };
            return Ok(Self { algorithm, bytes });
        }

        if let Some((algo_raw, b64)) = input.split_once('-') {
            let (algorithm, expected_len) = parse_algo(algo_raw)?;
            let bytes = STANDARD
                .decode(b64)
                .map_err(|e| format!("invalid SRI base64 in '{input}': {e}"))?;
            if bytes.len() != expected_len {
                return Err(format!(
                    "invalid SRI {algorithm} digest length: expected {expected_len}, got {}",
                    bytes.len()
                ));
            }
            return Ok(Self { algorithm, bytes });
        }

        Err(format!("invalid Nix hash string '{input}'"))
    }

    pub fn algorithm(&self) -> &'static str {
        self.algorithm
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    pub fn to_sri(&self) -> String {
        format!("{}-{}", self.algorithm, STANDARD.encode(&self.bytes))
    }

    pub fn to_base32(&self) -> String {
        nixbase32::encode(&self.bytes)
    }

    pub fn to_hex(&self) -> String {
        let mut out = String::with_capacity(self.bytes.len() * 2);
        for b in &self.bytes {
            use fmt::Write;
            write!(out, "{b:02x}").unwrap();
        }
        out
    }
}

fn algo_digest_len(algo: &str) -> Option<usize> {
    match algo {
        "md5" => Some(16),
        "sha1" => Some(20),
        "sha256" => Some(32),
        "sha512" => Some(64),
        "blake3" => Some(32),
        _ => None,
    }
}

fn parse_algo(raw: &str) -> Result<(&'static str, usize), String> {
    match raw {
        "md5" => Ok(("md5", 16)),
        "sha1" => Ok(("sha1", 20)),
        "sha256" => Ok(("sha256", 32)),
        "sha512" => Ok(("sha512", 64)),
        "blake3" => Ok(("blake3", 32)),
        other => Err(format!("unsupported hash algorithm '{other}'")),
    }
}

fn decode_hex(hex: &str) -> Result<Vec<u8>, String> {
    if hex.len() % 2 != 0 {
        return Err("odd-length hex digest".into());
    }
    let bytes = hex.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.chunks_exact(2) {
        let hi = hex_nibble(pair[0]).ok_or_else(|| format!("invalid hex digit in '{hex}'"))?;
        let lo = hex_nibble(pair[1]).ok_or_else(|| format!("invalid hex digit in '{hex}'"))?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Content-address assertion stored in `ValidPaths.ca`.
///
/// Retains the canonical string representation (used in `--sigs` and JSON v1)
/// alongside the parsed ingestion method and hash (used in JSON v2 and v3).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ContentAddress {
    raw: String,
    method: &'static str,
    hash: StoreHash,
}

impl ContentAddress {
    /// Parse a Nix `ca` column value such as:
    /// - `text:sha256:<nix32>`
    /// - `fixed:r:sha256:<nix32>`
    /// - `fixed:git:sha256:<nix32>`
    /// - `fixed:sha256:<nix32>`
    pub fn parse(raw: &str) -> Result<Self, String> {
        let (method, hash_str) = if let Some(rest) = raw.strip_prefix("text:") {
            ("text", rest)
        } else if let Some(rest) = raw.strip_prefix("fixed:r:") {
            ("nar", rest)
        } else if let Some(rest) = raw.strip_prefix("fixed:git:") {
            ("git", rest)
        } else if let Some(rest) = raw.strip_prefix("fixed:") {
            ("flat", rest)
        } else {
            return Err(format!("unrecognized content-address prefix in '{raw}'"));
        };
        let hash = StoreHash::parse(hash_str)?;
        Ok(Self {
            raw: raw.to_owned(),
            method,
            hash,
        })
    }

    /// Raw string as stored in the database (e.g. `fixed:r:sha256:...`).
    pub fn as_raw(&self) -> &str {
        &self.raw
    }

    /// Structured method name for JSON v2/v3 (`flat`, `nar`, `text`, `git`).
    pub fn method(&self) -> &'static str {
        self.method
    }

    pub fn hash(&self) -> &StoreHash {
        &self.hash
    }
}

/// Complete metadata for one valid store object from `ValidPaths` and `Refs`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ValidPathInfo {
    pub path: StorePath,
    pub nar_hash: StoreHash,
    pub nar_size: u64,
    pub registration_time: i64,
    pub deriver: Option<StorePath>,
    pub references: BTreeSet<StorePath>,
    pub ultimate: bool,
    pub signatures: BTreeSet<String>,
    pub ca: Option<ContentAddress>,
    /// Raw JSON string from the Determinate Nix `provenance` column, when non-null.
    pub provenance: Option<String>,
    /// True when the backing database schema includes the `provenance` column.
    pub has_provenance_field: bool,
}

impl ValidPathInfo {
    /// Split a `<keyName>:<base64Sig>` signature entry.
    pub fn split_signature(sig: &str) -> Option<(&str, &str)> {
        sig.split_once(':')
    }
}

/// Lexically normalize an absolute path without touching the filesystem.
fn lexical_normalize(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::Prefix(p) => out.push(p.as_os_str()),
            Component::RootDir => out.push(comp.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                if out.file_name().is_some() {
                    out.pop();
                }
            }
            Component::Normal(part) => out.push(part),
        }
    }
    if out.as_os_str().is_empty() {
        PathBuf::from("/")
    } else {
        out
    }
}

/// Extract the top-level `StorePath` if `path` is inside `store_dir`.
fn extract_store_path(store_dir: &str, path: &Path) -> Option<Result<StorePath, StorePathError>> {
    let s = path.to_str()?;
    let rest = s.strip_prefix(store_dir)?.strip_prefix('/')?;
    let base = rest.split('/').next()?;
    if base.is_empty() {
        return None;
    }
    Some(StorePath::parse_in(store_dir, &format!("{store_dir}/{base}")))
}

/// Resolve a filesystem path or symlink to its owning store path in `store_dir`.
///
/// Mirrors Nix's `Store::followLinksToStorePath`:
/// - If the path is already inside `store_dir` (even if it does not exist on
///   disk or is itself a symlink), return its top-level store path immediately.
/// - Otherwise follow symlinks (up to 64 hops) until the path enters
///   `store_dir`, resolving parent symlinks when the leaf itself is not a
///   symlink.
pub fn follow_links_to_store_path(store_dir: &str, input: &Path) -> Result<StorePath, String> {
    let abs = if input.is_absolute() {
        lexical_normalize(input)
    } else {
        let cwd = std::env::current_dir().map_err(|e| e.to_string())?;
        lexical_normalize(&cwd.join(input))
    };

    let mut cur = abs;
    const MAX_HOPS: usize = 64;
    for _ in 0..MAX_HOPS {
        if let Some(res) = extract_store_path(store_dir, &cur) {
            return res.map_err(|e| format!("invalid store path '{}': {e}", cur.display()));
        }

        match fs::symlink_metadata(&cur) {
            Ok(meta) if meta.file_type().is_symlink() => {
                let target = fs::read_link(&cur)
                    .map_err(|e| format!("cannot read symlink '{}': {e}", cur.display()))?;
                cur = if target.is_absolute() {
                    lexical_normalize(&target)
                } else {
                    let parent = cur.parent().unwrap_or_else(|| Path::new("/"));
                    lexical_normalize(&parent.join(target))
                };
            }
            Ok(_) => {
                // Not a symlink itself; resolve symlinks in its parent directory.
                let Some(parent) = cur.parent() else {
                    return Err(format!(
                        "path '{}' is not in the Nix store",
                        input.display()
                    ));
                };
                let Some(file_name) = cur.file_name() else {
                    return Err(format!(
                        "path '{}' is not in the Nix store",
                        input.display()
                    ));
                };
                let resolved_parent = fs::canonicalize(parent).map_err(|e| {
                    format!("cannot resolve parent of '{}': {e}", cur.display())
                })?;
                let candidate = resolved_parent.join(file_name);
                if let Some(res) = extract_store_path(store_dir, &candidate) {
                    return res.map_err(|e| {
                        format!("invalid store path '{}': {e}", candidate.display())
                    });
                }
                return Err(format!(
                    "path '{}' is not in the Nix store",
                    input.display()
                ));
            }
            Err(e) => {
                return Err(format!(
                    "path '{}' is not in the Nix store ({e})",
                    input.display()
                ));
            }
        }
    }

    Err(format!(
        "too many levels of symbolic links while resolving '{}'",
        input.display()
    ))
}

/// Topologically sort store paths with dependencies before dependents.
///
/// Matches upstream Nix's `Store::topoSortPaths`: iterates roots in ascending
/// `StorePath` order, performs post-order DFS over sorted `references`
/// restricted to `infos`, skips self-references, and uses an explicit stack so
/// deep dependency chains cannot overflow the OS stack.
pub fn topo_sort_paths(infos: &BTreeMap<StorePath, ValidPathInfo>) -> Vec<StorePath> {
    let paths: Vec<&StorePath> = infos.keys().collect();
    let idx_by_path: HashMap<&StorePath, usize> =
        paths.iter().enumerate().map(|(i, &p)| (p, i)).collect();

    let n = paths.len();
    // 0 = unvisited, 1 = on stack (visiting), 2 = finished
    let mut state = vec![0u8; n];
    let mut order = Vec::with_capacity(n);

    // Precompute sorted neighbor index lists for fast iterative traversal.
    let adj: Vec<Vec<usize>> = paths
        .iter()
        .enumerate()
        .map(|(i, p)| {
            infos[p]
                .references
                .iter()
                .filter_map(|r| idx_by_path.get(r).copied())
                .filter(|&j| j != i)
                .collect()
        })
        .collect();

    let mut stack: Vec<(usize, usize)> = Vec::new();
    for start in 0..n {
        if state[start] != 0 {
            continue;
        }
        state[start] = 1;
        stack.push((start, 0));
        while let Some((u, next_edge)) = stack.last_mut() {
            let u = *u;
            if *next_edge < adj[u].len() {
                let v = adj[u][*next_edge];
                *next_edge += 1;
                if state[v] == 0 {
                    state[v] = 1;
                    stack.push((v, 0));
                }
            } else {
                state[u] = 2;
                order.push(paths[u].clone());
                stack.pop();
            }
        }
    }

    order
}

/// Compute the total closure NAR size for every path in `targets` using the
/// preloaded closure `graph`.
///
/// Each unique store path reachable from a target (including itself) is counted
/// once, handling DAG diamonds, self-references, and mutual references cleanly
/// without per-target heap allocations.
pub fn compute_closure_sizes(
    targets: &[StorePath],
    graph: &BTreeMap<StorePath, ValidPathInfo>,
) -> BTreeMap<StorePath, u64> {
    let paths: Vec<&StorePath> = graph.keys().collect();
    let idx_by_path: HashMap<&StorePath, usize> =
        paths.iter().enumerate().map(|(i, &p)| (p, i)).collect();
    let sizes: Vec<u64> = paths.iter().map(|p| graph[p].nar_size).collect();
    let adj: Vec<Vec<usize>> = paths
        .iter()
        .enumerate()
        .map(|(i, p)| {
            graph[p]
                .references
                .iter()
                .filter_map(|r| idx_by_path.get(r).copied())
                .filter(|&j| j != i)
                .collect()
        })
        .collect();

    let mut seen = vec![0u32; paths.len()];
    let mut stamp: u32 = 0;
    let mut stack: Vec<usize> = Vec::new();
    let mut result = BTreeMap::new();

    for target in targets {
        let Some(&root) = idx_by_path.get(target) else {
            continue;
        };
        if result.contains_key(target) {
            continue;
        }
        stamp = stamp.wrapping_add(1);
        if stamp == 0 {
            seen.fill(0);
            stamp = 1;
        }
        seen[root] = stamp;
        stack.clear();
        stack.push(root);
        let mut total: u64 = 0;
        while let Some(u) = stack.pop() {
            total = total.saturating_add(sizes[u]);
            for &v in &adj[u] {
                if seen[v] != stamp {
                    seen[v] = stamp;
                    stack.push(v);
                }
            }
        }
        result.insert(target.clone(), total);
    }

    result
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sp(hash_char: char, name: &str) -> StorePath {
        let hash: String = std::iter::repeat(hash_char).take(32).collect();
        StorePath::parse(&format!("/nix/store/{hash}-{name}")).unwrap()
    }

    fn dummy_info(path: StorePath, nar_size: u64, refs: &[StorePath]) -> ValidPathInfo {
        ValidPathInfo {
            path,
            nar_hash: StoreHash::parse(
                "sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            )
            .unwrap(),
            nar_size,
            registration_time: 1_700_000_000,
            deriver: None,
            references: refs.iter().cloned().collect(),
            ultimate: false,
            signatures: BTreeSet::new(),
            ca: None,
            provenance: None,
            has_provenance_field: false,
        }
    }

    #[test]
    fn parses_store_hashes_and_converts_to_sri() {
        let h = StoreHash::parse(
            "sha256:22d2d6bf720bb8445fcbf4be6e0dbe82e01f1d7c6075685d9ef686cc58148083",
        )
        .unwrap();
        assert_eq!(
            h.to_sri(),
            "sha256-ItLWv3ILuERfy/S+bg2+guAfHXxgdWhdnvaGzFgUgIM="
        );
        assert_eq!(
            StoreHash::parse("sha256-ItLWv3ILuERfy/S+bg2+guAfHXxgdWhdnvaGzFgUgIM=").unwrap(),
            h
        );
        assert_eq!(
            StoreHash::parse(
                "sha256:10w02iccr1pnkrfnhxb0ghfizq42pq6nxgplrdgl9f0bfazxdli2"
            )
            .unwrap(),
            h
        );
    }

    #[test]
    fn parses_content_addresses_for_all_methods() {
        let nar = ContentAddress::parse(
            "fixed:r:sha256:10w02iccr1pnkrfnhxb0ghfizq42pq6nxgplrdgl9f0bfazxdli2",
        )
        .unwrap();
        assert_eq!(nar.method(), "nar");
        assert_eq!(
            nar.hash().to_sri(),
            "sha256-ItLWv3ILuERfy/S+bg2+guAfHXxgdWhdnvaGzFgUgIM="
        );

        let text = ContentAddress::parse(
            "text:sha256:0fnylg44m25kdd1fyad9y5xk4czxc4gwv551si2758l5sh8xp30k",
        )
        .unwrap();
        assert_eq!(text.method(), "text");
        assert_eq!(
            text.hash().to_sri(),
            "sha256-E4zbEdSFonJE1KGUzR9h/TMye/GpKe9Ca7OISsij3jo="
        );

        let flat = ContentAddress::parse(
            "fixed:sha256:0lpw7qm4hbv35hggckg1bgvlhjbr93nyflnb5m9zgihkgwips2vf",
        )
        .unwrap();
        assert_eq!(flat.method(), "flat");
        assert_eq!(
            flat.hash().to_sri(),
            "sha256-bgt9I38TxvdTLctS5+1IeUlI91vhTfYeLGMvSCo+/FI="
        );
    }

    #[test]
    fn topo_sort_and_closure_sizes_handle_diamonds_and_self_refs() {
        let a = sp('0', "root");
        let b = sp('1', "left");
        let c = sp('2', "right");
        let d = sp('3', "shared");

        let mut graph = BTreeMap::new();
        graph.insert(a.clone(), dummy_info(a.clone(), 10, &[a.clone(), b.clone(), c.clone()]));
        graph.insert(b.clone(), dummy_info(b.clone(), 20, &[d.clone()]));
        graph.insert(c.clone(), dummy_info(c.clone(), 30, &[d.clone()]));
        graph.insert(d.clone(), dummy_info(d.clone(), 100, &[d.clone()]));

        // Sorted roots start at `a` ('0'), visit `b` -> `d`, then `c`, then `a`.
        assert_eq!(topo_sort_paths(&graph), vec![d.clone(), b.clone(), c.clone(), a.clone()]);

        let sizes = compute_closure_sizes(&[a.clone(), b.clone(), c.clone(), d.clone()], &graph);
        assert_eq!(sizes[&d], 100);
        assert_eq!(sizes[&b], 120);
        assert_eq!(sizes[&c], 130);
        assert_eq!(sizes[&a], 160); // `d` counted once despite diamond!
    }
}

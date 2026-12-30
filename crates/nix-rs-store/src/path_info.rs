//! Store path metadata types, zero-alloc content-address parsing, symlink
//! resolution, and graph algorithms (topological sort and closure size
//! computation backed by CSR [`crate::StoreGraph`]).

use crate::graph::{PathId, StoreGraph};
use crate::util::lexical_normalize;
use nix_rs_core::derivation::ContentIngestionMethod;
use nix_rs_core::{Hash, StorePath, StorePathError};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs;
use std::path::Path;

/// Zero-allocation, `Copy` content-address assertion stored in `ValidPaths.ca`.
///
/// Stores the 1-byte [`ContentIngestionMethod`] alongside the inline
/// [`nix_rs_core::Hash`] and formats on demand in canonical Nix syntax
/// (`text:<algo>:<nix32>`, `fixed:r:<algo>:<nix32>`, `fixed:git:<algo>:<nix32>`,
/// or `fixed:<algo>:<nix32>`).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub struct ContentAddress {
    method: ContentIngestionMethod,
    hash: Hash,
}

impl ContentAddress {
    /// Construct a `ContentAddress` from its ingestion method and hash.
    #[inline]
    pub const fn new(method: ContentIngestionMethod, hash: Hash) -> Self {
        Self { method, hash }
    }

    /// Parse a Nix `ca` column value such as:
    /// - `text:sha256:<nix32>`
    /// - `fixed:r:sha256:<nix32>`
    /// - `fixed:git:sha256:<nix32>`
    /// - `fixed:sha256:<nix32>`
    pub fn parse(raw: &str) -> Result<Self, String> {
        let (method, hash_str) = if let Some(rest) = raw.strip_prefix("text:") {
            (ContentIngestionMethod::Text, rest)
        } else if let Some(rest) = raw.strip_prefix("fixed:r:") {
            (ContentIngestionMethod::Nar, rest)
        } else if let Some(rest) = raw.strip_prefix("fixed:git:") {
            (ContentIngestionMethod::Git, rest)
        } else if let Some(rest) = raw.strip_prefix("fixed:") {
            (ContentIngestionMethod::Flat, rest)
        } else {
            return Err(format!("unrecognized content-address prefix in '{raw}'"));
        };
        let hash = Hash::parse_nix(None, hash_str)?;
        Ok(Self { method, hash })
    }

    /// Structured method name for JSON v2/v3 (`flat`, `nar`, `text`, `git`).
    #[inline]
    pub const fn method(&self) -> &'static str {
        self.method.as_str()
    }

    /// Structured ingestion method enum.
    #[inline]
    pub const fn ingestion_method(&self) -> ContentIngestionMethod {
        self.method
    }

    /// Digest value.
    #[inline]
    pub const fn hash(&self) -> &Hash {
        &self.hash
    }

    /// Canonical Nix prefix (`text:`, `fixed:r:`, `fixed:git:`, or `fixed:`).
    #[inline]
    pub const fn prefix(&self) -> &'static str {
        match self.method {
            ContentIngestionMethod::Text => "text:",
            ContentIngestionMethod::Nar => "fixed:r:",
            ContentIngestionMethod::Git => "fixed:git:",
            ContentIngestionMethod::Flat => "fixed:",
        }
    }

    /// Render the canonical database / JSON v1 / `.narinfo` `CA` string
    /// (e.g. `fixed:r:sha256:<nix32>`).
    pub fn to_nix_string(&self) -> String {
        self.to_string()
    }
}

impl fmt::Display for ContentAddress {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{}{}:{}",
            self.prefix(),
            self.hash.algorithm(),
            self.hash.to_base32()
        )
    }
}

/// Complete metadata for one valid store object from `ValidPaths` and `Refs`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ValidPathInfo {
    pub path: StorePath,
    pub nar_hash: Hash,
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

impl From<&crate::NarInfo> for ValidPathInfo {
    fn from(ni: &crate::NarInfo) -> Self {
        let mut signatures = BTreeSet::new();
        if !ni.signature.is_empty() {
            signatures.insert(ni.signature.clone());
        }
        ValidPathInfo {
            path: ni.path.clone(),
            nar_hash: ni.nar_hash,
            nar_size: ni.nar_size,
            registration_time: 0,
            deriver: ni.deriver.clone(),
            references: ni.references.clone(),
            ultimate: false,
            signatures,
            ca: ni.ca,
            provenance: None,
            has_provenance_field: false,
        }
    }
}

impl ValidPathInfo {
    /// Metadata for a locally verified build or source before registration.
    pub fn local(path: StorePath, nar_hash: Hash, nar_size: u64) -> Self {
        Self {
            path,
            nar_hash,
            nar_size,
            registration_time: 0,
            deriver: None,
            references: BTreeSet::new(),
            ultimate: true,
            signatures: BTreeSet::new(),
            ca: None,
            provenance: None,
            has_provenance_field: false,
        }
    }

    /// Split a `<keyName>:<base64Sig>` signature entry.
    pub fn split_signature(sig: &str) -> Option<(&str, &str)> {
        sig.split_once(':')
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
    use crate::limits::MAX_HOPS;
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

    if let Some(res) = extract_store_path(store_dir, &cur) {
        return res.map_err(|e| format!("invalid store path '{}': {e}", cur.display()));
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
#[must_use]
pub fn topo_sort_paths(infos: &BTreeMap<StorePath, ValidPathInfo>) -> Vec<StorePath> {
    let graph = StoreGraph::from_valid_path_infos(infos);
    graph
        .topo_sort()
        .into_iter()
        .map(|id| graph.path(id).clone())
        .collect()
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
    let csr = StoreGraph::from_valid_path_infos(graph);
    let mut target_ids: Vec<PathId> = Vec::with_capacity(targets.len());
    let mut seen_targets = vec![false; csr.len()];
    for target in targets {
        if let Some(pid) = csr.find(target) {
            if !seen_targets[pid.index()] {
                seen_targets[pid.index()] = true;
                target_ids.push(pid);
            }
        }
    }
    csr.closure_sizes(&target_ids)
        .into_iter()
        .map(|(pid, sz)| (csr.path(pid).clone(), sz))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sp(hash_char: char, name: &str) -> StorePath {
        let hash: String = std::iter::repeat_n(hash_char, 32).collect();
        StorePath::parse(&format!("/nix/store/{hash}-{name}")).unwrap()
    }

    fn dummy_info(path: StorePath, nar_size: u64, refs: &[StorePath]) -> ValidPathInfo {
        ValidPathInfo {
            path,
            nar_hash: Hash::parse_nix(
                None,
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
    fn parses_content_addresses_zero_alloc_for_all_methods() {
        let nar = ContentAddress::parse(
            "fixed:r:sha256:10w02iccr1pnkrfnhxb0ghfizq42pq6nxgplrdgl9f0bfazxdli2",
        )
        .unwrap();
        assert_eq!(nar.method(), "nar");
        assert_eq!(
            nar.hash().to_sri(),
            "sha256-ItLWv3ILuERfy/S+bg2+guAfHXxgdWhdnvaGzFgUgIM="
        );
        assert_eq!(
            nar.to_nix_string(),
            "fixed:r:sha256:10w02iccr1pnkrfnhxb0ghfizq42pq6nxgplrdgl9f0bfazxdli2"
        );
        // Copy check: ContentAddress is zero-alloc Copy.
        let nar_copy = nar;
        assert_eq!(nar, nar_copy);

        let text = ContentAddress::parse(
            "text:sha256:0fnylg44m25kdd1fyad9y5xk4czxc4gwv551si2758l5sh8xp30k",
        )
        .unwrap();
        assert_eq!(text.method(), "text");
        assert_eq!(
            text.hash().to_sri(),
            "sha256-E4zbEdSFonJE1KGUzR9h/TMye/GpKe9Ca7OISsij3jo="
        );
        assert_eq!(
            text.to_nix_string(),
            "text:sha256:0fnylg44m25kdd1fyad9y5xk4czxc4gwv551si2758l5sh8xp30k"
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
        assert_eq!(
            flat.to_nix_string(),
            "fixed:sha256:0lpw7qm4hbv35hggckg1bgvlhjbr93nyflnb5m9zgihkgwips2vf"
        );
    }

    #[test]
    fn topo_sort_and_closure_sizes_handle_diamonds_and_self_refs() {
        let a = sp('0', "root");
        let b = sp('1', "left");
        let c = sp('2', "right");
        let d = sp('3', "shared");

        let mut graph = BTreeMap::new();
        graph.insert(
            a.clone(),
            dummy_info(a.clone(), 10, &[a.clone(), b.clone(), c.clone()]),
        );
        graph.insert(
            b.clone(),
            dummy_info(b.clone(), 20, std::slice::from_ref(&d)),
        );
        graph.insert(
            c.clone(),
            dummy_info(c.clone(), 30, std::slice::from_ref(&d)),
        );
        graph.insert(
            d.clone(),
            dummy_info(d.clone(), 100, std::slice::from_ref(&d)),
        );

        // Sorted roots start at `a` ('0'), visit `b` -> `d`, then `c`, then `a`.
        assert_eq!(
            topo_sort_paths(&graph),
            vec![d.clone(), b.clone(), c.clone(), a.clone()]
        );

        let sizes = compute_closure_sizes(&[a.clone(), b.clone(), c.clone(), d.clone()], &graph);
        assert_eq!(sizes[&d], 100);
        assert_eq!(sizes[&b], 120);
        assert_eq!(sizes[&c], 130);
        assert_eq!(sizes[&a], 160); // `d` counted once despite diamond!
    }
}

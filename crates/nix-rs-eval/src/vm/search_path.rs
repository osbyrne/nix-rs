//! `NIX_PATH`, `-I` search path parsing, flake registry resolution, and
//! `<searchPath>` / `builtins.findFile` lookup.

use super::context::clean_path;
use rustc_hash::FxHashMap;
use std::path::{Path, PathBuf};
use std::{fs, sync::OnceLock};

/// Virtual path for Nix's built-in `<nix/fetchurl.nix>` corepkg.
pub(super) const COREPKGS_FETCHURL_PATH: &str = "/__corepkgs__/fetchurl.nix";

/// Upstream Nix's built-in `<nix/fetchurl.nix>` implementation (available even
/// in pure flake evaluation mode).
const COREPKGS_FETCHURL_SRC: &str = r#"{
  system ? "", # obsolete
  url,
  hash ? "", # an SRI hash

  # Legacy hash specification
  md5 ? "",
  sha1 ? "",
  sha256 ? "",
  sha512 ? "",
  outputHash ?
    if hash != "" then
      hash
    else if sha512 != "" then
      sha512
    else if sha1 != "" then
      sha1
    else if md5 != "" then
      md5
    else
      sha256,
  outputHashAlgo ?
    if hash != "" then
      ""
    else if sha512 != "" then
      "sha512"
    else if sha1 != "" then
      "sha1"
    else if md5 != "" then
      "md5"
    else
      "sha256",

  executable ? false,
  unpack ? false,
  name ? baseNameOf (toString url),
  impure ? false
}:

derivation (
  {
    builder = "builtin:fetchurl";

    # New-style output content requirements.
    outputHashMode = if unpack || executable then "recursive" else "flat";

    inherit
      name
      url
      executable
      unpack
      ;

    system = "builtin";

    # No need to double the amount of network traffic
    preferLocalBuild = true;

    # This attribute does nothing; it's here to avoid changing evaluation results.
    impureEnvVars = [
      "http_proxy"
      "https_proxy"
      "ftp_proxy"
      "all_proxy"
      "no_proxy"
    ];

    # To make "nix-prefetch-url" work.
    urls = [ url ];
  }
  // (if impure then { __impure = true; } else { inherit outputHashAlgo outputHash; })
)
"#;

/// Return built-in corepkg source text if `path` refers to a virtual corepkg.
pub(super) fn corepkg_source(path: &Path) -> Option<&'static str> {
    if path == Path::new(COREPKGS_FETCHURL_PATH) {
        Some(COREPKGS_FETCHURL_SRC)
    } else {
        None
    }
}

/// Resolve a `<nix/...>` built-in corepkg lookup if known.
pub(super) fn resolve_corepkg(lookup: &str) -> Option<PathBuf> {
    if lookup.trim_start_matches('/') == "nix/fetchurl.nix" {
        Some(PathBuf::from(COREPKGS_FETCHURL_PATH))
    } else {
        None
    }
}

/// One search-path entry (`prefix=path` or bare `path` with empty `prefix`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SearchPathEntry {
    pub prefix: String,
    pub path: String,
}

impl SearchPathEntry {
    /// Parse a single `-I` / `--include` argument (`prefix=path` or `path`).
    pub fn parse_include(arg: &str) -> Self {
        match arg.split_once('=') {
            Some((prefix, path)) => Self {
                prefix: prefix.to_owned(),
                path: path.to_owned(),
            },
            None => Self {
                prefix: String::new(),
                path: arg.to_owned(),
            },
        }
    }
}

/// Parse a colon-separated `NIX_PATH` environment variable into [SearchPathEntry]s,
/// preserving URI schemes such as `flake:nixpkgs`, `path:/nix/store/...`, or
/// `https://...` without splitting on the scheme's colon.
pub fn parse_nix_path(raw: &str) -> Vec<SearchPathEntry> {
    let mut entries = Vec::new();
    let bytes = raw.as_bytes();
    let mut i = 0;

    while i < bytes.len() {
        let start = i;
        // Scan optional prefix before '=' or ':'
        let mut saw_eq = false;
        while i < bytes.len() {
            match bytes[i] {
                b':' => {
                    // Check if the token immediately preceding ':' (since start or '=')
                    // is a URI scheme like `flake:`, `path:`, `http:`, `https:`, `file:`,
                    // `channel:`, `tarball:`.
                    let seg_start = if saw_eq {
                        raw[start..i].rfind('=').map_or(start, |p| start + p + 1)
                    } else {
                        start
                    };
                    let maybe_scheme = &raw[seg_start..i];
                    if is_uri_scheme(maybe_scheme) && i + 1 < bytes.len() {
                        i += 1;
                        continue;
                    }
                    break;
                }
                b'=' => {
                    saw_eq = true;
                    i += 1;
                }
                _ => i += 1,
            }
        }
        let item = &raw[start..i];
        if !item.is_empty() {
            entries.push(SearchPathEntry::parse_include(item));
        }
        if i < bytes.len() && bytes[i] == b':' {
            i += 1;
        }
    }

    entries
}

fn is_uri_scheme(s: &str) -> bool {
    matches!(
        s,
        "flake"
            | "path"
            | "file"
            | "http"
            | "https"
            | "channel"
            | "tarball"
            | "git"
            | "github"
            | "gitlab"
            | "sourcehut"
            | "git+http"
            | "git+https"
            | "git+file"
            | "git+ssh"
    )
}

/// Resolve a `flake:<id>` entry via user/system flake registries (`registry.json`)
/// when it points to a local store or filesystem path.
fn load_registry() -> FxHashMap<String, PathBuf> {
    let mut paths = FxHashMap::default();
    let mut candidates = Vec::new();
    if let Some(xdg) = std::env::var_os("XDG_CONFIG_HOME") {
        candidates.push(PathBuf::from(xdg).join("nix/registry.json"));
    } else if let Some(home) = std::env::var_os("HOME") {
        candidates.push(PathBuf::from(home).join(".config/nix/registry.json"));
    }
    candidates.push(PathBuf::from("/etc/nix/registry.json"));
    candidates.push(PathBuf::from("/etc/nix/flake-registry.json"));

    for reg_path in candidates {
        let content = match fs::read_to_string(&reg_path) {
            Ok(content) => content,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => {
                eprintln!("warning: reading registry '{}': {e}", reg_path.display());
                continue;
            }
        };
        let json = match serde_json::from_str::<serde_json::Value>(&content) {
            Ok(value) => value,
            Err(e) => {
                eprintln!("warning: parsing registry '{}': {e}", reg_path.display());
                continue;
            }
        };
        let Some(flakes) = json.get("flakes").and_then(|v| v.as_array()) else {
            continue;
        };
        if paths.len() + flakes.len() > crate::limits::MAX_WORK {
            eprintln!(
                "warning: too many entries in registry '{}'",
                reg_path.display()
            );
            continue;
        }
        for entry in flakes {
            let from_id = entry
                .get("from")
                .and_then(|f| f.get("id"))
                .and_then(|v| v.as_str());
            let Some(id) = from_id else { continue };
            if let Some(to) = entry.get("to") {
                if to.get("type").and_then(|v| v.as_str()) == Some("path") {
                    if let Some(p) = to.get("path").and_then(|v| v.as_str()) {
                        paths
                            .entry(id.to_owned())
                            .or_insert_with(|| PathBuf::from(p));
                    }
                }
            }
        }
    }
    paths
}

/// Resolve one search-path entry's base path string to a local directory/file path.
pub(super) fn resolve_entry_base(
    registry: &OnceLock<FxHashMap<String, PathBuf>>,
    raw_path: &str,
    base_dir: &Path,
) -> Option<PathBuf> {
    if let Some(rest) = raw_path.strip_prefix("flake:") {
        let (flake_id, subpath) = match rest.split_once('/') {
            Some((id, sub)) => (id, Some(sub)),
            None => (rest, None),
        };
        let mut p = registry.get_or_init(load_registry).get(flake_id)?.clone();
        if let Some(sub) = subpath {
            p = p.join(sub);
        }
        return Some(clean_path(&p));
    }
    if let Some(rest) = raw_path.strip_prefix("path:") {
        let bare = rest.split_once('?').map_or(rest, |(p, _)| p);
        let p = Path::new(bare);
        let full = if p.is_absolute() {
            p.to_path_buf()
        } else {
            base_dir.join(p)
        };
        return Some(clean_path(&full));
    }
    if let Some(rest) = raw_path.strip_prefix("file://") {
        let bare = rest.split_once('?').map_or(rest, |(p, _)| p);
        return Some(clean_path(Path::new(bare)));
    }
    let p = Path::new(raw_path);
    let full = if p.is_absolute() {
        p.to_path_buf()
    } else {
        base_dir.join(p)
    };
    Some(clean_path(&full))
}

/// Find `lookup` in `entries`, matching Nix's `<searchPath>` and `builtins.findFile`.
pub(super) fn find_file(
    registry: &OnceLock<FxHashMap<String, PathBuf>>,
    entries: &[SearchPathEntry],
    base_dir: &Path,
    lookup: &str,
) -> Result<PathBuf, String> {
    if let Some(corepkg) = resolve_corepkg(lookup) {
        return Ok(corepkg);
    }
    let lookup_clean = lookup.trim_start_matches('/');
    for entry in entries {
        let suffix: Option<&str> = if entry.prefix.is_empty() {
            Some(lookup_clean)
        } else if lookup_clean == entry.prefix {
            Some("")
        } else if let Some(rest) = lookup_clean.strip_prefix(&entry.prefix) {
            rest.strip_prefix('/')
        } else {
            None
        };

        let Some(rel) = suffix else {
            continue;
        };
        let Some(base) = resolve_entry_base(registry, &entry.path, base_dir) else {
            continue;
        };
        let candidate = if rel.is_empty() {
            base
        } else {
            clean_path(&base.join(rel))
        };
        if fs::symlink_metadata(&candidate).is_ok() {
            return Ok(candidate);
        }
    }
    Err(format!(
        "file '{lookup}' was not found in the Nix search path (add it using $NIX_PATH or -I)"
    ))
}

/// Host Nix system triple (e.g. `x86_64-linux`, `aarch64-darwin`).
pub fn host_system() -> &'static str {
    match (std::env::consts::ARCH, std::env::consts::OS) {
        ("x86_64", "linux") => "x86_64-linux",
        ("aarch64", "linux") => "aarch64-linux",
        ("x86_64", "macos") => "x86_64-darwin",
        ("aarch64", "macos") => "aarch64-darwin",
        ("x86_64", "freebsd") => "x86_64-freebsd",
        ("riscv64", "linux") => "riscv64-linux",
        ("arm", "linux") => "armv7l-linux",
        _ => "x86_64-linux",
    }
}

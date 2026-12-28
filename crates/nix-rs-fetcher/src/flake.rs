//! Flake sources. Reuse an existing fixed-output store tree or publish a
//! verified checkout in a private cache without registering it in the store.
use crate::{lock::LockFile, nar_hash, LazyTree, SourceFilter};
use nix_rs_core::{
    make_fixed_output_path, FileIngestionMethod, Hash, StorePath, DEFAULT_STORE_DIR,
};
use serde_json::{json, Value};
use std::io::{self, Error};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::OnceLock;
use std::{env, fs};

pub struct Source {
    pub root: PathBuf,
    pub dir: String,
    pub tree: LazyTree,
    pub metadata: Value,
    git: bool,
    digest: OnceLock<Hash>,
}

impl Source {
    pub fn local(root: PathBuf, dir: String, git: bool, metadata: Value) -> io::Result<Self> {
        let root = root.canonicalize()?;
        let tree = LazyTree::new(&root)?;
        tree.subpath(&dir)?;
        Ok(Self {
            root,
            dir,
            tree,
            metadata,
            git,
            digest: OnceLock::new(),
        })
    }

    pub fn lock(&self) -> Result<Option<Value>, String> {
        let bytes = match self.tree.read_file(Path::new(&self.dir).join("flake.lock")) {
            Ok(b) => b,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(format!("flake.lock: {e}")),
        };
        let lock = LockFile::parse(
            serde_json::from_slice(&bytes).map_err(|e| format!("flake.lock: {e}"))?,
        )?;
        let mut nodes = lock.nodes().clone();
        for (id, node) in &mut nodes {
            node["inputs"] = json!(lock.inputs(id).unwrap());
            if let Some(parent) = node["parent"].as_array() {
                let path: Vec<_> = parent.iter().map(|p| p.as_str().unwrap()).collect();
                node["parent"] = json!(lock.resolve(&path).unwrap());
            }
        }
        Ok(Some(json!({"root":lock.root(), "nodes":nodes})))
    }

    pub fn hash(&self) -> io::Result<Hash> {
        if let Some(hash) = self.digest.get() {
            return Ok(*hash);
        }
        let hash = if self.git {
            nar_hash(&self.root, SourceFilter::Git)?
        } else {
            self.tree.nar_hash()?
        };
        Ok(*self.digest.get_or_init(|| hash))
    }

    fn verify(&self, attrs: &Value) -> io::Result<()> {
        if let Some(expected) = attrs["narHash"].as_str() {
            let actual = self.hash()?.to_sri();
            if actual != expected {
                return Err(Error::other(format!(
                    "flake input narHash mismatch: expected {expected}, got {actual}"
                )));
            }
        }
        Ok(())
    }
}

pub fn store_path(hash: &Hash) -> io::Result<StorePath> {
    make_fixed_output_path(
        DEFAULT_STORE_DIR,
        "source",
        FileIngestionMethod::Recursive,
        hash,
    )
    .map_err(Error::other)
}

fn required<'a>(attrs: &'a Value, key: &str) -> io::Result<&'a str> {
    attrs[key]
        .as_str()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| Error::other(format!("missing input '{key}'")))
}

fn revision(s: &str) -> bool {
    matches!(s.len(), 40 | 64) && s.bytes().all(|b| b.is_ascii_hexdigit())
}

pub fn parse_url(url: &str) -> io::Result<Value> {
    let (base, query) = url.split_once('?').unwrap_or((url, ""));
    let mut attrs = if let Some(rest) = base.strip_prefix("github:") {
        let mut parts = rest.splitn(3, '/');
        let mut attrs = json!({"type":"github","owner":parts.next(),"repo":parts.next()});
        if let Some(reference) = parts.next() {
            attrs[if revision(reference) { "rev" } else { "ref" }] = json!(reference);
        }
        attrs
    } else if let Some(path) = base
        .strip_prefix("path:")
        .or_else(|| base.starts_with(['/', '.']).then_some(base))
    {
        json!({"type":"path","path":path})
    } else if base.starts_with("git+") || base.starts_with("git:") {
        let url = base
            .strip_prefix("git+")
            .or_else(|| base.strip_prefix("git:").filter(|p| !p.starts_with("//")))
            .unwrap_or(base);
        json!({"type":"git","url":url})
    } else {
        return Err(Error::other(format!("unsupported flake URL '{url}'")));
    };
    for part in query.split('&').filter(|s| !s.is_empty()) {
        let (key, value) = part
            .split_once('=')
            .ok_or_else(|| Error::other("invalid flake query"))?;
        match key {
            "dir" | "rev" | "ref" | "narHash" => attrs[key] = json!(value),
            _ => {
                return Err(Error::other(format!(
                    "unsupported flake query option '{key}'"
                )))
            }
        }
    }
    Ok(attrs)
}

fn cache_dir() -> io::Result<PathBuf> {
    env::var_os("XDG_CACHE_HOME")
        .map(PathBuf::from)
        .or_else(|| env::var_os("HOME").map(|h| PathBuf::from(h).join(".cache")))
        .map(|p| p.join("nix-rs/flake-inputs"))
        .ok_or_else(|| Error::other("no cache directory, set XDG_CACHE_HOME"))
}

fn run(cmd: &mut Command) -> io::Result<String> {
    let out = cmd.output()?;
    if !out.status.success() {
        return Err(Error::other(format!(
            "{} failed: {}",
            cmd.get_program().to_string_lossy(),
            String::from_utf8_lossy(&out.stderr).trim()
        )));
    }
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_owned())
}

fn checkout(url: &str, reference: &str, tree: &Path) -> io::Result<Value> {
    if reference.is_empty()
        || reference.starts_with('-')
        || reference.contains([':', '*', ' ', '\n'])
    {
        return Err(Error::other("invalid Git input revision or ref"));
    }
    let git = |args: &[&str]| {
        run(Command::new("git")
            .current_dir(tree)
            .env_remove("GIT_DIR")
            .env_remove("GIT_WORK_TREE")
            .env_remove("GIT_COMMON_DIR")
            .env_remove("GIT_INDEX_FILE")
            .env("GIT_TERMINAL_PROMPT", "0")
            .env("GIT_ALLOW_PROTOCOL", "file:git:https:http")
            .args([
                "-c",
                "core.hooksPath=/dev/null",
                "-c",
                "core.autocrlf=false",
            ])
            .args(args))
    };
    git(&["init", "-q"])?;
    git(&["fetch", "--depth=1", "--no-tags", "--", url, reference])?;
    git(&["checkout", "--detach", "-q", "FETCH_HEAD"])?;
    let rev = git(&["rev-parse", "HEAD"])?;
    if revision(reference) && rev != reference {
        return Err(Error::other("fetched unexpected Git revision"));
    }
    let modified = git(&["show", "-s", "--format=%ct"])?
        .parse::<u64>()
        .map_err(Error::other)?;
    fs::remove_dir_all(tree.join(".git"))?;
    Ok(json!({"rev":rev,"lastModified":modified}))
}

/// Fetch a locked descriptor or a parsed manifest URL. Hashes apply to
/// the entire tree, before selecting the optional flake subdirectory.
pub fn fetch(attrs: &Value, parent: &Path, offline: bool) -> io::Result<Source> {
    let kind = required(attrs, "type")?;
    let dir = attrs["dir"].as_str().unwrap_or_default();
    let open = |path: PathBuf, mut metadata: Value| {
        for key in ["rev", "revCount", "lastModified"] {
            if let Some(v) = attrs.get(key) {
                metadata[key] = v.clone();
            }
        }
        let source = Source::local(path, dir.to_owned(), false, metadata)?;
        source.verify(attrs)?;
        Ok::<_, io::Error>(source)
    };
    if kind == "path" {
        return open(parent.join(required(attrs, "path")?), json!({}));
    }
    let rev = attrs["rev"].as_str();
    if rev.is_some_and(|s| !revision(s)) {
        return Err(Error::other("invalid Git revision"));
    }
    let url = match kind {
        "github" => {
            let owner = required(attrs, "owner")?;
            let repo = required(attrs, "repo")?;
            for s in [owner, repo] {
                if s == "."
                    || s == ".."
                    || !s
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
                {
                    return Err(Error::other("invalid GitHub owner or repository"));
                }
            }
            format!("https://github.com/{owner}/{repo}")
        }
        "git" => required(attrs, "url")?.to_owned(),
        _ => {
            return Err(Error::other(format!(
                "unsupported flake input type '{kind}'"
            )))
        }
    };
    let hash = attrs["narHash"]
        .as_str()
        .map(|s| Hash::parse_nix(None, s).map_err(Error::other))
        .transpose()?;
    if let Some(digest) = hash {
        let path = PathBuf::from(store_path(&digest)?.as_str());
        if path.is_dir() {
            return open(path, json!({}));
        }
    }
    let cache = cache_dir()?;
    let key = hash.map(|h| h.to_hex()).unwrap_or_else(|| {
        Hash::sha256(format!("{url}\0{}", rev.unwrap_or_default()).as_bytes()).to_hex()
    });
    let dest = cache.join(key);
    let pinned = rev.is_some() || hash.is_some();
    let cached = || {
        let meta = serde_json::from_slice(&fs::read(dest.join("info.json"))?)?;
        open(dest.join("tree"), meta)
    };
    if pinned && dest.is_dir() {
        return cached();
    }
    if offline && !url.starts_with("file://") && !url.starts_with('/') {
        return Err(Error::other(format!(
            "flake input unavailable offline: {url}"
        )));
    }
    fs::create_dir_all(&cache)?;
    let temp = tempfile::tempdir_in(&cache)?;
    let tree = temp.path().join("tree");
    fs::create_dir(&tree)?;
    let metadata = if let ("github", Some(rev)) = (kind, rev) {
        let archive = temp.path().join("archive");
        let project = url.strip_prefix("https://github.com/").unwrap();
        run(Command::new("curl")
            .args([
                "-q",
                "-fsSL",
                "--proto",
                "=https",
                "--max-time",
                "180",
                "-o",
            ])
            .arg(&archive)
            .arg(format!(
                "https://codeload.github.com/{project}/tar.gz/{rev}"
            )))?;
        run(Command::new("tar")
            .current_dir(&tree)
            .args(["--no-same-owner", "--strip-components=1", "-xzf"])
            .arg(&archive))?;
        fs::remove_file(archive)?;
        json!({})
    } else {
        checkout(&url, rev.or(attrs["ref"].as_str()).unwrap_or("HEAD"), &tree)?
    };
    let source = open(tree, metadata.clone())?;
    fs::write(temp.path().join("info.json"), metadata.to_string())?;
    let dest = if pinned {
        dest
    } else {
        cache.join(source.hash()?.to_hex())
    };
    match fs::rename(temp.path(), &dest) {
        Ok(()) => Ok(Source {
            root: dest.join("tree"),
            tree: LazyTree::new(dest.join("tree"))?,
            ..source
        }),
        Err(_) if dest.is_dir() => open(dest.join("tree"), metadata),
        Err(e) => Err(e),
    }
}

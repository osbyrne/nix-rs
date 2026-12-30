//! Flake sources. Reuse an existing fixed-output store tree or publish a
//! verified checkout in a private cache without registering it in the store.
use crate::{lock::LockFile, nar_hash, LazyTree, SourceFilter};
use nix_rs_core::{
    hash::HashAlgorithm, make_fixed_output_path, FileIngestionMethod, Hash, StorePath,
    DEFAULT_STORE_DIR,
};
use serde_json::{json, Value};
use std::ffi::OsStr;
use std::fmt::Write as _;
use std::io::{self, Error};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path, PathBuf};
use std::process::Command;
use std::sync::OnceLock;
use std::{env, fs};

pub struct Source {
    pub root: PathBuf,
    pub dir: String,
    pub tree: LazyTree,
    pub metadata: Value,
    git: bool,
    // A fetched remote tree can reference its own subdirectories, but
    // must not turn a relative input into access to arbitrary host files.
    boundary: Option<PathBuf>,
    digest: OnceLock<Hash>,
}

impl Source {
    pub fn local(root: PathBuf, dir: String, git: bool, metadata: Value) -> io::Result<Self> {
        let mut metadata = metadata;
        if !metadata.is_object() {
            return Err(Error::other("invalid flake source metadata"));
        }
        if git {
            metadata["submodules"] = json!(false);
        }
        if let Some(t) = metadata["lastModified"].as_u64() {
            metadata["lastModifiedDate"] = json!(modified_date(t)?);
        }
        let root = root.canonicalize()?;
        let tree = LazyTree::new(&root)?;
        tree.subpath(&dir)?;
        Ok(Self {
            root,
            dir,
            tree,
            metadata,
            git,
            boundary: None,
            digest: OnceLock::new(),
        })
    }

    pub fn fetch_input(&self, attrs: &Value, offline: bool) -> io::Result<Self> {
        let parent = self.root.join(&self.dir);
        if let Some(boundary) = &self.boundary {
            if attrs["type"] == "path" {
                let path = parent.join(required(attrs, "path")?).canonicalize()?;
                if !path.starts_with(boundary) {
                    return Err(Error::other("relative input escapes fetched source"));
                }
                let mut child = fetch(attrs, &parent, offline)?;
                child.boundary = Some(boundary.clone());
                return Ok(child);
            }
            if attrs["type"] == "git"
                && attrs["url"]
                    .as_str()
                    .is_some_and(|s| s.starts_with("file:") || s.starts_with('/'))
            {
                return Err(Error::other("remote flake cannot use a local Git input"));
            }
        }
        fetch(attrs, &parent, offline)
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
        let mut nodes = serde_json::Map::new();
        for id in lock.node_ids() {
            let mut node = lock.node_value(id).clone();
            node.insert("inputs".into(), json!(lock.input_names(id)));
            if let Some(parent) = node.get("parent").and_then(Value::as_array) {
                let path: Vec<_> = parent
                    .iter()
                    .map(|p| p.as_str().ok_or("invalid lock parent"))
                    .collect::<Result<_, _>>()?;
                node.insert(
                    "parent".into(),
                    json!(lock.resolve(&path).ok_or("unresolved lock parent")?),
                );
            }
            nodes.insert(lock.node_name(id).to_owned(), Value::Object(node));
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

    pub fn is_git(&self) -> bool {
        self.git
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

// Nix formats Unix timestamps as UTC YYYYMMDDhhmmss. Use the Gregorian
// 400-year cycle with March as month zero so leap days end the year.
fn modified_date(timestamp: u64) -> io::Result<String> {
    if timestamp > 253402300799 {
        return Err(Error::other("flake lastModified outside calendar range"));
    }
    let days = timestamp / 86400 + 719468;
    let era = days / 146097;
    let day = days % 146097;
    let year = (day - day / 1460 + day / 36524 - day / 146096) / 365;
    let ordinal = day - (365 * year + year / 4 - year / 100);
    let march_month = (5 * ordinal + 2) / 153;
    let d = ordinal - (153 * march_month + 2) / 5 + 1;
    let m = (march_month + 2) % 12 + 1;
    let y = year + era * 400 + u64::from(m <= 2);
    Ok(format!(
        "{y:04}{m:02}{d:02}{:02}{:02}{:02}",
        timestamp / 3600 % 24,
        timestamp / 60 % 60,
        timestamp % 60
    ))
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

fn valid_github_name(s: &str) -> bool {
    !s.is_empty()
        && s != "."
        && s != ".."
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
}

fn valid_ref(reference: &str) -> bool {
    !reference.is_empty()
        && reference != "@"
        && !reference.starts_with(['/', '-'])
        && !reference.ends_with(['/', '.'])
        && !reference.ends_with(".lock")
        && !reference.contains("..")
        && !reference.contains("//")
        && !reference.contains("@{")
        && !reference.bytes().any(|b| {
            b < 0x20
                || b == 0x7f
                || matches!(b, b' ' | b'~' | b'^' | b':' | b'?' | b'*' | b'[' | b'\\')
        })
        && reference.split('/').all(|part| {
            !part.is_empty() && !part.starts_with('.') && !part.ends_with(".lock")
        })
}

fn validate_reference(reference: &str) -> io::Result<()> {
    if revision(reference) || valid_ref(reference) {
        Ok(())
    } else {
        Err(Error::other("invalid Git input revision or ref"))
    }
}

fn decode_query(raw: &str) -> io::Result<String> {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%' {
            if index + 2 >= bytes.len() {
                return Err(Error::other("invalid URL percent escape"));
            }
            let digit = |c: u8| -> io::Result<u8> {
                match c {
                    b'0'..=b'9' => Ok(c - b'0'),
                    b'a'..=b'f' => Ok(c - b'a' + 10),
                    b'A'..=b'F' => Ok(c - b'A' + 10),
                    _ => Err(Error::other("invalid URL percent escape")),
                }
            };
            let high = digit(bytes[index + 1])?;
            let low = digit(bytes[index + 2])?;
            out.push(high * 16 + low);
            index += 3;
        } else {
            out.push(bytes[index]);
            index += 1;
        }
    }
    String::from_utf8(out).map_err(|_| Error::other("invalid UTF-8 in flake URL query"))
}

pub fn parse_url(url: &str) -> io::Result<Value> {
    let (base, query) = url.split_once('?').unwrap_or((url, ""));
    let mut attrs = if let Some(rest) = base.strip_prefix("github:") {
        let mut parts = rest.splitn(3, '/');
        let owner = parts
            .next()
            .filter(|s| valid_github_name(s))
            .ok_or_else(|| Error::other("invalid GitHub owner or repository"))?;
        let repo = parts
            .next()
            .filter(|s| valid_github_name(s))
            .ok_or_else(|| Error::other("invalid GitHub owner or repository"))?;
        let mut attrs = json!({"type":"github","owner":owner,"repo":repo});
        if let Some(reference) = parts.next() {
            validate_reference(reference)?;
            if revision(reference) {
                attrs["rev"] = json!(reference.to_ascii_lowercase());
            } else {
                attrs["ref"] = json!(reference);
            }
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
        let (raw_key, raw_value) = part
            .split_once('=')
            .ok_or_else(|| Error::other("invalid flake query"))?;
        let key = decode_query(raw_key)?;
        let value = decode_query(raw_value)?;
        match key.as_str() {
            "dir" => attrs["dir"] = json!(value),
            "rev" => {
                if value.is_empty() || !revision(&value) {
                    return Err(Error::other("invalid Git revision"));
                }
                attrs["rev"] = json!(value.to_ascii_lowercase());
            }
            "ref" => {
                if !valid_ref(&value) {
                    return Err(Error::other("invalid Git ref"));
                }
                attrs["ref"] = json!(value);
            }
            "narHash" => {
                if value.is_empty() || Hash::parse_nix(None, &value).is_err() {
                    return Err(Error::other("invalid flake narHash"));
                }
                attrs["narHash"] = json!(value);
            }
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
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
        .or_else(|| {
            env::var_os("HOME")
                .filter(|value| !value.is_empty())
                .map(|h| PathBuf::from(h).join(".cache"))
        })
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
    let normalized;
    let reference = if revision(reference) {
        normalized = reference.to_ascii_lowercase();
        normalized.as_str()
    } else {
        validate_reference(reference)?;
        reference
    };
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

const MANIFEST_HEADER: &str = "nix-rs-tree-manifest-v1";

fn encode_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

fn decode_hex(text: &str) -> Option<Vec<u8>> {
    if !text.len().is_multiple_of(2) {
        return None;
    }
    let bytes = text.as_bytes();
    let digit = |b: u8| match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    };
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.as_chunks::<2>().0 {
        out.push(digit(pair[0])? * 16 + digit(pair[1])?);
    }
    Some(out)
}

fn manifest_record(root: &Path, path: &Path) -> io::Result<String> {
    let meta = fs::symlink_metadata(path)?;
    let kind = if meta.file_type().is_symlink() {
        "l"
    } else if meta.file_type().is_dir() {
        "d"
    } else if meta.file_type().is_file() {
        "f"
    } else {
        "o"
    };
    let relative = path
        .strip_prefix(root)
        .map_err(|_| Error::other("cache manifest path escaped tree"))?;
    Ok(format!(
        "{kind}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}",
        meta.dev(),
        meta.ino(),
        meta.mode(),
        meta.mtime(),
        meta.mtime_nsec(),
        meta.ctime(),
        meta.ctime_nsec(),
        meta.size(),
        encode_hex(relative.as_os_str().as_bytes())
    ))
}

fn write_verified_marker(dir: &Path, tree: &Path, digest: &Hash) -> io::Result<()> {
    let mut marker = format!("{}\n{MANIFEST_HEADER}\n", digest.to_sri());
    let mut stack = vec![tree.to_owned()];
    while let Some(path) = stack.pop() {
        marker.push_str(&manifest_record(tree, &path)?);
        marker.push('\n');
        let meta = fs::symlink_metadata(&path)?;
        if meta.file_type().is_dir() {
            for entry in fs::read_dir(&path)? {
                stack.push(entry?.path());
            }
        }
    }
    fs::write(dir.join("verified"), marker)
}

fn manifest_line_matches(root: &Path, line: &str) -> bool {
    let mut fields = line.split('\t');
    let Some(kind) = fields.next() else {
        return false;
    };
    let Some(dev) = fields.next().and_then(|v| v.parse::<u64>().ok()) else {
        return false;
    };
    let Some(ino) = fields.next().and_then(|v| v.parse::<u64>().ok()) else {
        return false;
    };
    let Some(mode) = fields.next().and_then(|v| v.parse::<u32>().ok()) else {
        return false;
    };
    let Some(mtime) = fields.next().and_then(|v| v.parse::<i64>().ok()) else {
        return false;
    };
    let Some(mtime_nsec) = fields.next().and_then(|v| v.parse::<i64>().ok()) else {
        return false;
    };
    let Some(ctime) = fields.next().and_then(|v| v.parse::<i64>().ok()) else {
        return false;
    };
    let Some(ctime_nsec) = fields.next().and_then(|v| v.parse::<i64>().ok()) else {
        return false;
    };
    let Some(size) = fields.next().and_then(|v| v.parse::<u64>().ok()) else {
        return false;
    };
    let Some(relative) = fields.next().and_then(decode_hex) else {
        return false;
    };
    if fields.next().is_some() {
        return false;
    }
    let relative = OsStr::from_bytes(&relative);
    let relative_path = Path::new(relative);
    if !relative_path.components().all(|part| matches!(part, Component::Normal(_))) {
        return false;
    }
    let path = if relative.is_empty() {
        root.to_owned()
    } else {
        root.join(relative)
    };
    let Ok(meta) = fs::symlink_metadata(path) else {
        return false;
    };
    let actual_kind = if meta.file_type().is_symlink() {
        "l"
    } else if meta.file_type().is_dir() {
        "d"
    } else if meta.file_type().is_file() {
        "f"
    } else {
        "o"
    };
    actual_kind == kind
        && meta.dev() == dev
        && meta.ino() == ino
        && meta.mode() == mode
        && meta.mtime() == mtime
        && meta.mtime_nsec() == mtime_nsec
        && meta.ctime() == ctime
        && meta.ctime_nsec() == ctime_nsec
        && meta.size() == size
}

fn read_verified_marker(dir: &Path) -> Option<Hash> {
    let path = dir.join("verified");
    let meta = fs::symlink_metadata(&path).ok()?;
    if !meta.is_file() {
        return None;
    }
    let text = fs::read_to_string(path).ok()?;
    let mut lines = text.lines();
    let hash = Hash::parse_nix(Some(HashAlgorithm::Sha256), lines.next()?.trim()).ok()?;
    if let Some(header) = lines.next() {
        if header != MANIFEST_HEADER {
            return None;
        }
        let root = dir.join("tree");
        for line in lines {
            if !manifest_line_matches(&root, line) {
                return None;
            }
        }
    }
    Some(hash)
}

fn github_last_modified(tree: &Path) -> io::Result<u64> {
    let mut fallback = None;
    for entry in fs::read_dir(tree)? {
        let entry = entry?;
        let meta = fs::symlink_metadata(entry.path())?;
        let seconds = meta
            .modified()?
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(Error::other)?
            .as_secs();
        if !meta.file_type().is_symlink() {
            return Ok(seconds);
        }
        if fallback.is_none() {
            fallback = Some(seconds);
        }
    }
    fallback.ok_or_else(|| Error::other("empty GitHub archive"))
}

/// Fetch a locked descriptor or a parsed manifest URL. Hashes apply to
/// the entire tree, before selecting the optional flake subdirectory.
pub fn fetch(attrs: &Value, parent: &Path, offline: bool) -> io::Result<Source> {
    let kind = required(attrs, "type")?;
    let dir = attrs["dir"].as_str().unwrap_or_default();
    let normalized_rev = attrs["rev"].as_str().map(|s| {
        if revision(s) {
            s.to_ascii_lowercase()
        } else {
            s.to_owned()
        }
    });
    let rev = normalized_rev.as_deref();
    if rev.is_some_and(|s| !revision(s)) {
        return Err(Error::other("invalid Git revision"));
    }
    let open = |path: PathBuf, mut metadata: Value, trusted: Option<Hash>| -> io::Result<Source> {
        if !metadata.is_object() {
            return Err(Error::other("invalid cached flake metadata"));
        }
        if kind == "git" {
            if attrs["submodules"] == true {
                return Err(Error::other("Git submodules are unsupported"));
            }
            metadata["submodules"] = json!(false);
        }
        for key in ["rev", "revCount", "lastModified"] {
            if key == "rev" {
                if let Some(rev) = rev {
                    metadata[key] = json!(rev);
                } else if let Some(v) = attrs.get(key) {
                    metadata[key] = v.clone();
                }
            } else if let Some(v) = attrs.get(key) {
                metadata[key] = v.clone();
            }
        }
        let mut source = Source::local(path, dir.to_owned(), false, metadata)?;
        if kind != "path" {
            source.boundary = Some(source.root.clone());
        }
        if let Some(digest) = trusted {
            let _ = source.digest.set(digest);
        } else {
            source.verify(attrs)?;
        }
        Ok(source)
    };
    if kind == "path" {
        return open(parent.join(required(attrs, "path")?), json!({}), None);
    }
    let url = match kind {
        "github" => {
            let owner = required(attrs, "owner")?;
            let repo = required(attrs, "repo")?;
            if !valid_github_name(owner) || !valid_github_name(repo) {
                return Err(Error::other("invalid GitHub owner or repository"));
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
    let local = url.starts_with("file://") || url.starts_with('/');
    if !local
        && !["https://", "http://", "git://"]
            .iter()
            .any(|scheme| url.starts_with(scheme))
    {
        return Err(Error::other("unsupported Git transport"));
    }
    let hash = attrs["narHash"]
        .as_str()
        .map(|s| Hash::parse_nix(None, s).map_err(Error::other))
        .transpose()?;
    if let Some(digest) = hash {
        let path = PathBuf::from(store_path(&digest)?.as_str());
        if path.is_dir() {
            return open(path, json!({}), Some(digest));
        }
    }
    let cache = cache_dir()?;
    let key = hash.map(|h| h.to_hex()).unwrap_or_else(|| {
        Hash::sha256(format!("{url}\0{}", rev.unwrap_or_default()).as_bytes()).to_hex()
    });
    let dest = cache.join(key);
    let pinned = rev.is_some() || hash.is_some();
    let trusted_marker = |dir: &Path| -> Option<Hash> {
        let marker = read_verified_marker(dir)?;
        match hash {
            Some(expected) if expected == marker => Some(expected),
            Some(_) => None,
            None => Some(marker),
        }
    };
    let open_cached = |dir: &Path| -> io::Result<Source> {
        let meta = serde_json::from_slice(&fs::read(dir.join("info.json"))?)?;
        let trusted = trusted_marker(dir);
        open(dir.join("tree"), meta, trusted)
    };
    if pinned && dest.is_dir() {
        return open_cached(&dest);
    }
    if offline && !local {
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
        let project = url
            .strip_prefix("https://github.com/")
            .ok_or_else(|| Error::other("invalid GitHub URL"))?;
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
            .args([
                "--no-same-owner",
                "--no-same-permissions",
                "--strip-components=1",
                "-xzf",
            ])
            .arg(&archive))?;
        fs::remove_file(archive)?;
        // GitHub timestamps the archive entries with the commit time.
        let modified = github_last_modified(&tree)?;
        json!({"lastModified":modified})
    } else {
        checkout(&url, rev.or(attrs["ref"].as_str()).unwrap_or("HEAD"), &tree)?
    };
    let source = open(tree.clone(), metadata.clone(), None)?;
    let digest = source.hash()?;
    fs::write(temp.path().join("info.json"), metadata.to_string())?;
    write_verified_marker(temp.path(), &tree, &digest)?;
    let dest = if pinned {
        dest
    } else {
        cache.join(digest.to_hex())
    };
    match fs::rename(temp.path(), &dest) {
        Ok(()) => {
            let root = dest.join("tree").canonicalize()?;
            let tree = LazyTree::new(&root)?;
            let mut source = source;
            source.root = root.clone();
            source.boundary = Some(root);
            source.tree = tree;
            Ok(source)
        }
        Err(_) if dest.is_dir() => open_cached(&dest),
        Err(e) => Err(e),
    }
}

#[test]
fn utc_dates() {
    assert_eq!(modified_date(0).unwrap(), "19700101000000");
    assert_eq!(modified_date(951782400).unwrap(), "20000229000000");
    assert_eq!(modified_date(253402300799).unwrap(), "99991231235959");
    assert!(modified_date(u64::MAX).is_err());
}

#[test]
fn github_last_modified_handles_dangling_and_host_symlinks() -> io::Result<()> {
    let dir = tempfile::tempdir()?;
    let external = dir.path().join("external");
    fs::write(&external, "host")?;
    {
        let file = fs::File::options().write(true).open(&external)?;
        file.set_times(
            fs::FileTimes::new()
                .set_modified(std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_000_000)),
        )?;
    }

    let linked = dir.path().join("linked");
    fs::create_dir(&linked)?;
    std::os::unix::fs::symlink(&external, linked.join("link"))?;
    let expected = fs::symlink_metadata(linked.join("link"))?
        .modified()?
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(Error::other)?
        .as_secs();
    assert_eq!(github_last_modified(&linked)?, expected);

    let dangling = dir.path().join("dangling");
    fs::create_dir(&dangling)?;
    std::os::unix::fs::symlink("missing", dangling.join("broken"))?;
    let expected = fs::symlink_metadata(dangling.join("broken"))?
        .modified()?
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(Error::other)?
        .as_secs();
    assert_eq!(github_last_modified(&dangling)?, expected);
    Ok(())
}

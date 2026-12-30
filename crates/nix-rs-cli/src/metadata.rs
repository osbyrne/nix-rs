//! Read-only metadata for local, already locked flakes.

mod git;
mod manifest;

use nix_rs_core::{
    hash::HashAlgorithm, make_fixed_output_path, nar, FileIngestionMethod, Hash, DEFAULT_STORE_DIR,
};
use nix_rs_fetcher::{lock::LockFile, nar_hash, LazyTree, SourceFilter};
use serde_json::{json, Value};
use std::env;
use std::ffi::OsString;
use std::fs;
use std::io::{self, Write};
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path, PathBuf};

#[derive(Clone, Copy, PartialEq)]
enum Trees {
    // Stock Nix 2.35 includes the NAR hash in the locked input. Determinate
    // Nix exposes the lazy-trees setting and omits that hash in either mode.
    Stock,
    Lazy,
    Eager,
}

impl Trees {
    fn configured() -> Self {
        let dir = env::var_os("NIX_CONF_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|| "/etc/nix".into());
        let conf = fs::read_to_string(dir.join("nix.conf")).unwrap_or_default();
        let extra = env::var("NIX_CONFIG").unwrap_or_default();
        conf.lines()
            .chain(extra.lines())
            .filter_map(|line| {
                let (key, value) = line.split('#').next()?.split_once('=')?;
                if key.trim() != "lazy-trees" {
                    return None;
                }
                match value.trim() {
                    "true" | "1" | "yes" => Some(Self::Lazy),
                    "false" | "0" | "no" => Some(Self::Eager),
                    _ => None,
                }
            })
            .next_back()
            .unwrap_or(Self::Stock)
    }
}

pub fn run(args: &[OsString], out: &mut dyn Write, mut pretty: bool) -> Result<(), String> {
    let mut trees = Trees::configured();
    let mut reference = None;
    let mut words = 0;
    let mut options = true;
    let mut args = args.iter();
    while let Some(arg) = args.next() {
        let arg = arg.to_str().ok_or("expected UTF-8 argument")?;
        if options && arg.starts_with('-') {
            match arg {
                "--" => options = false,
                "--json"
                | "--no-write-lock-file"
                | "--no-update-lock-file"
                | "--no-registries"
                | "--no-use-registries"
                | "--impure" => {}
                "--pretty" | "--no-pretty" => pretty = arg == "--pretty",
                "--option" => {
                    let key = args.next().ok_or("missing --option name")?;
                    let value = args.next().ok_or("missing --option value")?;
                    if key == "lazy-trees" {
                        trees = match value.to_str() {
                            Some("true" | "1" | "yes") => Trees::Lazy,
                            Some("false" | "0" | "no") => Trees::Eager,
                            _ => return Err("invalid lazy-trees setting".into()),
                        };
                    }
                }
                "--lazy-trees" => trees = Trees::Lazy,
                "--no-lazy-trees" => trees = Trees::Eager,
                "--store" | "--eval-store" => {
                    return Err(format!("unsupported store option '{arg}'"))
                }
                _ => {
                    let n = crate::global_arity(arg)
                        .ok_or_else(|| format!("unsupported metadata flag '{arg}'"))?;
                    for _ in 0..n {
                        args.next()
                            .ok_or_else(|| format!("missing value for {arg}"))?;
                    }
                }
            }
        } else if words < 2 {
            words += 1;
        } else if reference.replace(arg).is_some() {
            return Err("flake metadata expects at most one flake reference".into());
        }
    }
    let source = Source::find(reference.unwrap_or("."))?;
    let metadata = source.metadata(trees)?;
    if pretty {
        serde_json::to_writer_pretty(&mut *out, &metadata)
    } else {
        serde_json::to_writer(&mut *out, &metadata)
    }
    .map_err(|e| e.to_string())?;
    writeln!(out).map_err(|e| e.to_string())
}

pub(super) fn evaluation_root(
    reference: &str,
) -> Result<(nix_rs_fetcher::flake::Source, bool, String), String> {
    let source = Source::find(reference)?;
    let mut attrs = json!({});
    let path = utf8(&source.root)?;
    let (mut original, read_lock) = if source.git {
        let read_lock = git::tracked(&source.root.join(&source.dir)).map_err(|e| e.to_string())?;
        let git = git::revision(&source.root).map_err(|e| e.to_string())?;
        let mut original = json!({"type":"git","url":format!("file://{}",escape(path))});
        attrs["lastModified"] = json!(git.modified);
        if let Some(rev) = git.rev {
            if let Some(count) = git.count {
                attrs["rev"] = json!(rev);
                attrs["revCount"] = json!(count);
                original["rev"] = json!(rev);
                if let Some(reference) = git.reference {
                    original["ref"] = json!(reference);
                }
            } else {
                attrs["dirtyRev"] = json!(format!("{rev}-dirty"));
                attrs["dirtyShortRev"] = json!(format!("{}-dirty", &rev[..7]));
            }
        }
        (original, read_lock)
    } else {
        (json!({"type":"path","path":path}), true)
    };
    if !source.dir.is_empty() {
        original["dir"] = json!(source.dir);
    }
    let tree = nix_rs_fetcher::flake::Source::local(source.root, source.dir, source.git, attrs)
        .map_err(|e| e.to_string())?;
    Ok((tree, read_lock, url(&original)))
}

pub(super) fn uses_inventory() -> bool {
    Trees::configured() != Trees::Stock
}

struct Source {
    root: PathBuf,
    dir: String,
    git: bool,
}

impl Source {
    fn find(reference: &str) -> Result<Self, String> {
        let (reference, subdir) = reference.split_once("?dir=").unwrap_or((reference, ""));
        let explicit = reference.strip_prefix("path:");
        let git_url = reference.strip_prefix("git+file://");
        let raw = explicit.or(git_url).unwrap_or(reference);
        if raw.contains(['?', '#'])
            || subdir.contains(['&', '?', '#'])
            || Path::new(subdir)
                .components()
                .any(|c| !matches!(c, Component::Normal(_)))
            || (explicit.is_none() && git_url.is_none() && !raw.starts_with(['/', '.']))
        {
            return Err("native metadata expects a local flake path".into());
        }
        let decoded;
        let raw = if explicit.is_some() || git_url.is_some() {
            decoded = unescape(raw)?;
            decoded.as_str()
        } else {
            raw
        };
        let mut path = fs::canonicalize(raw).map_err(|e| format!("{raw}: {e}"))?;
        if explicit.is_none() && git_url.is_none() && subdir.is_empty() {
            if path.ends_with("flake.nix") && path.is_file() {
                path.pop();
            }
            while !path.join("flake.nix").is_file() {
                if path.join(".git").exists() || !path.pop() {
                    return Err(format!("no flake.nix found at {raw} or its parents"));
                }
            }
        }
        if explicit.is_none() {
            if let Some(repo) = path.ancestors().find(|p| p.join(".git").exists()) {
                let relative = path.strip_prefix(repo).unwrap();
                let dir = relative.join(subdir);
                return Ok(Self {
                    root: repo.to_owned(),
                    dir: utf8(&dir)?.trim_end_matches('/').into(),
                    git: true,
                });
            }
            if git_url.is_some() {
                return Err(format!("no Git repository at {raw}"));
            }
        }
        Ok(Self {
            root: path,
            dir: subdir.into(),
            git: false,
        })
    }

    fn metadata(&self, trees: Trees) -> Result<Value, String> {
        let dir = self.root.join(&self.dir);
        let tree = LazyTree::new(&self.root)
            .and_then(|tree| tree.subpath(&self.dir))
            .map_err(|e| format!("{}: {e}", dir.display()))?;
        let read = |name| {
            tree.read_file(name).and_then(|bytes| {
                String::from_utf8(bytes).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
            })
        };
        let file = dir.join("flake.nix");
        let text = read("flake.nix").map_err(|e| format!("{}: {e}", file.display()))?;
        let lock_visible = !self.git || git::tracked(&dir).map_err(|e| e.to_string())?;
        let lock_path = dir.join("flake.lock");
        let locks = if lock_visible {
            match read("flake.lock") {
                Ok(text) => text.parse(),
                Err(e) if e.kind() == io::ErrorKind::NotFound => empty_lock(),
                Err(e) => Err(e.to_string()),
            }
        } else {
            empty_lock()
        }
        .map_err(|e| format!("{}: {e}", lock_path.display()))?;
        let description =
            manifest::description(&text, &locks).map_err(|e| format!("{}: {e}", file.display()))?;
        for hint in locks.deduplication_hints() {
            eprintln!("warning: {hint}");
        }

        let root = utf8(&self.root)?;
        let mut original = if self.git {
            json!({"type":"git", "url":format!("file://{}", escape(root))})
        } else {
            json!({"type":"path", "path":root})
        };
        if !self.dir.is_empty() {
            original["dir"] = json!(self.dir);
        }
        let original_url = url(&original);
        let mut result = json!({
            "original":original, "originalUrl":original_url, "resolved":original, "resolvedUrl":original_url,
            "locked":original, "locks":locks.to_json()
        });
        if let Some(description) = description {
            result["description"] = json!(description);
        }
        self.lock_source(&mut result, trees)
            .map_err(|e| format!("{root}: {e}"))?;
        result["url"] = json!(url(&result["locked"]));
        Ok(result)
    }

    fn lock_source(&self, result: &mut Value, trees: Trees) -> io::Result<()> {
        let mut fingerprint = None;
        if self.git {
            let mut git = git::revision(&self.root)?;
            let prefix = if trees == Trees::Stock { "" } else { "git:" };
            fingerprint = Some(format!("{prefix}{}", git.fingerprint(&self.root)?));
            result["lastModified"] = json!(git.modified);
            result["locked"]["lastModified"] = json!(git.modified);
            if let Some(rev) = git.rev {
                if let Some(count) = git.count {
                    result["revision"] = json!(rev);
                    result["revCount"] = json!(count);
                    result["locked"]["rev"] = json!(rev);
                    result["locked"]["revCount"] = json!(count);
                    if let Some(reference) = git.reference {
                        result["locked"]["ref"] = json!(reference);
                    }
                } else {
                    result["dirtyRevision"] = json!(format!("{rev}-dirty"));
                    result["locked"]["dirtyRev"] = result["dirtyRevision"].clone();
                    result["locked"]["dirtyShortRev"] = json!(format!("{}-dirty", &rev[..7]));
                }
            }
        }
        if trees != Trees::Lazy {
            let hash = if self.git {
                nar_hash(&self.root, SourceFilter::Git)?
            } else {
                let (hash, mtime) = path_hash(&self.root)?;
                if trees == Trees::Stock {
                    result["lastModified"] = json!(mtime);
                    result["locked"]["lastModified"] = json!(mtime);
                    fingerprint = Some(format!("path:{}", hash.to_sri()));
                }
                hash
            };
            let path = make_fixed_output_path(
                DEFAULT_STORE_DIR,
                "source",
                FileIngestionMethod::Recursive,
                &hash,
            )
            .map_err(io::Error::other)?;
            result["path"] = json!(path.as_str());
            if trees == Trees::Stock {
                result["locked"]["narHash"] = json!(hash.to_sri());
                result["locked"]["__final"] = json!(true);
            }
        }
        if let Some(mut fp) = fingerprint {
            fp.push_str(&format!(";{};{:#}", self.dir, result["locks"]));
            if result.get("revCount").is_some() {
                fp.push_str(";hasRevCount");
            }
            fp.push_str(&format!(";lastModified={}", result["lastModified"]));
            result["fingerprint"] = json!(Hash::sha256(fp.as_bytes()).to_hex());
        }
        Ok(())
    }
}

fn empty_lock() -> Result<LockFile, String> {
    LockFile::parse(json!({"nodes":{"root":{}}, "root":"root", "version":7}))
}

fn path_hash(root: &Path) -> io::Result<(Hash, i64)> {
    let mut mtime = root.symlink_metadata()?.mtime().max(0);
    let digest = HashAlgorithm::Sha256.hash_with(|out| {
        nar::encode_with(root, out, |dir| {
            fs::read_dir(dir)?
                .map(|e| {
                    let entry = e?;
                    mtime = mtime.max(entry.path().symlink_metadata()?.mtime());
                    Ok(entry.file_name())
                })
                .collect()
        })
    })?;
    Ok((digest, mtime))
}

fn utf8(path: &Path) -> Result<&str, String> {
    path.to_str()
        .ok_or_else(|| format!("non-UTF8 path: {}", path.display()))
}

fn url(attrs: &Value) -> String {
    let git = attrs["type"] == "git";
    let mut url = if git {
        format!("git+{}", attrs["url"].as_str().unwrap())
    } else {
        format!("path:{}", escape(attrs["path"].as_str().unwrap()))
    };
    let keys = if git {
        ["dir", "ref", "rev"]
    } else {
        ["dir", "lastModified", "narHash"]
    };
    let mut sep = '?';
    for key in keys {
        if let Some(value) = attrs.get(key) {
            let value = value
                .as_str()
                .map(escape)
                .unwrap_or_else(|| value.to_string());
            url.push_str(&format!("{sep}{key}={value}"));
            sep = '&';
        }
    }
    url
}

fn escape(text: &str) -> String {
    let mut out = String::new();
    for b in text.bytes() {
        if b.is_ascii_alphanumeric() || b"-._~/:@".contains(&b) {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn unescape(raw: &str) -> Result<String, String> {
    let mut bytes = raw.bytes();
    let mut out = Vec::new();
    while let Some(b) = bytes.next() {
        if b == b'%' {
            let mut hex = || {
                bytes
                    .next()
                    .and_then(|c| (c as char).to_digit(16))
                    .ok_or("invalid URL escape")
            };
            out.push((hex()? * 16 + hex()?) as u8);
        } else {
            out.push(b);
        }
    }
    String::from_utf8(out).map_err(|e| e.to_string())
}

#![forbid(unsafe_code)]
#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]

use nix_rs_fetcher::flake::{fetch, parse_url};
use std::{fs, process::Command};

#[test]
fn pinned_git_survives_removal_and_checks_cache_integrity() {
    let _lock = lock_env();
    let dir = tempfile::tempdir().unwrap();
    let repo = dir.path().join("repo");
    fs::create_dir(&repo).unwrap();
    let git = |args: &[&str]| {
        let out = Command::new("git")
            .current_dir(&repo)
            .args([
                "-c",
                "user.name=test",
                "-c",
                "user.email=test@example.com",
                "-c",
                "commit.gpgSign=false",
            ])
            .args(args)
            .output()
            .unwrap();
        assert!(out.status.success(), "{:?}", out);
        String::from_utf8(out.stdout).unwrap().trim().to_owned()
    };
    git(&["init", "-q"]);
    fs::write(repo.join("value"), "one").unwrap();
    git(&["add", "value"]);
    git(&["commit", "-qm", "one"]);
    let rev = git(&["rev-parse", "HEAD"]);
    fs::write(repo.join("value"), "two").unwrap();
    git(&["commit", "-qam", "two"]);
    std::env::set_var("XDG_CACHE_HOME", dir.path().join("cache"));
    let mut attrs = parse_url(&format!("git+file://{}?rev={rev}", repo.display())).unwrap();
    let first = fetch(&attrs, dir.path(), true).unwrap();
    assert_eq!(first.tree.read_file("value").unwrap(), b"one");
    assert!(!first.tree.path_exists(".git").unwrap());
    for input in ["path:../", "git+file:///"] {
        assert!(first.fetch_input(&parse_url(input).unwrap(), true).is_err());
    }
    attrs["narHash"] = first.hash().unwrap().to_sri().into();
    let pinned = fetch(&attrs, dir.path(), true).unwrap();
    fs::remove_dir_all(repo).unwrap();
    assert_eq!(fetch(&attrs, dir.path(), true).unwrap().root, pinned.root);
    fs::write(pinned.root.join("value"), "bad").unwrap();
    assert!(fetch(&attrs, dir.path(), true)
        .err()
        .unwrap()
        .to_string()
        .contains("mismatch"));
}

use serde_json::json;
use std::ffi::{OsStr, OsString};
use std::os::unix::fs::symlink;
use std::path::Path;
use std::sync::{Mutex, MutexGuard};

static ENV_LOCK: Mutex<()> = Mutex::new(());

fn lock_env() -> MutexGuard<'static, ()> {
    ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner())
}

struct EnvGuard(Vec<(&'static str, Option<OsString>)>);

impl EnvGuard {
    fn new() -> Self {
        Self(Vec::new())
    }

    fn set(&mut self, key: &'static str, value: impl AsRef<OsStr>) {
        if !self.0.iter().any(|(name, _)| *name == key) {
            self.0.push((key, std::env::var_os(key)));
        }
        std::env::set_var(key, value);
    }
}

impl Drop for EnvGuard {
    fn drop(&mut self) {
        for (key, old) in self.0.drain(..) {
            match old {
                Some(value) => std::env::set_var(key, value),
                None => std::env::remove_var(key),
            }
        }
    }
}

fn git_cmd(repo: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .current_dir(repo)
        .args([
            "-c",
            "user.name=test",
            "-c",
            "user.email=test@example.com",
            "-c",
            "commit.gpgSign=false",
        ])
        .args(args)
        .output()
        .unwrap();
    assert!(out.status.success(), "{out:?}");
    String::from_utf8(out.stdout).unwrap().trim().to_owned()
}

fn init_repo(repo: &Path, files: &[(&str, &str)]) -> String {
    fs::create_dir_all(repo).unwrap();
    git_cmd(repo, &["init", "-q"]);
    for (path, contents) in files {
        let path = repo.join(path);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(path, contents).unwrap();
    }
    git_cmd(repo, &["add", "."]);
    git_cmd(repo, &["commit", "-qm", "initial"]);
    git_cmd(repo, &["rev-parse", "HEAD"])
}

#[test]
fn canonicalizes_symlinked_cache_boundary_on_cache_miss() {
    let _lock = lock_env();
    let dir = tempfile::tempdir().unwrap();
    let repo = dir.path().join("repo");
    let rev = init_repo(&repo, &[("value", "one"), ("nested/value", "nested")]);
    let real = dir.path().join("real-cache");
    fs::create_dir(&real).unwrap();
    let link = dir.path().join("cache-link");
    symlink(&real, &link).unwrap();
    let mut env = EnvGuard::new();
    env.set("XDG_CACHE_HOME", &link);

    let attrs = parse_url(&format!("git+file://{}?rev={rev}", repo.display())).unwrap();
    let source = fetch(&attrs, dir.path(), true).unwrap();
    assert_eq!(source.root, source.root.canonicalize().unwrap());
    assert!(source.root.starts_with(real.canonicalize().unwrap()));
    let nested = source
        .fetch_input(&parse_url("path:./nested").unwrap(), true)
        .unwrap();
    assert_eq!(nested.tree.read_file("value").unwrap(), b"nested");
}

#[test]
fn empty_xdg_cache_home_falls_back_to_home() {
    let _lock = lock_env();
    let dir = tempfile::tempdir().unwrap();
    let repo = dir.path().join("repo");
    let rev = init_repo(&repo, &[("value", "one")]);
    let home = dir.path().join("home");
    fs::create_dir(&home).unwrap();
    let mut env = EnvGuard::new();
    env.set("XDG_CACHE_HOME", "");
    env.set("HOME", &home);

    let attrs = parse_url(&format!("git+file://{}?rev={rev}", repo.display())).unwrap();
    let source = fetch(&attrs, dir.path(), true).unwrap();
    assert!(source
        .root
        .starts_with(home.canonicalize().unwrap().join(".cache/nix-rs/flake-inputs")));
}

#[test]
fn percent_decoding_query_and_url_validation() {
    let attrs = parse_url(
        "github:owner/repo?dir=sub%2Fdir&ref=feature%2Fone&narHash=sha256-47DEQpj8HBSa%2F%2FTImW%2B5JCeuQeRkm5NMpJWZG3hSuFU%3D",
    )
    .unwrap();
    assert_eq!(attrs["dir"], "sub/dir");
    assert_eq!(attrs["ref"], "feature/one");
    assert_eq!(
        attrs["narHash"],
        "sha256-47DEQpj8HBSa//TImW+5JCeuQeRkm5NMpJWZG3hSuFU="
    );
    let upper = "A".repeat(40);
    let encoded = format!("git+file:///tmp/repo?rev={upper}");
    let attrs = parse_url(&encoded).unwrap();
    assert_eq!(attrs["rev"], "a".repeat(40));

    for bad in [
        "github:owner/repo?dir=%",
        "github:owner/repo?dir=%2",
        "github:owner/repo?dir=%GG",
        "github:owner/repo?dir=%FF",
        "github:owner",
        "github:owner/repo/",
        "github:../repo",
        "github:owner/repo?ref=",
        "github:owner/repo?ref=bad%20ref",
        "github:owner/repo?rev=abc",
        "git+file:///tmp/repo?rev=",
    ] {
        assert!(parse_url(bad).is_err(), "{bad}");
    }
}

#[test]
fn uppercase_git_revision_is_normalized_and_fetches() {
    let _lock = lock_env();
    let dir = tempfile::tempdir().unwrap();
    let repo = dir.path().join("repo");
    let rev = init_repo(&repo, &[("value", "one")]);
    let mut env = EnvGuard::new();
    env.set("XDG_CACHE_HOME", dir.path().join("cache"));

    let url = format!("git+file://{}?rev={}", repo.display(), rev.to_uppercase());
    let mut attrs = parse_url(&url).unwrap();
    assert_eq!(attrs["rev"], json!(rev));
    attrs["rev"] = json!(rev.to_uppercase());
    let source = fetch(&attrs, dir.path(), true).unwrap();
    assert_eq!(source.metadata["rev"], json!(rev));
    assert_eq!(source.tree.read_file("value").unwrap(), b"one");
}

#[cfg(target_os = "linux")]
fn watch_file(path: &Path) -> fs::File {
    use rustix::fs::inotify::{self, CreateFlags, WatchFlags};
    let fd = inotify::init(CreateFlags::NONBLOCK | CreateFlags::CLOEXEC).unwrap();
    inotify::add_watch(&fd, path, WatchFlags::OPEN | WatchFlags::ACCESS).unwrap();
    fs::File::from(fd)
}

#[cfg(target_os = "linux")]
fn drain_open_events(file: &mut fs::File) -> usize {
    use std::io::Read;
    let mut buf = [0u8; 4096];
    let mut opens = 0;
    loop {
        match file.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                let mut offset = 0;
                while offset + 16 <= n {
                    let mask = u32::from_ne_bytes(buf[offset + 4..offset + 8].try_into().unwrap());
                    if mask & 0x20 != 0 {
                        opens += 1;
                    }
                    offset += 16;
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
            Err(e) => panic!("inotify read failed: {e}"),
        }
    }
    opens
}

#[test]
fn verified_cache_hit_skips_rehash_and_tampering_is_rejected() {
    let _lock = lock_env();
    let dir = tempfile::tempdir().unwrap();
    let repo = dir.path().join("repo");
    let rev = init_repo(&repo, &[("value", "one")]);
    let mut env = EnvGuard::new();
    env.set("XDG_CACHE_HOME", dir.path().join("cache"));

    let url = format!("git+file://{}?rev={rev}", repo.display());
    let mut attrs = parse_url(&url).unwrap();
    let first = fetch(&attrs, dir.path(), true).unwrap();
    let hash = first.hash().unwrap();
    attrs["narHash"] = json!(hash.to_sri());
    let pinned = fetch(&attrs, dir.path(), true).unwrap();
    let cache_entry = pinned.root.parent().unwrap();
    let marker = cache_entry.join("verified");
    assert!(fs::read_to_string(&marker)
        .unwrap()
        .starts_with(&hash.to_sri()));

    #[cfg(target_os = "linux")]
    let mut events = watch_file(&pinned.root.join("value"));
    let cached = fetch(&attrs, dir.path(), true).unwrap();
    assert_eq!(cached.root, pinned.root);
    assert_eq!(cached.hash().unwrap(), hash);
    #[cfg(target_os = "linux")]
    assert_eq!(drain_open_events(&mut events), 0, "cache hit rehashed tree");

    fs::write(pinned.root.join("value"), "bad").unwrap();
    let err = fetch(&attrs, dir.path(), true).err().unwrap();
    assert!(err.to_string().contains("mismatch"), "{err}");
    fs::remove_file(&marker).unwrap();
    let err = fetch(&attrs, dir.path(), true).err().unwrap();
    assert!(err.to_string().contains("mismatch"), "{err}");
}

#[test]
fn github_tarball_with_dangling_symlink_fetches_and_caches() {
    let _lock = lock_env();
    let dir = tempfile::tempdir().unwrap();
    let rev = "a".repeat(40);
    let staging = dir.path().join("staging");
    let repo = staging.join(format!("owner-repo-{rev}"));
    fs::create_dir_all(&repo).unwrap();
    symlink("missing-target", repo.join("link")).unwrap();
    let archive = dir.path().join("archive.tar.gz");
    let status = Command::new("tar")
        .args(["-czf"])
        .arg(&archive)
        .arg("-C")
        .arg(&staging)
        .arg(format!("owner-repo-{rev}"))
        .status()
        .unwrap();
    assert!(status.success());

    let bin = dir.path().join("bin");
    fs::create_dir(&bin).unwrap();
    let curl = bin.join("curl");
    fs::write(
        &curl,
        "#!/bin/sh\nout=\nwhile [ \"$#\" -gt 0 ]; do\n  if [ \"$1\" = \"-o\" ]; then out=\"$2\"; shift 2; else shift; fi\ndone\ncp \"$FAKE_GITHUB_ARCHIVE\" \"$out\"\n",
    )
    .unwrap();
    fs::set_permissions(&curl, std::os::unix::fs::PermissionsExt::from_mode(0o755)).unwrap();

    let mut env = EnvGuard::new();
    env.set("XDG_CACHE_HOME", dir.path().join("cache"));
    env.set("FAKE_GITHUB_ARCHIVE", &archive);
    env.set(
        "PATH",
        format!("{}:{}", bin.display(), std::env::var("PATH").unwrap_or_default()),
    );

    let url = format!("github:owner/repo?rev={rev}");
    let attrs = parse_url(&url).unwrap();
    let first = fetch(&attrs, dir.path(), false).unwrap();
    let link = first.root.join("link");
    let expected = fs::symlink_metadata(&link)
        .unwrap()
        .modified()
        .unwrap()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    assert_eq!(first.metadata["lastModified"], json!(expected));
    assert!(first.tree.path_exists("link").unwrap());
    assert!(first.tree.read_file("link").is_err());

    let second = fetch(&attrs, dir.path(), false).unwrap();
    assert_eq!(second.root, first.root);
    assert_eq!(second.metadata["lastModified"], json!(expected));
}

#![forbid(unsafe_code)]
#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]

use nix_rs_core::{nar, Hash};
use nix_rs_fetcher::{encode, nar_hash, SourceFilter::*};
use std::ffi::OsStr;
use std::fs;
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::os::unix::net::UnixListener;
use std::path::{Path as FsPath, PathBuf};
use std::process::Command;

struct Fixture(PathBuf);

impl Fixture {
    fn new(name: &str) -> Self {
        let path = std::env::temp_dir().join(format!("nix-rs-fetch-{name}-{}", std::process::id()));
        fs::create_dir(&path).unwrap();
        Self(path)
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

fn git(root: &FsPath, args: &[&str]) {
    let output = Command::new("git")
        .current_dir(root)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env_remove("GIT_DIR")
        .env_remove("GIT_WORK_TREE")
        .env_remove("GIT_INDEX_FILE")
        .args(args)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

fn reference(root: &FsPath) -> Vec<u8> {
    let mut bytes = Vec::new();
    nar::encode(root, &mut bytes).unwrap();
    bytes
}

#[test]
fn literal_path_is_byte_exact_across_parallel_runs() -> io::Result<()> {
    let fixture = Fixture::new("literal");
    let root = &fixture.0;
    for i in (0..64).rev() {
        let dir = root.join(format!("dir-{i}"));
        fs::create_dir_all(dir.join("nested/empty"))?;
        fs::write(dir.join("nested/file"), [i; 9])?;
        fs::write(dir.join(".hidden"), [i; 7])?;
        fs::write(root.join(format!("dir-{i}.txt")), [])?;
    }
    fs::write(root.join(".gitignore"), "*\n")?;
    fs::write(root.join("dir-1/run"), "executable")?;
    fs::set_permissions(root.join("dir-1/run"), fs::Permissions::from_mode(0o700))?;
    symlink("..", root.join("dir-1/cycle"))?;
    symlink(
        OsStr::from_bytes(b"\xfe"),
        root.join(OsStr::from_bytes(b"\xff")),
    )?;
    let expected = reference(root);
    for _ in 0..4 {
        let mut bytes = Vec::new();
        encode(root, Path, &mut bytes)?;
        assert_eq!(bytes, expected);
    }
    // Nix 2.35.6: nix hash path <literal>
    assert_eq!(
        nar_hash(root, Path)?.to_sri(),
        "sha256-oe5qO0T8fHkt1JWZegsNy1nU9C0+cXXPLC7kejGHcxA="
    );
    let link = root.join("dir-1/cycle");
    assert_eq!(
        nar_hash(&link.join("."), Path)?,
        Hash::sha256(&reference(&link))
    );
    Ok(())
}

#[test]
fn tracked_view_uses_current_files_and_prunes_absent_parents() -> io::Result<()> {
    let fixture = Fixture::new("tracked");
    let root = fixture.0.join("repo");
    let expected = fixture.0.join("expected");
    let odd = OsStr::from_bytes(b"a\tline\n\xff");
    for dir in [&root, &expected] {
        fs::create_dir_all(dir.join("a/b/c"))?;
        fs::write(dir.join("a/b/c").join(odd), "raw")?;
        fs::write(dir.join(".gitignore"), "*.log\nbuild/\n")?;
        fs::write(dir.join("forced.log"), "tracked")?;
        symlink("missing", dir.join("link"))?;
    }
    git(&root, &["init", "-q"]);
    fs::create_dir_all(root.join("gone/deep"))?;
    fs::write(root.join("gone/deep/file"), [])?;
    fs::write(root.join("run"), "staged")?;
    git(&root, &["add", "-f", "."]);
    fs::remove_file(root.join("gone/deep/file"))?;
    fs::write(root.join("gone/deep/untracked"), [])?;
    fs::create_dir(root.join("build"))?;
    fs::write(root.join("build/ignored"), [])?;
    fs::write(root.join("untracked"), [])?;
    for dir in [&root, &expected] {
        fs::write(dir.join("run"), "dirty")?;
        fs::set_permissions(dir.join("run"), fs::Permissions::from_mode(0o755))?;
    }
    let raw = reference(&root);
    assert_eq!(nar_hash(&root, Path)?, Hash::sha256(&raw));
    let mut archive = Vec::new();
    encode(&root, Git, &mut archive)?;
    assert_eq!(archive, reference(&expected));
    // Nix 2.35.6: nix flake prefetch --json git+file://<repo>
    // and nix hash path <expected> give the same digest.
    assert_eq!(
        nar_hash(&root, Git)?.to_sri(),
        "sha256-FrlXmxdOY0kKSWBQcbs3/UfsDiDfeG4PeUsr9X9FxBI="
    );
    assert_eq!(
        nar_hash(&root.join("a"), Git)?,
        Hash::sha256(&reference(&expected.join("a")))
    );

    // Replacing a tracked directory with a symlink must not import its target.
    fs::remove_dir_all(root.join("a"))?;
    fs::rename(expected.join("a"), fixture.0.join("outside"))?;
    symlink("../outside", root.join("a"))?;
    let _socket = UnixListener::bind(root.join("build/socket"))?;
    assert_eq!(nar_hash(&root, Git)?, Hash::sha256(&reference(&expected)));
    Ok(())
}

#[test]
fn nested_ignore_rules_are_local_and_allow_negation() -> io::Result<()> {
    let fixture = Fixture::new("ignore");
    fs::write(fixture.0.join(".gitignore"), "*\n")?;
    let root = fixture.0.join("source");
    let expected = fixture.0.join("expected");
    for dir in [&root, &expected] {
        fs::create_dir_all(dir.join("sub"))?;
        fs::write(dir.join(".gitignore"), "/cache/\n*.tmp\n")?;
        fs::write(dir.join("sub/.gitignore"), "!keep.tmp\n/local\n")?;
        fs::write(dir.join("sub/keep.tmp"), "kept")?;
        fs::write(dir.join(".hidden"), "visible")?;
        fs::write(dir.join("sub/cache"), "also kept")?;
    }
    fs::create_dir(root.join(".git"))?;
    fs::create_dir(root.join("cache"))?;
    let _socket = UnixListener::bind(root.join("cache/socket"))?;
    fs::write(root.join("sub/local"), [])?;
    fs::write(root.join("sub/no.tmp"), [])?;
    assert_eq!(
        nar_hash(&root, GitIgnore)?,
        Hash::sha256(&reference(&expected))
    );
    assert_eq!(
        nar_hash(&root, Path).unwrap_err().kind(),
        io::ErrorKind::InvalidInput
    );
    Ok(())
}

#[test]
fn git_never_falls_back_to_unfiltered_contents() -> io::Result<()> {
    let fixture = Fixture::new("index");
    let root = fixture.0.join("repo");
    let expected = fixture.0.join("expected");
    fs::create_dir(&root)?;
    fs::create_dir(&expected)?;
    git(&root, &["init", "-q", "--object-format=sha1"]);
    fs::write(root.join("untracked"), "private")?;
    assert_eq!(nar_hash(&root, Git)?, Hash::sha256(&reference(&expected)));

    git(
        &root,
        &[
            "update-index",
            "--add",
            "--cacheinfo",
            "160000,1111111111111111111111111111111111111111,lib/module",
        ],
    );
    fs::create_dir_all(expected.join("lib/module"))?;
    fs::create_dir_all(root.join("lib/module"))?;
    fs::write(root.join("lib/module/contents"), "not included")?;
    assert_eq!(nar_hash(&root, Git)?, Hash::sha256(&reference(&expected)));

    fs::remove_dir_all(root.join("lib/module"))?;
    fs::write(root.join("lib/module"), "replacement file")?;
    let empty = fixture.0.join("empty");
    fs::create_dir(&empty)?;
    assert_eq!(nar_hash(&root, Git)?, Hash::sha256(&reference(&empty)));

    fs::remove_file(root.join("lib/module"))?;
    symlink("missing", root.join("lib/module"))?;
    assert_eq!(nar_hash(&root, Git)?, Hash::sha256(&reference(&empty)));

    fs::write(root.join(".git/index"), "corrupt")?;
    assert!(nar_hash(&root, Git).is_err());
    Ok(())
}

#[test]
fn git_skips_unmerged_index_stages() -> io::Result<()> {
    let fixture = Fixture::new("conflict");
    let root = fixture.0.join("repo");
    let expected = fixture.0.join("expected");
    fs::create_dir(&root)?;
    fs::create_dir(&expected)?;
    git(&root, &["init", "-q"]);
    git(&root, &["config", "user.name", "test"]);
    git(&root, &["config", "user.email", "test@example.com"]);
    git(&root, &["config", "commit.gpgSign", "false"]);
    fs::write(root.join("keep"), "kept")?;
    fs::write(root.join("conflict"), "base\n")?;
    git(&root, &["add", "-A"]);
    git(&root, &["commit", "-qm", "base"]);
    let out = Command::new("git")
        .current_dir(&root)
        .args(["rev-parse", "--abbrev-ref", "HEAD"])
        .output()?;
    assert!(out.status.success());
    let main = String::from_utf8(out.stdout).unwrap().trim().to_owned();
    git(&root, &["checkout", "-q", "-b", "side"]);
    fs::write(root.join("conflict"), "side\n")?;
    git(&root, &["commit", "-qam", "side"]);
    git(&root, &["checkout", "-q", &main]);
    fs::write(root.join("conflict"), "main\n")?;
    git(&root, &["commit", "-qam", "main"]);
    let merge = Command::new("git")
        .current_dir(&root)
        .args(["merge", "side"])
        .output()?;
    assert!(!merge.status.success());
    fs::write(expected.join("keep"), "kept")?;
    assert_eq!(nar_hash(&root, Git)?, Hash::sha256(&reference(&expected)));
    Ok(())
}

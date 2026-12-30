#![forbid(unsafe_code)]
#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]

use serde_json::{json, Value};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::process::{Command, Output};
use std::time::{Duration, UNIX_EPOCH};

struct Fixture(PathBuf);

impl Fixture {
    fn new(name: &str, text: &str) -> Self {
        let dir =
            std::env::temp_dir().join(format!("nix-rs-metadata-{name}-{}", std::process::id()));
        fs::create_dir(&dir).unwrap();
        fs::write(dir.join("flake.nix"), text).unwrap();
        Self(dir.canonicalize().unwrap())
    }

    fn cli(&self) -> Command {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_nix-rs"));
        cmd.current_dir(&self.0)
            .env("NIX_RS_NATIVE", "fetcher")
            .env_remove("NIX_RS_SHADOW")
            .env_remove("NIX_RS_TELEMETRY")
            .env("NIX_RS_BOOTSTRAP_NIX", "/does/not/exist")
            .env("NIX_CONF_DIR", self.0.join("no-conf"))
            .env("NIX_CONFIG", "lazy-trees = true")
            .args([
                "--extra-experimental-features",
                "nix-command flakes",
                "flake",
                "metadata",
                "--json",
            ]);
        cmd
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

fn success(out: &Output) -> Value {
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    serde_json::from_slice(&out.stdout).unwrap()
}

const EMPTY: &str = "{outputs = {self}: {};}\n";

#[test]
fn stock_nix_path_matches_reference_without_writing_a_lock() {
    let dir = Fixture::new("stock", EMPTY);
    for (path, timestamp) in [
        (dir.0.join("flake.nix"), 1610000000),
        (dir.0.clone(), 1610000005),
    ] {
        fs::File::open(path)
            .unwrap()
            .set_modified(UNIX_EPOCH + Duration::from_secs(timestamp))
            .unwrap();
    }
    let out = dir
        .cli()
        .env_remove("NIX_CONFIG")
        .arg("path:.")
        .output()
        .unwrap();
    let data = success(&out);
    // Captured with stock Nix 2.35.6 on this exact tree.
    assert_eq!(
        data["path"],
        "/nix/store/cirx4mmzsbdfr0dq89yb9ad6v0y5v4r2-source"
    );
    assert_eq!(
        data["locked"]["narHash"],
        "sha256-j04/zkub/odTodo7a9LxZomlcMxNCbPAKHLdMVj7YdI="
    );
    assert_eq!(data["lastModified"], 1610000005);
    assert_eq!(
        data["fingerprint"],
        "b0ae8ad625c46dc251cac95de04cac50227902008c367da796a6f50b44240857"
    );
    assert!(data.get("description").is_none());
    assert!(!dir.0.join("flake.lock").exists());
}

#[test]
fn locked_inputs_keep_follows_and_hints_stay_off_stdout() {
    let dir = Fixture::new(
        "multi",
        r#"{
        # description = "ignored";
        inputs = {
            nixpkgs.url = "github:NixOS/nixpkgs";
            lib.url = "path:./lib";
            alias.follows = "lib/nixpkgs";
        };
        description = "escaped \"quote\"";
        outputs = { self, ... }: { description = "nested"; };
    }"#,
    );
    let pkgs = json!({
        "original":{"type":"github","owner":"NixOS","repo":"nixpkgs"},
        "locked":{"type":"github","owner":"NixOS","repo":"nixpkgs","rev":"dd3cfcafd3168dacca0c76edcb40f60247041ade"}
    });
    let local = json!({"type":"path","path":"./lib"});
    let locks = json!({"root":"root","version":7,"nodes":{
        "root":{"inputs":{"alias":["lib","nixpkgs"],"lib":"lib","nixpkgs":"nixpkgs_2"}},
        "lib":{"locked":local,"original":local,"parent":[],"inputs":{"nixpkgs":"nixpkgs"}},
        "nixpkgs":pkgs,"nixpkgs_2":pkgs
    }});
    fs::write(dir.0.join("flake.lock"), locks.to_string()).unwrap();
    let out = dir
        .cli()
        .args(["--offline", "--no-write-lock-file", "."])
        .output()
        .unwrap();
    let source = json!({"path":dir.0, "type":"path"});
    let url = format!("path:{}", dir.0.display());
    assert_eq!(
        success(&out),
        json!({
            "description":"escaped \"quote\"", "locks":locks,
            "original":source,"resolved":source,"locked":source,
            "originalUrl":url,"resolvedUrl":url,"url":url
        })
    );
    assert!(String::from_utf8_lossy(&out.stderr).contains("inputs.lib.inputs.nixpkgs.follows"));
}

#[test]
fn invalid_locks_and_unsupported_references_fail_locally() {
    let dir = Fixture::new("errors", EMPTY);
    for bad in [
        "{",
        r#"{"version":7,"nodes":{"root":{"inputs":{"a":["a"]}}},"root":"root"}"#,
    ] {
        fs::write(dir.0.join("flake.lock"), bad).unwrap();
        let out = dir.cli().output().unwrap();
        assert!(!out.status.success());
        assert!(out.stdout.is_empty());
        assert!(String::from_utf8_lossy(&out.stderr).contains("flake.lock"));
    }
    let out = dir.cli().arg("github:NixOS/nixpkgs").output().unwrap();
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("local flake path"));
}

#[test]
fn git_tracks_clean_and_dirty_revisions_and_ignores_untracked_files() {
    let dir = Fixture::new("git", EMPTY);
    for args in [
        &["init", "-q", "-b", "main"][..],
        &["add", "flake.nix"],
        &["commit", "-qm", "test"],
    ] {
        let status = Command::new("git")
            .current_dir(&dir.0)
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .args(["-c", "user.name=Test", "-c", "user.email=test@example.com"])
            .args(args)
            .status()
            .unwrap();
        assert!(status.success());
    }
    let clean = success(&dir.cli().output().unwrap());
    assert_eq!(clean["locked"]["ref"], "refs/heads/main");
    assert_eq!(clean["revCount"], 1);
    fs::write(dir.0.join("flake.lock"), "untracked").unwrap();
    assert_eq!(success(&dir.cli().output().unwrap()), clean);
    fs::write(dir.0.join("flake.nix"), format!("{EMPTY}# changed\n")).unwrap();
    let dirty = success(&dir.cli().output().unwrap());
    assert_eq!(
        dirty["dirtyRevision"],
        format!("{}-dirty", clean["revision"].as_str().unwrap())
    );
    assert_ne!(dirty["fingerprint"], clean["fingerprint"]);
    assert!(dirty.get("revision").is_none());
}

#[test]
fn shadow_rejects_mismatched_metadata() {
    let dir = Fixture::new("shadow", EMPTY);
    let reference = dir.0.join("reference");
    fs::write(&reference, "#!/bin/sh\necho '{}'\n").unwrap();
    fs::set_permissions(&reference, fs::Permissions::from_mode(0o700)).unwrap();
    let out = dir
        .cli()
        .env_remove("NIX_RS_NATIVE")
        .env("NIX_RS_SHADOW", "flake")
        .env("NIX_RS_BOOTSTRAP_NIX", reference)
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("shadow stdout mismatch"));
}

#[test]
fn stale_input_url_is_rejected_without_fetching_or_rewriting() {
    let dir = Fixture::new(
        "stale",
        r#"{inputs.lib.url = "path:./new"; outputs = _: {};}"#,
    );
    let source = json!({"type":"path","path":"./old"});
    let lock = json!({"version":7,"root":"root","nodes":{
        "root":{"inputs":{"lib":"lib"}},
        "lib":{"original":source,"locked":source,"parent":[]}
    }})
    .to_string();
    fs::write(dir.0.join("flake.lock"), &lock).unwrap();
    let out = dir.cli().output().unwrap();
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("differs from flake.lock"));
    assert_eq!(fs::read_to_string(dir.0.join("flake.lock")).unwrap(), lock);
}

#[test]
fn literal_manifest_and_dangling_symlink_in_path_flake() {
    let dir = Fixture::new(
        "dangling",
        r#"{ "description" = "a\nb"; outputs = { self }: throw "not evaluated"; }"#,
    );
    std::os::unix::fs::symlink("missing", dir.0.join("dangling")).unwrap();
    let result = success(
        &dir.cli()
            .env("NIX_CONFIG", "")
            .arg("path:.")
            .output()
            .unwrap(),
    );
    assert_eq!(result["description"], "a\nb");
    assert!(result["locked"]["narHash"].is_string());
}

#![forbid(unsafe_code)]
#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]

use nix_rs_fetcher::LazyTree;
use serde_json::{json, Value};
use std::{
    fs,
    path::Path,
    process::{Command, Output},
};

fn cli(dir: &Path) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_nix-rs"));
    cmd.current_dir(dir)
        .env_remove("NIX_RS_SHADOW")
        .env("NIX_RS_NATIVE", "eval,fetcher")
        .env("NIX_RS_BOOTSTRAP_NIX", "/does/not/exist")
        .env("XDG_CACHE_HOME", dir.join("cache"))
        .env("NIX_CONFIG", "lazy-trees = true")
        .args([
            "--extra-experimental-features",
            "nix-command flakes",
            "--offline",
        ]);
    cmd
}
fn success(out: Output) -> String {
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).unwrap()
}

#[test]
fn explicit_installables_are_lazy_and_preserve_file_locations() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    fs::create_dir(dir.join("dep")).unwrap();
    fs::write(
        dir.join("dep/flake.nix"),
        "{outputs = {self}: {v = import ./v.nix;};}",
    )
    .unwrap();
    fs::write(dir.join("dep/v.nix"), "20").unwrap();
    fs::write(dir.join("text"), "hello").unwrap();
    fs::write(
        dir.join("flake.nix"),
        r#"{
      inputs.dep.url = "path:./dep";
      inputs.alias.follows = "dep";
      inputs.unused.url = "github:unused/missing";
      outputs = {self,dep,alias,...}: {
        number = dep.v + alias.v;
        same = (toString ./.) == self.outPath;
        viaString = builtins.readFile ((toString ./.) + "/text");
        result."with.dot" = self.number + 2;
        text = builtins.readFile (self + "/text");
        packages.test-system.example = "shortcut";
        example = "direct";
        bad = throw "not requested";
      };
    }"#,
    )
    .unwrap();
    for (args, want) in [
        (vec!["eval", "--json", r#".#result."with.dot""#], "42\n"),
        (vec!["eval", "--raw", "path:.#text"], "hello"),
        (vec!["eval", "--raw", ".#viaString"], "hello"),
        (vec!["eval", ".#same"], "true\n"),
        (vec!["eval", "--apply", "x: x + 1", ".#number"], "41\n"),
        (
            vec!["eval", ".#example", "--system", "test-system", "--raw"],
            "shortcut",
        ),
        (
            vec!["eval", ".#.example", "--system", "test-system", "--raw"],
            "direct",
        ),
    ] {
        assert_eq!(success(cli(dir).args(args).output().unwrap()), want);
    }
    for attr in [".#bad", ".#missing"] {
        let out = cli(dir).args(["eval", attr]).output().unwrap();
        assert!(!out.status.success());
        assert!(!String::from_utf8_lossy(&out.stderr).contains("BOOTSTRAP"));
    }
    assert!(!dir.join("flake.lock").exists());
}

#[test]
fn locked_github_cache_and_non_flake_input() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    let checkout = dir.join("checkout");
    fs::create_dir(&checkout).unwrap();
    fs::write(
        checkout.join("flake.nix"),
        "{outputs = {self}: {msg = import ./message.nix;};}",
    )
    .unwrap();
    fs::write(checkout.join("message.nix"), "\"cached\"").unwrap();
    let hash = LazyTree::new(&checkout).unwrap().nar_hash().unwrap();
    let entry = dir.join("cache/nix-rs/flake-inputs").join(hash.to_hex());
    fs::create_dir_all(&entry).unwrap();
    fs::rename(checkout, entry.join("tree")).unwrap();
    fs::write(entry.join("info.json"), "{}").unwrap();
    fs::create_dir(dir.join("data")).unwrap();
    fs::write(dir.join("data/value"), "ok").unwrap();
    fs::write(
        dir.join("flake.nix"),
        r#"{
      inputs.lib.url = "github:example/library";
      inputs.data = {url="path:./data"; flake=false;};
      outputs = {self,lib,data}: {
        result = [lib.msg lib.shortRev lib.lastModifiedDate (builtins.readFile (data + "/value"))];
      };
    }"#,
    )
    .unwrap();
    let raw = json!({"type":"path","path":"./data"});
    let original = json!({"type":"github","owner":"example","repo":"library"});
    let mut locked = original.clone();
    locked["rev"] = json!("a".repeat(40));
    locked["narHash"] = json!(hash.to_sri());
    locked["lastModified"] = json!(951782400);
    let lock = json!({"root":"r","version":7,"nodes":{
        "r":{"inputs":{"lib":"dep","data":"raw"}},
        "dep":{"original":original,"locked":locked},
        "raw":{"original":raw,"locked":raw,"parent":[],"flake":false}
    }})
    .to_string();
    fs::write(dir.join("flake.lock"), &lock).unwrap();
    let run = || {
        cli(dir)
            .args(["eval", "--json", ".#result"])
            .output()
            .unwrap()
    };
    assert_eq!(
        success(run()),
        "[\"cached\",\"aaaaaaa\",\"20000229000000\",\"ok\"]\n"
    );
    fs::write(entry.join("tree/message.nix"), "123").unwrap();
    let bad = run();
    assert!(!bad.status.success());
    assert!(String::from_utf8_lossy(&bad.stderr).contains("narHash mismatch"));
    assert_eq!(fs::read_to_string(dir.join("flake.lock")).unwrap(), lock);
}

#[test]
fn show_and_check_inspect_only_selected_systems_and_known_schemas() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    fs::write(dir.join("flake.nix"),r#"{outputs = {self}: {
        packages.test-system.default = derivation { name="hello";system="test-system";builder="/bin/sh";};
        checks.other-system.broken = 1;
        unknown = throw "do not force";
    };}"#).unwrap();
    let run = |cmd: &str, opts: &[&str]| {
        cli(dir)
            .args(["flake", cmd, "--system", "test-system"])
            .args(opts)
            .output()
            .unwrap()
    };
    let tree: Value = serde_json::from_str(&success(run("show", &["--json"]))).unwrap();
    assert_eq!(
        tree["inventory"]["packages"]["output"]["children"]["test-system"]["children"]["default"]
            ["derivation"]["name"],
        "hello"
    );
    assert!(success(run("show", &[])).contains("default: package"));
    assert!(success(run("check", &["--no-build"])).is_empty());
    let bad = run("check", &["--all-systems"]);
    assert!(!bad.status.success());
    assert!(String::from_utf8_lossy(&bad.stderr).contains("checks.other-system.broken"));
}

#[test]
fn shadow_verifies_eval_show_and_check() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    fs::write(
        dir.join("flake.nix"),
        "{outputs = {self}: { answer = 42; };}",
    )
    .unwrap();
    let reference = dir.join("reference");
    fs::write(&reference,"#!/bin/sh\ncase \"$4\" in eval) echo 42;; flake) if [ \"$5\" = show ]; then echo '{\"inventory\":{\"answer\":{\"unknown\":true}},\"version\":2}'; fi;; esac\n").unwrap();
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(&reference, fs::Permissions::from_mode(0o700)).unwrap();
    let run = |args: &[&str]| {
        cli(dir)
            .env_remove("NIX_RS_NATIVE")
            .env("NIX_RS_SHADOW", "eval,fetcher")
            .env("NIX_RS_BOOTSTRAP_NIX", &reference)
            .args(args)
            .output()
            .unwrap()
    };
    assert_eq!(success(run(&["eval", ".#answer"])), "42\n");
    assert!(success(run(&["flake", "show", "--json"])).contains("answer"));
    assert!(success(run(&["flake", "check", "--no-build"])).is_empty());
    fs::write(
        dir.join("flake.nix"),
        "{outputs = {self}: { answer = 43; };}",
    )
    .unwrap();
    let bad = run(&["eval", ".#answer"]);
    assert!(!bad.status.success());
    assert!(String::from_utf8_lossy(&bad.stderr).contains("shadow stdout mismatch"));
}

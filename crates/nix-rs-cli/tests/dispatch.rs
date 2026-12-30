#![forbid(unsafe_code)]
#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]

use serde_json::Value;
use std::{
    fs,
    os::unix::fs::PermissionsExt,
    path::Path,
    process::{Command, Output},
};

fn cli(dir: &Path) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_nix-rs"));
    cmd.current_dir(dir)
        .env("XDG_CACHE_HOME", dir.join("cache"))
        .env("NIX_RS_NO_BOOTSTRAP", "1")
        .env_remove("NIX_RS_NATIVE")
        .env_remove("NIX_RS_SHADOW")
        .env_remove("NIX_RS_TELEMETRY");
    cmd
}

fn ok(out: Output) -> String {
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).unwrap()
}

#[test]
fn values_global_arity_and_end_of_options() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    let out = cli(dir)
        .args([
            "--system",
            "test-system",
            "--max-jobs=2",
            "--option",
            "system",
            "other",
            "eval",
            "--impure",
            "--expr=builtins.currentSystem",
            "--raw",
        ])
        .output()
        .unwrap();
    assert_eq!(ok(out), "other");
    fs::write(dir.join("--help"), "data").unwrap();
    let out = cli(dir)
        .args([
            "hash",
            "--cores",
            "2",
            "file",
            "--type=sha256",
            "--",
            "--help",
        ])
        .output()
        .unwrap();
    assert_eq!(
        ok(out),
        format!("{}\n", nix_rs_core::Hash::sha256(b"data").to_sri())
    );
    let out = cli(dir)
        .args(["eval", "--raw", "--expr=\"--version\""])
        .output()
        .unwrap();
    assert_eq!(ok(out), "--version");
    for name in ["path-info", "develop", "run", "shell", "build", "eval"] {
        assert!(ok(cli(dir).args([name, "--version"]).output().unwrap()).starts_with("nix-rs "));
        assert!(ok(cli(dir).args([name, "--help"]).output().unwrap()).contains(name));
    }
}

const PACKAGES: &str = r#"let
  mk = name: derivation {
    inherit name; system = "x86_64-linux"; builder = "/bin/sh";
    args = [ "-c" ''printf '%s' "$name" > "$out"'' ];
  };
in builtins.trace "single-evaluation" {
    a = (mk "batch-a") // { meta = throw "optional"; };
    b = mk "batch-b";
}"#;

#[test]
fn flake_and_file_are_evaluated_once_per_batch_in_request_order() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    fs::write(
        dir.join("flake.nix"),
        format!("{{ outputs = {{ self }}: {PACKAGES}; }}"),
    )
    .unwrap();
    fs::write(dir.join("packages.nix"), PACKAGES).unwrap();
    let store = format!("--store={}", dir.join("root").display());
    let eval_store = format!("--eval-store={}", dir.join("eval-root").display());
    for name in ["build", "shell", "copy"] {
        for inputs in [vec![".#b", ".#a"], vec!["--file=packages.nix", "b", "a"]] {
            let mut cmd = cli(dir);
            cmd.args([&store, &eval_store])
                .arg(name)
                .args(["--no-sandbox", "--offline"])
                .args(inputs);
            match name {
                "build" => {
                    cmd.args(["--no-link", "--json"]);
                }
                "shell" => {
                    cmd.args([
                        "-c",
                        "/bin/sh",
                        "-c",
                        "printf '%s' \"$1\"",
                        "sh",
                        "--version",
                    ]);
                }
                _ => {
                    cmd.arg("--to").arg(dir.join("to")).arg("--no-check-sigs");
                }
            }
            let out = cmd.output().unwrap();
            let stderr = String::from_utf8_lossy(&out.stderr).to_string();
            let text = ok(out);
            assert_eq!(
                stderr.matches("trace: single-evaluation").count(),
                1,
                "{name}: {stderr}"
            );
            if name == "build" {
                let json: Value = serde_json::from_str(&text).unwrap();
                for (i, suffix) in ["batch-b", "batch-a"].into_iter().enumerate() {
                    let path = json[i]["outputs"]["out"].as_str().unwrap();
                    assert!(path.ends_with(suffix));
                    let drv = json[i]["drvPath"].as_str().unwrap().trim_start_matches('/');
                    for root in ["root", "eval-root"] {
                        assert!(dir.join(root).join(drv).is_file());
                    }
                    assert!(dir
                        .join("root")
                        .join(path.trim_start_matches('/'))
                        .is_file());
                    assert!(!dir
                        .join("eval-root")
                        .join(path.trim_start_matches('/'))
                        .exists());
                }
            } else if name == "shell" {
                assert_eq!(text, "--version");
            }
        }
    }
}

#[test]
fn derivation_copy_registers_transitive_drvs_without_building() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    let expr = r#"let mk = name: dep: derivation { inherit name dep; system = "x86_64-linux"; builder = "/does/not/exist"; }; in mk "top" (mk "middle" (mk "leaf" (builtins.toFile "src" "abc")))"#;
    ok(cli(dir)
        .args([
            "copy",
            "--derivation",
            "--offline",
            "--no-check-sigs",
            "--expr",
            expr,
            "--from",
        ])
        .arg(dir.join("src"))
        .arg("--to")
        .arg(dir.join("dst"))
        .output()
        .unwrap());
    let list = ok(cli(dir)
        .args(["path-info", "--all", "--store"])
        .arg(dir.join("dst"))
        .output()
        .unwrap());
    assert_eq!(list.lines().count(), 4, "{list}");
    for name in ["top.drv", "middle.drv", "leaf.drv", "src"] {
        assert!(list.lines().any(|path| path.ends_with(name)
            && dir.join("dst").join(path.trim_start_matches('/')).is_file()));
    }
}

#[test]
fn shadow_verifies_child_output_and_signal_exit_codes() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    fs::write(
        dir.join("profile"),
        r#"{"bashFunctions":{},"variables":{}}"#,
    )
    .unwrap();
    let reference = dir.join("reference");
    fs::write(&reference, "#!/bin/sh\nprintf expected\nexit 143\n").unwrap();
    fs::set_permissions(&reference, fs::Permissions::from_mode(0o755)).unwrap();
    let drv = r#"derivation { name="tool"; system="x86_64-linux"; builder="/bin/sh"; args=["-c" "echo x > $out"]; }"#;
    let app = r#"{type="app";program="/bin/sh";}"#;
    for args in [
        vec!["develop", "./profile", "-c", "/bin/sh"],
        vec![
            "shell",
            "--offline",
            "--no-sandbox",
            "--expr",
            drv,
            "-c",
            "/bin/sh",
        ],
        vec!["run", "--expr", app, "--"],
    ] {
        let invoke = |script: &str| {
            cli(dir)
                .env("NIX_RS_NO_BOOTSTRAP", "0")
                .env("NIX_RS_SHADOW", "build,eval")
                .env("NIX_RS_BOOTSTRAP_NIX", &reference)
                .args(&args)
                .args(["-c", script])
                .output()
                .unwrap()
        };
        let same = invoke("printf expected; kill -TERM $$");
        assert_eq!(
            same.status.code(),
            Some(143),
            "{args:?} {}",
            String::from_utf8_lossy(&same.stderr)
        );
        assert_eq!(same.stdout, b"expected");
        let bad = invoke("printf different; exit 143");
        assert!(String::from_utf8_lossy(&bad.stderr).contains("shadow stdout mismatch"));
        let bad = invoke("printf expected; exit 0");
        assert!(String::from_utf8_lossy(&bad.stderr).contains("shadow exit mismatch"));
    }
}

#[test]
fn custom_logical_store_and_isolated_root() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    let host = dir.join("host");
    let prefix = cli(dir)
        .env("NIX_STORE_DIR", &host)
        .args(["eval", "--raw", "--expr=builtins.storeDir"])
        .output()
        .unwrap();
    assert_eq!(ok(prefix), host.to_str().unwrap());
    let spec = format!(
        "local?root={}&store={}",
        dir.join("root").display(),
        host.display()
    );
    let expr = r#"derivation { name="tool"; system="x86_64-linux"; builder="/bin/sh"; args=["-c" "echo local > $out"]; }"#;
    let result = ok(cli(dir)
        .args([
            "build",
            "--no-link",
            "--offline",
            "--no-sandbox",
            "--store",
            &spec,
            "--json",
            "--expr",
            expr,
        ])
        .output()
        .unwrap());
    let json: Value = serde_json::from_str(&result).unwrap();
    let path = json[0]["outputs"]["out"].as_str().unwrap();
    assert!(Path::new(path).starts_with(&host));
    let physical = dir.join("root").join(path.trim_start_matches('/'));
    assert_eq!(fs::read_to_string(&physical).unwrap(), "local\n");
    fs::create_dir_all(&host).unwrap();
    fs::rename(&physical, path).unwrap();
    let isolated = cli(dir)
        .args([
            "shell",
            "--store",
            &spec,
            path,
            "-c",
            "/bin/sh",
            "-c",
            "echo leaked",
        ])
        .output()
        .unwrap();
    assert!(!isolated.status.success());
    assert!(isolated.stdout.is_empty());
}

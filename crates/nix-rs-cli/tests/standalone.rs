#![forbid(unsafe_code)]
#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]

use nix_rs_core::Hash;
use serde_json::Value;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::Command;

fn cli(dir: &Path) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_nix-rs"));
    cmd.env_clear()
        .current_dir(dir)
        .env("HOME", dir)
        .env("NIX_CONF_DIR", dir)
        .env("PATH", dir.join("empty"))
        .env("NIX_RS_NO_BOOTSTRAP", "1")
        .env(
            "NIX_RS_SHADOW",
            "hash,nar,derivation,eval,fetcher,store,build",
        );
    cmd
}

fn run(dir: &Path, args: &[&str]) -> Vec<u8> {
    let out = cli(dir).args(args).output().unwrap();
    assert!(
        out.status.success(),
        "{args:?}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    out.stdout
}

#[test]
fn standalone_never_probes_or_executes_bootstrap() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    let trap = dir.join("nix");
    fs::write(&trap, "#!/bin/sh\necho called >> invoked\nexit 99\n").unwrap();
    fs::set_permissions(&trap, fs::Permissions::from_mode(0o755)).unwrap();
    let invoke = |args: &[&str]| {
        cli(dir)
            .env("PATH", dir)
            .env("NIX_RS_BOOTSTRAP_NIX", &trap)
            .args(args)
            .output()
            .unwrap()
    };
    let status = invoke(&["internal", "status", "--json"]);
    let json: Value = serde_json::from_slice(&status.stdout).unwrap();
    assert_eq!(json["bootstrap_nix"], "disabled");
    assert!(json["subsystems"]
        .as_object()
        .unwrap()
        .values()
        .all(|v| v == "native"));
    assert!(invoke(&["--version"]).status.success());
    assert_eq!(invoke(&["eval", "--expr", "21 * 2"]).stdout, b"42\n");
    for args in [
        &["unknown"][..],
        &["nar", "ls"],
        &["build", "nixpkgs#hello"],
    ] {
        let out = invoke(args);
        assert!(!out.status.success());
        assert!(String::from_utf8_lossy(&out.stderr).contains("NIX_RS_NO_BOOTSTRAP=1"));
    }
    assert!(!dir.join("invoked").exists());
    let control = cli(dir)
        .env("NIX_RS_NO_BOOTSTRAP", "0")
        .env("PATH", dir)
        .arg("unknown")
        .status()
        .unwrap();
    assert_eq!(control.code(), Some(99));
}

#[test]
fn standalone_flake_build_and_inspection_with_empty_path() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    let system = nix_rs_eval::host_system();
    fs::write(
        dir.join("flake.nix"),
        r#"{
      outputs = { self }: {
        answer = 42;
        packages.SYSTEM.example = derivation {
          name = "standalone";
          system = "SYSTEM";
          builder = "/bin/sh";
          args = [ "-c" ''printf standalone > "$out"'' ];
        };
      };
    }"#
        .replace("SYSTEM", system),
    )
    .unwrap();
    assert_eq!(run(dir, &["eval", "path:.#answer"]), b"42\n");
    run(dir, &["flake", "check", "path:."]);
    let metadata: Value =
        serde_json::from_slice(&run(dir, &["flake", "metadata", "--json", "path:."])).unwrap();
    assert_eq!(metadata["locked"]["type"], "path");
    let show: Value =
        serde_json::from_slice(&run(dir, &["flake", "show", "--json", "path:."])).unwrap();
    assert_eq!(show["packages"][system]["example"]["name"], "standalone");
    let store = dir.join("root");
    let spec = store.to_str().unwrap();
    let result: Value = serde_json::from_slice(&run(
        dir,
        &[
            "build",
            "--store",
            spec,
            "--no-sandbox",
            "--offline",
            "--no-substitute",
            "--json",
            "path:.#example",
        ],
    ))
    .unwrap();
    let path = result[0]["outputs"]["out"].as_str().unwrap();
    let drv = result[0]["drvPath"].as_str().unwrap();
    let file = store.join(path.trim_start_matches('/'));
    let drv_file = store.join(drv.trim_start_matches('/'));
    assert_eq!(fs::read(dir.join("result")).unwrap(), b"standalone");
    let drvs = run(dir, &["derivation", "show", drv_file.to_str().unwrap()]);
    assert!(String::from_utf8(drvs).unwrap().contains("standalone"));
    assert_eq!(
        run(dir, &["hash", "file", file.to_str().unwrap()]),
        format!("{}\n", Hash::sha256(b"standalone").to_sri()).as_bytes()
    );
    let nar = run(dir, &["nar", "pack", file.to_str().unwrap()]);
    let hash = Hash::sha256(&nar).to_sri();
    assert_eq!(
        run(dir, &["hash", "path", file.to_str().unwrap()]),
        format!("{hash}\n").as_bytes()
    );
    let info: Value =
        serde_json::from_slice(&run(dir, &["path-info", "--json", "--store", spec, path])).unwrap();
    assert_eq!(info[path]["narHash"], hash);
    assert_eq!(info[path]["deriver"], drv);
}

#[test]
fn standalone_ssh_requests_rust_remote_server() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    let ssh = dir.join("ssh");
    fs::write(
        &ssh,
        "#!/bin/sh\nfor arg do echo \"$arg\"; done > arguments\nexit 1\n",
    )
    .unwrap();
    fs::set_permissions(&ssh, fs::Permissions::from_mode(0o755)).unwrap();
    let result = cli(dir)
        .env("NIX_RS_SSH", ssh)
        .args([
            "copy",
            "--from",
            "ssh://example",
            "--to",
            dir.to_str().unwrap(),
            "/nix/store/00000000000000000000000000000000-test",
        ])
        .output()
        .unwrap();
    assert!(!result.status.success());
    let args = fs::read_to_string(dir.join("arguments")).unwrap();
    assert!(args.contains("NIX_RS_NO_BOOTSTRAP=1 nix-rs internal serve"));
    assert!(!args.contains("nix-store"));
}

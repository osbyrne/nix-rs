#![forbid(unsafe_code)]
use nix_rs_core::Hash;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::process::Command;

fn cli() -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_nix-rs"));
    cmd.env_remove("NIX_RS_SHADOW")
        .env_remove("NIX_RS_NATIVE")
        .env_remove("NIX_RS_TELEMETRY")
        .env_remove("NIX_RS_TELEMETRY_LOG")
        .env("NIX_RS_BOOTSTRAP_NIX", "/does/not/exist");
    cmd
}

#[test]
fn defaults_need_no_bootstrap_and_both_aliases_match_the_path_hash() {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/native.rs");
    let run = |args: &[&str]| {
        let output = cli().args(args).arg(&path).output().unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        output.stdout
    };
    let bytes = run(&["nar", "dump-path"]);
    assert!(bytes.starts_with(b"\x0d\0\0\0\0\0\0\0nix-archive-1"));
    assert_eq!(bytes, run(&["nar", "pack"]));
    assert_eq!(
        run(&[
            "--extra-experimental-features",
            "nix-command flakes",
            "hash",
            "path"
        ]),
        format!("{}\n", Hash::sha256(&bytes).to_sri()).as_bytes()
    );
    let flat = Hash::sha512(&fs::read(path.as_path()).unwrap());
    assert_eq!(
        run(&["hash", "file", "--type", "sha512", "--base64", "--"]),
        format!("{}\n", flat.to_base64()).as_bytes()
    );
    assert_eq!(
        run(&["hash", "path", "--algo", "sha512", "--mode", "flat", "--format", "nix32"]),
        format!("{}\n", flat.to_base32()).as_bytes()
    );
}

#[test]
fn modes_are_selected_per_subsystem_with_native_taking_precedence() {
    let output = cli()
        .env("NIX_RS_SHADOW", "hash,nar")
        .env("NIX_RS_NATIVE", "hash")
        .args(["internal", "status", "--json"])
        .output()
        .unwrap();
    let status = String::from_utf8(output.stdout).unwrap();
    assert!(status.contains(r#""hash":"native""#));
    assert!(status.contains(r#""nar":"shadow""#));
    assert!(status.contains(r#""eval":"native""#));
    assert!(status.contains(r#""build":"passthrough""#));

    let output = cli()
        .env("NIX_RS_SHADOW", "hash,nar")
        .env("NIX_RS_NATIVE", "hash")
        .args([
            "--option",
            "foo",
            "nar",
            "hash",
            "file",
            "/dev/null",
            "/dev/null",
        ])
        .output()
        .unwrap();
    assert!(output.status.success());
    assert_eq!(
        output.stdout,
        format!("{}\n", Hash::sha256(b"").to_sri())
            .repeat(2)
            .as_bytes()
    );
}

#[test]
fn native_rejects_bad_options_and_paths_locally() {
    for args in [
        &["nar", "pack"][..],
        &["nar", "dump-path", ".", "."],
        &["hash", "file", "--type"],
        &["hash", "path", "--type", "bogus", "."],
        &["hash", "file", "."],
        &["hash", "path", "/does/not/exist"],
    ] {
        let output = cli().args(args).output().unwrap();
        assert_eq!(output.status.code(), Some(1));
        assert!(output.stdout.is_empty());
        assert!(!String::from_utf8_lossy(&output.stderr).contains("BOOTSTRAP"));
    }
}

#[test]
fn shadow_checks_contents_length_and_exit_status() {
    let root = std::env::temp_dir().join(format!("nix-rs-shadow-{}", std::process::id()));
    fs::create_dir(&root).unwrap();
    let bootstrap = root.join("reference");
    fs::write(
        &bootstrap,
        b"#!/bin/sh\nprintf '%s' \"$OUTPUT\"\nexit \"$CODE\"\n",
    )
    .unwrap();
    fs::set_permissions(&bootstrap, fs::Permissions::from_mode(0o700)).unwrap();
    let file = root.join("file");
    fs::write(&file, b"abc").unwrap();
    let expected = format!("{}\n", Hash::sha256(b"abc").to_hex());
    let run = |output: &str, code: &str| {
        cli()
            .env("NIX_RS_SHADOW", "hash,nar")
            .env("NIX_RS_BOOTSTRAP_NIX", &bootstrap)
            .env("OUTPUT", output)
            .env("CODE", code)
            .args(["hash", "file", "--base16"])
            .arg(&file)
            .output()
            .unwrap()
    };
    let ok = run(&expected, "0");
    assert!(ok.status.success());
    assert_eq!(ok.stdout, expected.as_bytes());
    for bad in [
        &expected[..10],
        &format!("{expected}extra"),
        &expected.replace('a', "X"),
    ] {
        let out = run(bad, "0");
        assert!(!out.status.success());
        assert!(String::from_utf8_lossy(&out.stderr).contains("shadow stdout mismatch"));
    }
    let out = run(&expected, "7");
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("shadow exit mismatch"));
    fs::remove_dir_all(&root).unwrap();
}

#[test]
fn show_matches_upstream_graph_without_bootstrap() {
    // nix derivation show --pretty -r "$(nix-instantiate ../nix-rs-core/tests/drvs/graph.nix)"
    let expected = include_str!("derivations.json");
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../nix-rs-core/tests/drvs");
    let paths = fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.extension().is_some_and(|ext| ext == "drv"))
        .collect::<Vec<_>>();
    let output = cli()
        .args([
            "--extra-experimental-features",
            "nix-command",
            "derivation",
            "show",
            "--pretty",
        ])
        .args(&paths)
        .arg(&paths[0])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(String::from_utf8(output.stdout).unwrap(), expected);

    let mut child = cli()
        .args(["derivation", "show", "--stdin", "--no-pretty"])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    {
        use std::io::Write;
        let mut stdin = child.stdin.take().unwrap();
        for path in &paths {
            writeln!(stdin, "{}^out", path.display()).unwrap();
        }
    }
    let output = child.wait_with_output().unwrap();
    assert!(output.status.success());
    let json: serde_json::Value = serde_json::from_str(expected).unwrap();
    assert_eq!(output.stdout, format!("{json}\n").as_bytes());
}

#[test]
fn show_rejects_bad_inputs_without_bootstrap() {
    for args in [
        &[][..],
        &["--expr", "1"],
        &["--type", "sha256"],
        &["missing.drv"],
        &["Cargo.toml"],
    ] {
        let output = cli()
            .args(["derivation", "show"])
            .args(args)
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(1));
        assert!(output.stdout.is_empty());
        assert!(!String::from_utf8_lossy(&output.stderr).contains("BOOTSTRAP"));
    }
}

use std::{fs, os::unix::fs::PermissionsExt, process::Command};

fn cli() -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_nix-rs"));
    cmd.env_remove("NIX_RS_SHADOW")
        .env_remove("NIX_RS_NATIVE")
        .env_remove("NIX_RS_TELEMETRY")
        .env_remove("NIX_RS_TELEMETRY_LOG")
        .env("NIX_RS_BOOTSTRAP_NIX", "/does/not/exist")
        .args([
            "--extra-experimental-features",
            "nix-command flakes",
            "eval",
        ]);
    cmd
}

#[test]
fn native_expressions_do_not_need_a_bootstrap() {
    for (flags, source, expected) in [
        (&[][..], "1 + 2 * 3 + (10 - 4)", "13\n"),
        (
            &["--json"],
            "{ a = 1; b = 2; } // { b = 20; c = [ 1 2 3 ]; }",
            "{\"a\":1,\"b\":20,\"c\":[1,2,3]}\n",
        ),
        (
            &["--json"],
            "let f = n: if n == 0 then 1 else n * f (n - 1); in f 10",
            "3628800\n",
        ),
        (
            &["--json"],
            "builtins.map (x: x * x) (builtins.genList (i: i + 1) 12)",
            "[1,4,9,16,25,36,49,64,81,100,121,144]\n",
        ),
        (
            &["--raw"],
            r#"let x = "nix-rs"; in "hello ${x} ${toString (6 * 7)}""#,
            "hello nix-rs 42",
        ),
        (
            &[],
            "with { x = 1; }; rec { y = x + 1; z = [ x y ]; }",
            "{ y = 2; z = [ 1 2 ]; }\n",
        ),
    ] {
        let out = cli()
            .env("NIX_RS_NATIVE", "eval")
            .args(flags)
            .args(["--expr", source])
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{source}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(out.stdout, expected.as_bytes());
    }
}

#[test]
fn native_errors_never_retry_with_bootstrap() {
    for source in [
        "let x = x; in x",
        "derivation {}",
        "1 +",
        "[ 1 (throw \"bad\") ]",
    ] {
        let out = cli()
            .env("NIX_RS_NATIVE", "eval")
            .args(["--expr", source, "--json"])
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(1));
        assert!(out.stdout.is_empty());
        assert!(!String::from_utf8_lossy(&out.stderr).contains("BOOTSTRAP"));
    }
}

#[test]
fn shadow_checks_reference_bytes_and_reports_passthrough_separately() {
    let root = std::env::temp_dir().join(format!("nix-rs-eval-{}", std::process::id()));
    fs::create_dir(&root).unwrap();
    let reference = root.join("reference");
    fs::write(&reference, "#!/bin/sh\necho 7\n").unwrap();
    fs::set_permissions(&reference, fs::Permissions::from_mode(0o700)).unwrap();
    let run = |source: &str, mode: &str| {
        cli()
            .env("NIX_RS_BOOTSTRAP_NIX", &reference)
            .env("NIX_RS_TELEMETRY", "1")
            .env("NIX_RS_SHADOW", mode)
            .args(["--json", "--expr", source])
            .output()
            .unwrap()
    };
    let ok = run("1 + 2 * 3", "eval");
    assert!(ok.status.success());
    assert_eq!(ok.stdout, b"7\n");
    assert!(String::from_utf8_lossy(&ok.stderr).contains(r#""mode":"shadow""#));
    for source in ["6", "let derivation = 1; in derivation", r#""derivation""#] {
        let mismatch = run(source, "eval");
        assert!(!mismatch.status.success());
        assert!(String::from_utf8_lossy(&mismatch.stderr).contains("shadow stdout mismatch"));
    }
    for (source, mode) in [("6", ""), ("derivation {}", "eval")] {
        let out = run(source, mode);
        assert!(out.status.success());
        assert_eq!(out.stdout, b"7\n");
        assert!(String::from_utf8_lossy(&out.stderr).contains(r#""mode":"passthrough""#));
    }
    fs::remove_dir_all(&root).unwrap();
}

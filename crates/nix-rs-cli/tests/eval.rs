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
fn native_expressions_default_without_bootstrap() {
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
        (
            &["--raw"],
            r#"(derivation { name = "oracle-pure-drv"; system = "x86_64-linux"; builder = "/bin/sh"; args = [ "-c" "echo ok > $out" ]; }).drvPath"#,
            "/nix/store/fqjyi4zp944n883hxxzm4r533jdc5r5p-oracle-pure-drv.drv",
        ),
        (
            &["--raw"],
            r#"(derivation { name = "oracle-pure-drv"; system = "x86_64-linux"; builder = "/bin/sh"; args = [ "-c" "echo ok > $out" ]; }).outPath"#,
            "/nix/store/kh4xbs9klyqwnshnqcyg8ai2n86v2ps2-oracle-pure-drv",
        ),
        (
            &["--json"],
            "builtins.foldl' (acc: x: acc + x) 0 (builtins.filter (x: x > 2) [ 1 2 3 4 ])",
            "7\n",
        ),
    ] {
        let out = cli().args(flags).args(["--expr", source]).output().unwrap();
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
        "(derivation {}).drvPath",
        "1 +",
        "[ 1 (throw \"bad\") ]",
    ] {
        let out = cli()
            .args(["--expr", source, "--json"])
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(1));
        assert!(out.stdout.is_empty());
        assert!(!String::from_utf8_lossy(&out.stderr).contains("BOOTSTRAP"));
    }
}

#[test]
fn shadow_checks_reference_bytes_and_installables_stay_passthrough() {
    let root = std::env::temp_dir().join(format!("nix-rs-eval-{}", std::process::id()));
    let _ = fs::remove_dir_all(&root);
    fs::create_dir(&root).unwrap();
    let reference = root.join("reference");
    fs::write(&reference, "#!/bin/sh\necho 7\n").unwrap();
    fs::set_permissions(&reference, fs::Permissions::from_mode(0o700)).unwrap();
    let run_expr = |source: &str, mode: &str| {
        cli()
            .env("NIX_RS_BOOTSTRAP_NIX", &reference)
            .env("NIX_RS_TELEMETRY", "1")
            .env("NIX_RS_SHADOW", mode)
            .args(["--json", "--expr", source])
            .output()
            .unwrap()
    };
    let ok = run_expr("1 + 2 * 3", "eval");
    assert!(ok.status.success());
    assert_eq!(ok.stdout, b"7\n");
    assert!(String::from_utf8_lossy(&ok.stderr).contains(r#""mode":"shadow""#));
    for source in ["6", "let derivation = 1; in derivation", r#""derivation""#] {
        let mismatch = run_expr(source, "eval");
        assert!(!mismatch.status.success());
        assert!(String::from_utf8_lossy(&mismatch.stderr).contains("shadow stdout mismatch"));
    }
    // Non-expression installables and --impure remain passthrough.
    for extra in [&["nixpkgs#hello"][..], &["--impure", "--expr", "6"][..]] {
        let out = cli()
            .env("NIX_RS_BOOTSTRAP_NIX", &reference)
            .env("NIX_RS_TELEMETRY", "1")
            .args(extra)
            .output()
            .unwrap();
        assert!(out.status.success());
        assert_eq!(out.stdout, b"7\n");
        assert!(String::from_utf8_lossy(&out.stderr).contains(r#""mode":"passthrough""#));
    }
    fs::remove_dir_all(&root).unwrap();
}

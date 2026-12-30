#![forbid(unsafe_code)]
#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]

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
    // Flake installables remain passthrough.
    {
        let extra = &["nixpkgs#hello"][..];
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
    // --impure --expr, -I, and --file now execute natively.
    let expr_file = root.join("expr.nix");
    fs::write(&expr_file, "let x = 6; in x + 1\n").unwrap();
    for extra in [
        vec!["--impure", "--json", "--expr", "1 + 2 * 3"],
        vec!["--impure", "--json", "--file", expr_file.to_str().unwrap()],
    ] {
        let out = cli()
            .env("NIX_RS_TELEMETRY", "1")
            .args(&extra)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "native impure/file failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(out.stdout, b"7\n");
        assert!(String::from_utf8_lossy(&out.stderr).contains(r#""mode":"native""#));
    }
    fs::remove_dir_all(&root).unwrap();
}

#[test]
fn real_nixpkgs_lib_matches_upstream_nix_byte_for_byte() {
    let nix_bin = ["/run/current-system/sw/bin/nix", "/nix/var/nix/profiles/default/bin/nix"]
        .into_iter()
        .find(|p| std::path::Path::new(p).is_file());
    let Some(nix_bin) = nix_bin else {
        return;
    };
    let probe = Command::new(nix_bin)
        .args(["eval", "--impure", "--raw", "--expr", "<nixpkgs/lib>"])
        .output();
    let Ok(probe) = probe else { return };
    if !probe.status.success() {
        return;
    }
    // `nix-rs-eval` intentionally rejects trailing commas in lambda pattern
    // formals (P8-06), while current nixpkgs still contains them. Normalize a
    // temporary copy of the library so the semantic comparison still runs.
    let source_lib = std::path::PathBuf::from(
        String::from_utf8_lossy(&probe.stdout).trim().to_string(),
    );
    let fixture = tempfile::tempdir().unwrap();
    copy_sanitized(&source_lib, &fixture.path().join("lib"));
    let nix_path = format!("nixpkgs={}", fixture.path().display());

    let cases: &[(&str, &str)] = &[
        (
            "trivial",
            r#"let lib = import <nixpkgs/lib>; in {
              id = lib.id 42;
              pipe = lib.pipe 2 [ (x: x + 3) (x: x * 4) toString ];
              mod = [ (lib.mod 10 3) (lib.mod (-10) 3) ];
              bit = [ (lib.bitAnd 14 7) (lib.bitOr 8 4) (lib.bitXor 15 6) (lib.bitNot 0) ];
              hex = [ (lib.toHexString 255) (lib.fromHexString "0xff") (lib.fromHexString "deadbeef") ];
              ceilFloor = [ (lib.ceil 1.2) (lib.ceil (-1.2)) (lib.floor 1.8) (lib.floor (-1.8)) ];
              isFn = [ (lib.isFunction (x: x)) (lib.isFunction { __functor = s: x: x; }) (lib.isFunction 1) ];
              fArgs = lib.functionArgs (lib.setFunctionArgs (x: x) { a = false; b = true; });
              closure = lib.genericClosure { startSet = [ { key = 4; } ]; operator = x: if x.key <= 0 then [] else [ { key = x.key - 1; } { key = x.key - 2; } ]; };
              version = lib.version;
            }"#,
        ),
        (
            "fixedPoints",
            r#"let lib = import <nixpkgs/lib>; in {
              fix = lib.fix (self: { a = 1; b = self.a + 2; c = self.b * 3; });
              converge = lib.converge (x: if x < 10 then x + 1 else x) 0;
              ext = let b = lib.makeExtensible (s: { a = 1; b = s.a + 1; }); e = b.extend (f: p: { a = 10; c = f.b + p.b; }); in { inherit (e) a b c; };
            }"#,
        ),
        (
            "attrsets",
            r#"let lib = import <nixpkgs/lib>; in {
              byPath = [ (lib.attrByPath ["a" "b"] 9 { a.b = 1; }) (lib.hasAttrByPath ["a" "c"] { a.b = 1; }) ];
              setPath = lib.setAttrByPath ["a" "b" "c"] 42;
              filter = lib.filterAttrs (n: v: v > 1) { a = 1; b = 2; c = 3; };
              map = lib.mapAttrs (n: v: "${n}:${toString v}") { a = 1; b = 2; };
              zip = lib.zipAttrsWith (n: vs: lib.foldl' builtins.add 0 vs) [ { a = 1; b = 2; } { a = 10; c = 3; } ];
              recUpd = lib.recursiveUpdate { a = { x = 1; y = 2; }; } { a = { y = 20; z = 30; }; };
              cat = lib.catAttrs "x" [ { x = 1; } { y = 2; } { x = 3; } ];
              inter = lib.intersectAttrs { a = 1; b = 2; } { b = 20; c = 30; };
              cart = lib.cartesianProduct { a = [1 2]; b = ["x" "y"]; };
            }"#,
        ),
        (
            "lists",
            r#"let lib = import <nixpkgs/lib>; in {
              flatten = lib.flatten [1 [2 [3 4] []] 5];
              sort = lib.sort (a: b: a < b) [5 2 8 1 9 1 3];
              natSort = lib.naturalSort ["foo10" "foo2" "foo1" "bar20" "bar3"];
              part = lib.partition (x: x > 2) [1 2 3 4 5];
              grp = lib.groupBy (x: if x > 2 then "hi" else "lo") [1 2 3 4];
              topo = lib.toposort (a: b: a < b) [3 1 4 2];
              uniq = [ (lib.unique [1 2 1 3 2]) (lib.uniqueStrings ["b" "a" "b" "c"]) ];
              range = lib.range 3 7;
              elem = [ (lib.elem 2 [1 2 3]) (lib.elem 9 [1 2 3]) ];
            }"#,
        ),
        (
            "strings",
            r#"let lib = import <nixpkgs/lib>; in {
              case = [ (lib.toLower "HeLLo") (lib.toUpper "HeLLo") (lib.toCamelCase "foo-bar_baz") ];
              trim = lib.trim "  \t\n hello \n ";
              split = [ (lib.splitString "." "a.b..c") (lib.split "([0-9]+)" "a1b22c") ];
              match = lib.match "([0-9]+)-([a-z]+)" "42-nix";
              replace = lib.replaceStrings ["a" "b"] ["1" "2"] "abca";
              drv = [ (lib.getName "hello-2.12.1") (lib.getVersion "hello-2.12.1") (lib.parseDrvName "gcc-14.2.0-rc1") ];
              sanitize = lib.strings.sanitizeDerivationName "...foo/bar baz!@#";
              searchPath = lib.makeSearchPath "bin" ["/a" "/b"];
            }"#,
        ),
        (
            "versions_and_toml",
            r#"let lib = import <nixpkgs/lib>; in {
              majorMinor = lib.versions.majorMinor "1.2.3";
              pad = lib.versions.pad 3 "1.2";
              older = [ (lib.versionOlder "1.0pre1" "1.0") (lib.versionOlder "1.2" "1.10") ];
              atLeast = [ (lib.versionAtLeast "2.18" "2.18") (lib.versionAtLeast "2.17" "2.18") ];
              minMissing = (import <nixpkgs/lib/minfeatures.nix>).missing;
              tryOk = lib.tryEval (1 + 2);
              tryFail = lib.tryEval (throw "boom");
              toml = lib.fromTOML "a = 1\n[s]\nb = [true, \"hi\"]\n";
            }"#,
        ),
    ];

    for (name, expr) in cases {
        let ref_out = Command::new(nix_bin)
            .env("NIX_PATH", &nix_path)
            .args([
                "--extra-experimental-features",
                "nix-command flakes",
                "eval",
                "--impure",
                "--json",
                "--expr",
                expr,
            ])
            .output()
            .unwrap();
        assert!(
            ref_out.status.success(),
            "upstream nix failed on {name}: {}",
            String::from_utf8_lossy(&ref_out.stderr)
        );
        let got_out = cli()
            .env("NIX_PATH", &nix_path)
            .args(["--impure", "--json", "--expr", expr])
            .output()
            .unwrap();
        assert!(
            got_out.status.success(),
            "nix-rs failed on {name}: {}",
            String::from_utf8_lossy(&got_out.stderr)
        );
        assert_eq!(
            got_out.stdout,
            ref_out.stdout,
            "byte-for-byte mismatch on {name}:\n  nix:    {}\n  nix-rs: {}",
            String::from_utf8_lossy(&ref_out.stdout),
            String::from_utf8_lossy(&got_out.stdout)
        );
    }
}


fn sanitize_nix(source: &str) -> String {
    use nix_rs_eval::lexer::{Lexer, TokenKind};
    let tokens: Vec<_> = Lexer::new(source).map(|token| token.unwrap()).collect();
    let mut drop = vec![false; source.len()];
    for pair in tokens.windows(2) {
        if pair[0].kind == TokenKind::Comma && pair[1].kind == TokenKind::RBrace {
            drop[pair[0].span.start as usize..pair[0].span.end as usize].fill(true);
        }
    }
    source
        .char_indices()
        .filter_map(|(index, ch)| {
            if drop[index] {
                None
            } else {
                Some(ch)
            }
        })
        .collect()
}

fn copy_sanitized(source: &std::path::Path, target: &std::path::Path) {
    fs::create_dir_all(target).unwrap();
    for entry in fs::read_dir(source).unwrap() {
        let entry = entry.unwrap();
        let path = entry.path();
        let dest = target.join(entry.file_name());
        if path.is_dir() {
            copy_sanitized(&path, &dest);
        } else {
            let bytes = fs::read(&path).unwrap();
            if path.extension().is_some_and(|ext| ext == "nix") {
                let text = String::from_utf8(bytes).unwrap();
                fs::write(&dest, sanitize_nix(&text)).unwrap();
            } else {
                fs::write(&dest, bytes).unwrap();
            }
        }
    }
}

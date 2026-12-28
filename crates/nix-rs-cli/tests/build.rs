use std::fs;
use std::path::Path;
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
#[cfg(target_os = "linux")]
fn native_build_cli_realizes_drv_matches_upstream_and_registers_path_info() {
    let nix_inst = Path::new("/run/current-system/sw/bin/nix-instantiate");
    let nix_bin = Path::new("/run/current-system/sw/bin/nix");
    if !nix_inst.is_file() || !nix_bin.is_file() {
        return;
    }

    let expr = r#"
derivation {
  name = "nix-rs-cli-p5-test";
  system = "x86_64-linux";
  builder = "/bin/sh";
  args = [ "-e" "-c" "printf 'built-by-nix-rs-sandbox\n' > \"$out\"" ];
}
"#;
    let inst = Command::new(nix_inst)
        .args(["--expr", expr])
        .output()
        .unwrap();
    assert!(
        inst.status.success(),
        "{}",
        String::from_utf8_lossy(&inst.stderr)
    );
    let drv_path = String::from_utf8(inst.stdout).unwrap().trim().to_owned();

    let drv_target = format!("{drv_path}^out");

    // Upstream reference build
    let upstream = Command::new(nix_bin)
        .args([
            "--extra-experimental-features",
            "nix-command",
            "build",
            "--no-link",
            "--print-out-paths",
            &drv_target,
        ])
        .output()
        .unwrap();
    assert!(
        upstream.status.success(),
        "{}",
        String::from_utf8_lossy(&upstream.stderr)
    );
    let upstream_out_path = String::from_utf8(upstream.stdout).unwrap().trim().to_owned();

    // Native nix-rs build into isolated local store root WITHOUT bootstrap nix!
    let tmp = std::env::temp_dir().join(format!("nix-rs-cli-build-{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp);
    fs::create_dir_all(&tmp).unwrap();
    let store_root = tmp.join("store-root");
    let out_link = tmp.join("my-result");

    let build = cli()
        .env("NIX_RS_NATIVE", "build")
        .args([
            "build",
            "--store",
            &format!("local?root={}", store_root.display()),
            "--rebuild",
            "--print-out-paths",
            "--out-link",
            out_link.to_str().unwrap(),
            &drv_target,
        ])
        .output()
        .unwrap();
    assert!(
        build.status.success(),
        "nix-rs build failed: {}",
        String::from_utf8_lossy(&build.stderr)
    );
    let native_out_path = String::from_utf8(build.stdout).unwrap().trim().to_owned();
    assert_eq!(native_out_path, upstream_out_path);

    // Check symlink target and bit-for-bit content equivalence.
    let link_target = fs::read_link(&out_link).unwrap();
    assert_eq!(
        fs::read(&link_target).unwrap(),
        fs::read(&upstream_out_path).unwrap()
    );

    // Check `--json` output format (re-running hits cache / skips cleanly).
    let json_build = cli()
        .env("NIX_RS_NATIVE", "build")
        .args([
            "build",
            "--store",
            &format!("local?root={}", store_root.display()),
            "--no-link",
            "--json",
            &drv_target,
        ])
        .output()
        .unwrap();
    assert!(
        json_build.status.success(),
        "{}",
        String::from_utf8_lossy(&json_build.stderr)
    );
    let parsed: serde_json::Value = serde_json::from_slice(&json_build.stdout).unwrap();
    assert_eq!(parsed[0]["drvPath"], drv_path);
    assert_eq!(parsed[0]["outputs"]["out"], upstream_out_path);

    // Check native `path-info` reads our registered output from local SQLite DB!
    let pi = cli()
        .args([
            "path-info",
            "--store",
            &format!("local?root={}", store_root.display()),
            "--json",
            &native_out_path,
        ])
        .output()
        .unwrap();
    assert!(
        pi.status.success(),
        "path-info failed: {}",
        String::from_utf8_lossy(&pi.stderr)
    );
    let pi_json: serde_json::Value = serde_json::from_slice(&pi.stdout).unwrap();
    let entry = pi_json
        .get(&upstream_out_path)
        .unwrap_or_else(|| panic!("expected path-info entry for {upstream_out_path}, got {pi_json}"));
    assert_eq!(entry["deriver"], drv_path);
    assert!(entry["narHash"].as_str().unwrap().starts_with("sha256-"));

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn build_cli_keeps_default_and_flake_installables_passthrough() {
    // Without NIX_RS_NATIVE=build, build attempts bootstrap nix.
    let out = cli()
        .args(["build", "/nix/store/0123456789abcdfghijklmnpqrsvwxyz-foo.drv"])
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("NIX_RS_BOOTSTRAP_NIX"));

    // Even with NIX_RS_NATIVE=build, flake installables stay passthrough.
    let out = cli()
        .env("NIX_RS_NATIVE", "build")
        .args(["build", "nixpkgs#hello"])
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("NIX_RS_BOOTSTRAP_NIX"));
}

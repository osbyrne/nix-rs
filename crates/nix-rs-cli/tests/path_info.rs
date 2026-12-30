#![forbid(unsafe_code)]
#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]

use serde_json::{json, Value};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

struct Fixture {
    root: PathBuf,
    state_dir: PathBuf,
}

impl Fixture {
    fn new(tag: &str) -> Self {
        static SEQ: AtomicUsize = AtomicUsize::new(0);
        let seq = SEQ.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!(
            "nix-rs-cli-pathinfo-{tag}-{}-{seq}-{nanos}",
            std::process::id()
        ));
        let state_dir = root.join("nix/var/nix");
        fs::create_dir_all(state_dir.join("db")).unwrap();
        Self { root, state_dir }
    }

    fn db_path(&self) -> PathBuf {
        self.state_dir.join("db/db.sqlite")
    }

    fn cli(&self) -> Command {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_nix-rs"));
        cmd.env_remove("NIX_RS_SHADOW")
            .env_remove("NIX_RS_NATIVE")
            .env_remove("NIX_RS_TELEMETRY")
            .env_remove("NIX_RS_TELEMETRY_LOG")
            .env("NIX_RS_BOOTSTRAP_NIX", "/does/not/exist")
            .env("NIX_STATE_DIR", &self.state_dir)
            .env("NIX_STORE_DIR", "/nix/store");
        cmd
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn seed_db(db_path: &Path) -> (String, String, String, String) {
    let p_base = "/nix/store/001gp43bjqzx60cg345n2slzg7131za8-base-lib".to_owned();
    let p_app = "/nix/store/b73y9yv0x5h126dv8cbw4xgvfziwaizy-app-1.0".to_owned();
    let p_drv = "/nix/store/p3vqrxy4h1dfrq7b2r9jaicvzy65r8yx-app-1.0.drv".to_owned();
    let p_missing = "/nix/store/00000000000000000000000000000000-nonexistent".to_owned();

    // Populate using Python's stdlib sqlite3 so nix-rs-cli tests don't pull rusqlite directly.
    let script = r#"
import sqlite3, sys
db, p_base, p_app, p_drv = sys.argv[1:5]
c = sqlite3.connect(db)
c.execute("PRAGMA journal_mode=WAL")
c.executescript("""
CREATE TABLE ValidPaths (
    id               integer primary key autoincrement not null,
    path             text unique not null,
    hash             text not null,
    registrationTime integer not null,
    deriver          text,
    narSize          integer,
    ultimate         integer,
    sigs             text,
    ca               text
);
CREATE TABLE Refs (
    referrer  integer not null,
    reference integer not null,
    primary key (referrer, reference)
);
""")
c.execute(
    "INSERT INTO ValidPaths (id, path, hash, registrationTime, deriver, narSize, ultimate, sigs, ca) VALUES (?,?,?,?,?,?,?,?,?)",
    (1, p_base, "sha256:22d2d6bf720bb8445fcbf4be6e0dbe82e01f1d7c6075685d9ef686cc58148083", 1700000001, None, 1656, 0, None, "fixed:r:sha256:10w02iccr1pnkrfnhxb0ghfizq42pq6nxgplrdgl9f0bfazxdli2")
)
c.execute(
    "INSERT INTO ValidPaths (id, path, hash, registrationTime, deriver, narSize, ultimate, sigs, ca) VALUES (?,?,?,?,?,?,?,?,?)",
    (2, p_app, "sha256:1ee86d97b44c8338cf3c9f148dce879de01b5a08f48d85c2a2bcbe1c5a0a1787", 1700000002, p_drv, 62520, 1, "cache.example-1:sigB cache.example-0:sigA", None)
)
c.execute("INSERT INTO Refs VALUES (1, 1)")
c.execute("INSERT INTO Refs VALUES (2, 1)")
c.commit()
c.close()
"#;
    let status = Command::new("python3")
        .args(["-c", script])
        .args([db_path.to_str().unwrap(), &p_base, &p_app, &p_drv])
        .status()
        .unwrap();
    assert!(status.success());
    (p_base, p_app, p_drv, p_missing)
}

#[test]
fn store_subsystem_defaults_to_native_and_supports_shadow_override() {
    let f = Fixture::new("status");
    let out = f.cli().args(["internal", "status", "--json"]).output().unwrap();
    assert!(out.status.success());
    let status = String::from_utf8(out.stdout).unwrap();
    assert!(status.contains(r#""store":"native""#), "got {status}");

    let out = f
        .cli()
        .env("NIX_RS_SHADOW", "path-info")
        .args(["internal", "status", "--json"])
        .output()
        .unwrap();
    assert!(out.status.success());
    let status = String::from_utf8(out.stdout).unwrap();
    assert!(status.contains(r#""store":"shadow""#), "got {status}");
}

#[test]
fn native_path_info_json_formats_recursive_closure_and_plain_output() {
    let f = Fixture::new("synthetic");
    let (p_base, p_app, p_drv, p_missing) = seed_db(&f.db_path());

    // 1. JSON v1 with --recursive --closure-size and a missing path.
    let out = f
        .cli()
        .args([
            "--extra-experimental-features",
            "nix-command",
            "path-info",
            "--json",
            "-r",
            "--closure-size",
            &p_app,
            &p_missing,
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let v1: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v1[&p_missing], Value::Null);
    assert_eq!(v1[&p_base]["narSize"], 1656);
    assert_eq!(v1[&p_base]["closureSize"], 1656);
    assert_eq!(
        v1[&p_base]["narHash"],
        "sha256-ItLWv3ILuERfy/S+bg2+guAfHXxgdWhdnvaGzFgUgIM="
    );
    assert_eq!(
        v1[&p_base]["ca"],
        "fixed:r:sha256:10w02iccr1pnkrfnhxb0ghfizq42pq6nxgplrdgl9f0bfazxdli2"
    );
    assert_eq!(v1[&p_app]["narSize"], 62520);
    assert_eq!(v1[&p_app]["closureSize"], 64176);
    assert_eq!(v1[&p_app]["deriver"], p_drv);
    assert_eq!(v1[&p_app]["ultimate"], true);
    assert_eq!(
        v1[&p_app]["signatures"],
        json!(["cache.example-0:sigA", "cache.example-1:sigB"])
    );
    assert_eq!(v1[&p_app]["references"], json!([p_base]));
    assert_eq!(v1[&p_app]["version"], 1);
    assert!(v1[&p_app].get("provenance").is_none());

    // 2. JSON v2 and v3 envelopes with structured CA and signatures.
    let out = f
        .cli()
        .args(["path-info", "--json", "--json-format", "2", &p_base])
        .output()
        .unwrap();
    assert!(out.status.success());
    let v2: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v2["version"], 2);
    assert_eq!(v2["storeDir"], "/nix/store");
    let base_entry = &v2["info"]["001gp43bjqzx60cg345n2slzg7131za8-base-lib"];
    assert_eq!(
        base_entry["ca"],
        json!({
            "hash": "sha256-ItLWv3ILuERfy/S+bg2+guAfHXxgdWhdnvaGzFgUgIM=",
            "method": "nar"
        })
    );

    let out = f
        .cli()
        .args(["path-info", "--json", "--json-format", "3", &p_app])
        .output()
        .unwrap();
    assert!(out.status.success());
    let v3: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v3["version"], 3);
    assert_eq!(
        v3["info"]["b73y9yv0x5h126dv8cbw4xgvfziwaizy-app-1.0"]["signatures"],
        json!([
            {"keyName": "cache.example-0", "sig": "sigA"},
            {"keyName": "cache.example-1", "sig": "sigB"}
        ])
    );

    // 3. Plain text with -r -s -S -h --sigs (aligned, topo-sorted).
    let out = f
        .cli()
        .args(["path-info", "-r", "-s", "-S", "-h", "--sigs", &p_app])
        .output()
        .unwrap();
    assert!(out.status.success());
    let lines: Vec<String> = String::from_utf8(out.stdout)
        .unwrap()
        .lines()
        .map(str::to_owned)
        .collect();
    assert_eq!(lines.len(), 2);
    assert_eq!(
        lines[0],
        format!(
            "{p_base}\t   1.6 KiB\t   1.6 KiB\tca:fixed:r:sha256:10w02iccr1pnkrfnhxb0ghfizq42pq6nxgplrdgl9f0bfazxdli2"
        )
    );
    assert_eq!(
        lines[1],
        format!(
            "{p_app} \t  61.1 KiB\t  62.7 KiB\tultimate cache.example-0:sigA cache.example-1:sigB"
        )
    );

    // 4. --all and --store local?root=...
    let out = f
        .cli()
        .env_remove("NIX_STATE_DIR")
        .args([
            "path-info",
            "--store",
            &format!("local?root={}", f.root.display()),
            "--all",
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        String::from_utf8(out.stdout).unwrap(),
        format!("{p_base}\n{p_app}\n")
    );

    // 5. --stdin
    let mut child = f
        .cli()
        .args(["path-info", "--stdin"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    {
        use std::io::Write;
        let mut stdin = child.stdin.take().unwrap();
        writeln!(stdin, "{p_app} {p_base}").unwrap();
    }
    let out = child.wait_with_output().unwrap();
    assert!(out.status.success());
    assert_eq!(
        String::from_utf8(out.stdout).unwrap(),
        format!("{p_base}\n{p_app}\n")
    );

    // 6. Plain text rejects missing path; unsupported inputs fail locally.
    let out = f.cli().args(["path-info", &p_missing]).output().unwrap();
    assert_eq!(out.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&out.stderr).contains("is not valid"));

    for bad in [
        &[][..],
        &["nixpkgs#hello"],
        &["--store", "https://cache.nixos.org/", &p_base],
        &["--json-format", "9", "--json", &p_base],
    ] {
        let out = f.cli().arg("path-info").args(bad).output().unwrap();
        assert_eq!(out.status.code(), Some(1), "expected failure for {bad:?}");
        assert!(out.stdout.is_empty());
        assert!(!String::from_utf8_lossy(&out.stderr).contains("BOOTSTRAP"));
    }
}

#[test]
fn shadow_detects_mismatched_path_info() {
    let f = Fixture::new("shadow-fail");
    let (p_base, _, _, _) = seed_db(&f.db_path());
    let reference = f.root.join("fake-nix");
    fs::write(&reference, "#!/bin/sh\necho '{\"wrong\":true}'\n").unwrap();
    fs::set_permissions(&reference, fs::Permissions::from_mode(0o700)).unwrap();

    let out = f
        .cli()
        .env("NIX_RS_SHADOW", "store")
        .env("NIX_RS_BOOTSTRAP_NIX", &reference)
        .args(["path-info", "--json", &p_base])
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("shadow stdout mismatch"));
}

#[test]
fn shadow_verify_matches_live_upstream_nix_byte_for_byte() {
    if !Path::new("/nix/var/nix/db/db.sqlite").exists() {
        return;
    }
    let nix_bin = ["/run/current-system/sw/bin/nix", "/nix/var/nix/profiles/default/bin/nix"]
        .into_iter()
        .find(|p| Path::new(p).is_file());
    let Some(nix_bin) = nix_bin else {
        return;
    };

    // Sample a diverse set of live store paths directly via LocalStoreReader.
    let reader = nix_rs_store::LocalStoreReader::open_default().unwrap();
    let all = reader.query_all_valid_paths().unwrap();
    if all.is_empty() {
        return;
    }
    let sample: Vec<String> = all.iter().take(6).map(|p| p.as_str().to_owned()).collect();
    let first = sample[0].clone();
    let missing = "/nix/store/00000000000000000000000000000000-nonexistent".to_owned();

    // Find a path with non-empty references for recursive + closure-size verification.
    let with_refs = all
        .iter()
        .take(200)
        .find_map(|p| {
            let info = reader.query_path_info(p).ok()??;
            if !info.references.is_empty() {
                Some(p.as_str().to_owned())
            } else {
                None
            }
        })
        .unwrap_or_else(|| first.clone());

    let run_shadow = |args: &[&str]| {
        let out = Command::new(env!("CARGO_BIN_EXE_nix-rs"))
            .env_remove("NIX_RS_NATIVE")
            .env_remove("NIX_RS_TELEMETRY")
            .env("NIX_RS_SHADOW", "store")
            .env("NIX_RS_BOOTSTRAP_NIX", nix_bin)
            .args(["--extra-experimental-features", "nix-command", "path-info"])
            .args(args)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "shadow verify failed for {args:?}: stderr={}",
            String::from_utf8_lossy(&out.stderr)
        );
    };

    let sample_refs: Vec<&str> = sample.iter().map(String::as_str).collect();
    let mut json_v1 = vec!["--json"];
    json_v1.extend_from_slice(&sample_refs);
    run_shadow(&json_v1);

    run_shadow(&["--json", "--json-format", "1", "--closure-size", &with_refs]);
    run_shadow(&["--json", "--json-format", "2", "--closure-size", &with_refs]);
    run_shadow(&["--json", "--json-format", "3", &with_refs]);
    run_shadow(&["--json", "--pretty", &first]);
    run_shadow(&["--json", "-r", "--closure-size", &with_refs]);
    run_shadow(&["--json", "--json-format", "1", &first, &missing]);
    run_shadow(&["--json", "--json-format", "2", &first, &missing]);
    run_shadow(&["-r", &with_refs]);
    run_shadow(&["-r", "-s", "-S", "-h", "--sigs", &with_refs]);
    if Path::new("/run/current-system").exists() {
        run_shadow(&["/run/current-system"]);
        run_shadow(&["-s", "-S", "-h", "/run/current-system"]);
    }
}

#![cfg_attr(
    test,
    allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::field_reassign_with_default
    )
)]

#[cfg(target_os = "linux")]
use nix_rs_build::BuildEvent;
use nix_rs_build::{
    hash_nar_with_size, BuildConfig, BuildError, BuildScheduler, BuildTarget, LocalBuildStore,
    SandboxMode,
};
use nix_rs_core::{
    derivation::{
        ContentAlgorithm, ContentIngestionMethod, Derivation, HashModulo, Input,
        Output as DrvOutput,
    },
    make_fixed_output_path, make_store_path, make_text_path, FileIngestionMethod, Hash, StorePath,
    DEFAULT_STORE_DIR,
};
#[cfg(target_os = "linux")]
use nix_rs_store::{LocalStoreReader, StoreConfig};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::sync::Arc;
#[cfg(target_os = "linux")]
use std::{
    os::unix::fs::PermissionsExt,
    path::PathBuf,
    process::Command,
    sync::Mutex,
    time::{Duration, Instant},
};
use tempfile::TempDir;

#[cfg(target_os = "macos")]
const TEST_SYSTEM: &[u8] = b"aarch64-darwin";
#[cfg(not(target_os = "macos"))]
const TEST_SYSTEM: &[u8] = b"x86_64-linux";

/// Helper to construct a valid input-addressed pure Nix derivation (with bit-for-bit
/// Nix-compatible `.drv` path and output store paths) and insert it into `store`.
fn make_pure_drv(
    store: &LocalBuildStore,
    name: &str,
    outputs: &[&str],
    input_drvs: &[(&StorePath, &[&str])],
    input_srcs: &[StorePath],
    script: &str,
    extra_env: &[(&str, &str)],
) -> (StorePath, Derivation, BTreeMap<String, StorePath>) {
    let mut drv = Derivation {
        outputs: BTreeMap::new(),
        input_drvs: BTreeMap::new(),
        input_srcs: input_srcs.iter().cloned().collect(),
        platform: TEST_SYSTEM.to_vec(),
        builder: b"/bin/sh".to_vec(),
        args: vec![b"-e".to_vec(), b"-c".to_vec(), script.as_bytes().to_vec()],
        env: BTreeMap::new(),
    };
    drv.env.insert(b"name".to_vec(), name.as_bytes().to_vec());
    drv.env.insert(b"system".to_vec(), TEST_SYSTEM.to_vec());
    drv.env.insert(b"builder".to_vec(), b"/bin/sh".to_vec());
    for (k, v) in extra_env {
        drv.env.insert(k.as_bytes().to_vec(), v.as_bytes().to_vec());
    }
    for (dep_drv, dep_outs) in input_drvs {
        drv.input_drvs.insert(
            (*dep_drv).clone(),
            Input {
                outputs: dep_outs.iter().map(|s| (*s).to_owned()).collect(),
                dynamic_outputs: None,
            },
        );
    }
    for &o in outputs {
        drv.outputs.insert(o.to_owned(), DrvOutput::Deferred);
        drv.env.insert(o.as_bytes().to_vec(), Vec::new());
    }

    let modulo = drv
        .hash_modulo(true, |p| {
            store.load_derivation(p).map_err(|e| e.to_string())
        })
        .expect("hash_modulo failed");
    let HashModulo::Regular(hash) = modulo else {
        panic!("expected Regular HashModulo");
    };

    let mut out_paths = BTreeMap::new();
    for &o in outputs {
        let out_name = if o == "out" {
            name.to_owned()
        } else {
            format!("{name}-{o}")
        };
        let sp = make_store_path(DEFAULT_STORE_DIR, &format!("output:{o}"), &hash, &out_name)
            .expect("make_store_path");
        drv.outputs
            .insert(o.to_owned(), DrvOutput::InputAddressed(sp.clone()));
        drv.env
            .insert(o.as_bytes().to_vec(), sp.as_str().as_bytes().to_vec());
        out_paths.insert(o.to_owned(), sp);
    }

    let aterm = drv.serialize();
    let refs: Vec<StorePath> = drv
        .input_srcs
        .iter()
        .chain(drv.input_drvs.keys())
        .cloned()
        .collect();
    let drv_path = make_text_path(DEFAULT_STORE_DIR, &format!("{name}.drv"), &aterm, &refs)
        .expect("make_text_path");

    store.write_derivation(&drv_path, &drv).expect("write drv");
    (drv_path, drv, out_paths)
}

fn make_fod_drv(
    store: &LocalBuildStore,
    name: &str,
    method: FileIngestionMethod,
    expected_hash: Hash,
    script: &str,
) -> (StorePath, StorePath) {
    let out_path = make_fixed_output_path(DEFAULT_STORE_DIR, name, method, &expected_hash).unwrap();
    let aterm_method = match method {
        FileIngestionMethod::Flat => ContentIngestionMethod::Flat,
        FileIngestionMethod::Recursive => ContentIngestionMethod::Nar,
    };
    let mut drv = Derivation {
        outputs: BTreeMap::from([(
            "out".to_owned(),
            DrvOutput::fixed(
                out_path.clone(),
                ContentAlgorithm::new(aterm_method, expected_hash.algorithm_kind()),
                expected_hash.as_bytes(),
            ),
        )]),
        input_drvs: BTreeMap::new(),
        input_srcs: BTreeSet::new(),
        platform: TEST_SYSTEM.to_vec(),
        builder: b"/bin/sh".to_vec(),
        args: vec![b"-e".to_vec(), b"-c".to_vec(), script.as_bytes().to_vec()],
        env: BTreeMap::from([
            (b"name".to_vec(), name.as_bytes().to_vec()),
            (b"system".to_vec(), TEST_SYSTEM.to_vec()),
            (b"builder".to_vec(), b"/bin/sh".to_vec()),
            (b"out".to_vec(), out_path.as_str().as_bytes().to_vec()),
            (b"outputHash".to_vec(), expected_hash.to_hex().into_bytes()),
            (
                b"outputHashAlgo".to_vec(),
                expected_hash.algorithm().as_bytes().to_vec(),
            ),
            (
                b"outputHashMode".to_vec(),
                match method {
                    FileIngestionMethod::Flat => b"flat".to_vec(),
                    FileIngestionMethod::Recursive => b"recursive".to_vec(),
                },
            ),
        ]),
    };
    let _ = &mut drv;
    let aterm = drv.serialize();
    let drv_path = make_text_path(DEFAULT_STORE_DIR, &format!("{name}.drv"), &aterm, &[]).unwrap();
    store.write_derivation(&drv_path, &drv).unwrap();
    (drv_path, out_path)
}

fn dir_entry_count(dir: &Path) -> usize {
    fs::read_dir(dir).map(|it| it.count()).unwrap_or(0)
}

#[cfg(target_os = "linux")]
/// Locate the NixOS coreutils store path (e.g. `/nix/store/<hash>-coreutils-...`)
/// so tests can invoke `mkdir`/`chmod`/`ln` cleanly inside pure derivations.
fn find_host_coreutils_store_path() -> Option<StorePath> {
    let candidate = Path::new("/run/current-system/sw/bin/mkdir");
    let canon = fs::canonicalize(candidate).ok()?;
    let raw = canon.to_str()?;
    let rest = raw.strip_prefix("/nix/store/")?;
    let base = rest.split('/').next()?;
    StorePath::parse(&format!("/nix/store/{base}")).ok()
}

#[test]
#[cfg(target_os = "linux")]
fn linux_sandbox_isolates_mount_pid_net_user_uts_ipc_namespaces() {
    let store_tmp = TempDir::new().unwrap();
    let work_tmp = TempDir::new().unwrap();
    let store = Arc::new(
        LocalBuildStore::open_local_root(store_tmp.path())
            .unwrap()
            .with_host_backing_store()
            .unwrap(),
    );

    // Seed a synthetic input source file in the local store so we can verify RO bind-mounting.
    let input_content = b"readonly-input-payload\n";
    let input_sp = make_text_path(DEFAULT_STORE_DIR, "ro-input.txt", input_content, &[]).unwrap();
    let input_phys = store.local_physical_path(&input_sp);
    fs::write(&input_phys, input_content).unwrap();
    fs::set_permissions(&input_phys, fs::Permissions::from_mode(0o444)).unwrap();

    // Set a secret host env var that MUST NOT leak into the sandbox.
    std::env::set_var("NIX_RS_TEST_SECRET_HOST_ENV", "must-not-leak");

    let script = format!(
        r#"
# 1. PID namespace: builder runs as PID 1, and host PIDs are hidden in /proc
test "$$" -eq 1
test -r /proc/1/status

# 2. User namespace: mapped to nixbld 1000:100 with zero effective capabilities
uid_line=""
gid_line=""
cap_line=""
while IFS= read -r line; do
    case "$line" in
        Uid:*) uid_line="$line" ;;
        Gid:*) gid_line="$line" ;;
        CapEff:*) cap_line="$line" ;;
    esac
done < /proc/self/status
case "$uid_line" in *1000*) ;; *) echo "unexpected uid: $uid_line"; exit 11 ;; esac
case "$gid_line" in *100*) ;; *) echo "unexpected gid: $gid_line"; exit 12 ;; esac
case "$cap_line" in *0000000000000000*) ;; *) echo "non-zero CapEff: $cap_line"; exit 13 ;; esac

# 3. UTS namespace: hostname is localhost
read host_name < /proc/sys/kernel/hostname
test "$host_name" = "localhost"

# 4. Network namespace: only loopback 'lo' exists
iface_count=0
saw_lo=0
line_no=0
while IFS= read -r line; do
    line_no=$((line_no + 1))
    if [ "$line_no" -le 2 ]; then continue; fi
    iface=${{line%%:*}}
    iface=$(echo $iface)
    iface_count=$((iface_count + 1))
    if [ "$iface" = "lo" ]; then saw_lo=1; fi
done < /proc/net/dev
test "$iface_count" -eq 1
test "$saw_lo" -eq 1

# 5. Mount namespace + pivot_root: host paths unreachable, /build is cwd
test "$(pwd)" = "/build"
test ! -e /home
test ! -e /.oldroot
test ! -e /etc/nixos

# 6. Scrubbed environment
test "$HOME" = "/homeless-shelter"
test "$TMPDIR" = "/build"
test "$NIX_STORE" = "/nix/store"
test -z "${{NIX_RS_TEST_SECRET_HOST_ENV:-}}"

# 7. Input store path is readable AND strictly read-only
read inp < "{inp}"
test "$inp" = "readonly-input-payload"
if ( echo tamper >> "{inp}" ) 2>/dev/null; then
    echo "ERROR: input store path was writable!"
    exit 19
fi

# 8. Produce canonical output referencing the input
printf 'ok pid=%s host=%s inp=%s ref=%s\n' "$$" "$host_name" "$inp" "{inp}" > "$out"
"#,
        inp = input_sp.as_str()
    );

    let (drv_path, _, out_paths) = make_pure_drv(
        &store,
        "ns-isolation-check",
        &["out"],
        &[],
        std::slice::from_ref(&input_sp),
        &script,
        &[],
    );

    let mut cfg = BuildConfig::default();
    cfg.sandbox.mode = SandboxMode::LinuxNamespaces;
    cfg.sandbox.work_dir = Some(work_tmp.path().to_path_buf());
    let scheduler = BuildScheduler::new(Arc::clone(&store), cfg);
    let report = scheduler
        .build(&[BuildTarget::all_outputs(drv_path.clone())])
        .expect("sandboxed isolation check derivation must succeed");

    let out_sp = &out_paths["out"];
    let out_phys = store.local_physical_path(out_sp);
    let content = fs::read_to_string(&out_phys).unwrap();
    assert!(content.contains("ok pid=1 host=localhost inp=readonly-input-payload"));
    assert!(content.contains(input_sp.as_str()));

    // Verify canonical permissions (0o444) and mtime == 1.
    let meta = fs::symlink_metadata(&out_phys).unwrap();
    assert_eq!(meta.mode() & 0o7777, 0o444);
    assert_eq!(meta.mtime(), 1);

    // Verify registered metadata and scanned references.
    let built_info = &report.built[&drv_path].outputs["out"];
    assert_eq!(built_info.references, BTreeSet::from([input_sp]));
    let (nar_hash, nar_size) = hash_nar_with_size(&out_phys).unwrap();
    assert_eq!(built_info.nar_hash, nar_hash);
    assert_eq!(built_info.nar_size, nar_size);

    // Verify temp work directory is completely clean after build.
    assert_eq!(dir_entry_count(work_tmp.path()), 0);
}

#[test]
#[cfg(target_os = "linux")]
fn bit_for_bit_equivalence_against_upstream_nix_on_nixos() {
    let nix_inst = Path::new("/run/current-system/sw/bin/nix-instantiate");
    let nix_bin = Path::new("/run/current-system/sw/bin/nix");
    if !nix_inst.is_file() || !nix_bin.is_file() {
        return;
    }

    let Some(coreutils) = find_host_coreutils_store_path() else {
        return;
    };

    let expr = format!(
        r#"
let
  coreutils = builtins.storePath "{cu}";
  base = derivation {{
    name = "nix-rs-p5-base";
    system = "x86_64-linux";
    builder = "/bin/sh";
    PATH = "${{coreutils}}/bin";
    args = [ "-e" "-c" ''
      mkdir -p "$out/bin" "$out/share"
      printf '#!/bin/sh\necho base-hello\n' > "$out/bin/hello"
      chmod +x "$out/bin/hello"
      printf 'alpha-data\n' > "$out/share/data.txt"
      ln -s ../share/data.txt "$out/bin/data-link"
    '' ];
  }};
  derived = derivation {{
    name = "nix-rs-p5-derived";
    system = "x86_64-linux";
    outputs = [ "out" "dev" ];
    builder = "/bin/sh";
    PATH = "${{coreutils}}/bin";
    args = [ "-e" "-c" ''
      mkdir -p "$out" "$dev"
      read line < "${{base}}/share/data.txt"
      printf 'from-base=%s ref=%s\n' "$line" "${{base}}" > "$out/result.txt"
      printf 'dev-header for %s\n' "$out" > "$dev/header.txt"
    '' ];
  }};
in derived
"#,
        cu = coreutils.as_str()
    );

    // 1. Instantiate the derivation graph using upstream nix-instantiate.
    let inst_out = Command::new(nix_inst)
        .args(["--expr", &expr])
        .output()
        .expect("nix-instantiate");
    assert!(
        inst_out.status.success(),
        "nix-instantiate failed: {}",
        String::from_utf8_lossy(&inst_out.stderr)
    );
    let drv_str = String::from_utf8(inst_out.stdout)
        .unwrap()
        .trim()
        .to_owned();
    let drv_path = StorePath::parse(&drv_str).unwrap();

    // 2. Realize with upstream `nix build` for reference store paths & NAR hashes.
    let up_out = Command::new(nix_bin)
        .args([
            "--extra-experimental-features",
            "nix-command",
            "build",
            "--no-link",
            "--print-out-paths",
            &format!("{drv_str}^*"),
        ])
        .output()
        .expect("upstream nix build");
    assert!(
        up_out.status.success(),
        "upstream nix build failed: {}",
        String::from_utf8_lossy(&up_out.stderr)
    );
    let upstream_paths: Vec<StorePath> = String::from_utf8(up_out.stdout)
        .unwrap()
        .lines()
        .map(|l| StorePath::parse(l.trim()).unwrap())
        .collect();
    assert_eq!(upstream_paths.len(), 2);

    // 3. Build the EXACT same `.drv` DAG with our native `BuildScheduler` in a fresh
    //    local store root with `force_rebuild = true` so we actually build both `base`
    //    and `derived` inside our Linux namespace sandbox rather than skipping from host store!
    let store_tmp = TempDir::new().unwrap();
    let work_tmp = TempDir::new().unwrap();
    let store = Arc::new(
        LocalBuildStore::open_local_root(store_tmp.path())
            .unwrap()
            .with_host_backing_store()
            .unwrap(),
    );

    let mut cfg = BuildConfig::default();
    cfg.force_rebuild = true;
    cfg.sandbox.work_dir = Some(work_tmp.path().to_path_buf());
    let scheduler = BuildScheduler::new(Arc::clone(&store), cfg);
    let report = scheduler
        .build(&[BuildTarget::all_outputs(drv_path.clone())])
        .expect("native sandbox build of upstream .drv DAG failed");

    // Both `base` and `derived` were built natively!
    assert_eq!(report.built.len(), 2);

    let resolved = &report.resolved_targets[&drv_path];
    let native_paths: BTreeSet<StorePath> = resolved.values().cloned().collect();
    let expected_paths: BTreeSet<StorePath> = upstream_paths.iter().cloned().collect();
    assert_eq!(native_paths, expected_paths);

    // Compare canonical NAR SHA-256 and NAR size bit-for-bit against upstream `/nix/store` outputs!
    for sp in &upstream_paths {
        let upstream_phys = PathBuf::from(sp.as_str());
        let native_phys = store.local_physical_path(sp);
        let (up_hash, up_size) = hash_nar_with_size(&upstream_phys).unwrap();
        let (nat_hash, nat_size) = hash_nar_with_size(&native_phys).unwrap();
        assert_eq!(nat_hash, up_hash, "NAR SHA-256 mismatch for output '{sp}'");
        assert_eq!(nat_size, up_size, "NAR size mismatch for output '{sp}'");
    }

    // Verify our local SQLite DB is readable by `nix-rs-store::LocalStoreReader`!
    let reader = LocalStoreReader::open(StoreConfig::with_root(store_tmp.path(), None)).unwrap();
    for sp in &upstream_paths {
        let info = reader
            .query_path_info(sp)
            .unwrap()
            .expect("built path must be registered in local SQLite DB");
        let (expected_hash, expected_size) =
            hash_nar_with_size(&store.local_physical_path(sp)).unwrap();
        assert_eq!(info.nar_hash.to_sri(), expected_hash.to_sri());
        assert_eq!(info.nar_size, expected_size);
        assert_eq!(info.deriver.as_ref(), Some(&drv_path));
    }

    assert_eq!(dir_entry_count(work_tmp.path()), 0);
}

#[test]
#[cfg(target_os = "linux")]
fn parallel_diamond_dag_runs_concurrently_and_skips_valid_outputs() {
    let store_tmp = TempDir::new().unwrap();
    let work_tmp = TempDir::new().unwrap();
    let store = Arc::new(
        LocalBuildStore::open_local_root(store_tmp.path())
            .unwrap()
            .with_host_backing_store()
            .unwrap(),
    );

    // base -> [branch-0, branch-1, branch-2, branch-3] -> join
    let (base_drv, _, base_outs) = make_pure_drv(
        &store,
        "dag-base",
        &["out"],
        &[],
        &[],
        "printf 'root-seed\n' > \"$out\"",
        &[],
    );
    let base_out = base_outs["out"].clone();

    let mut branch_drvs = Vec::new();
    let mut branch_outs = Vec::new();
    for i in 0..4 {
        // Portable pure-shell small delay (using read -t or loop so we need zero external binaries!).
        let script = format!(
            "read seed < \"{base}\"\n\
             i=0; while [ \"$i\" -lt 8000 ]; do i=$((i + 1)); done\n\
             printf 'branch-{idx}:%s:%s\n' \"$seed\" \"{base}\" > \"$out\"",
            base = base_out.as_str(),
            idx = i
        );
        let (b_drv, _, b_outs) = make_pure_drv(
            &store,
            &format!("dag-branch-{i}"),
            &["out"],
            &[(&base_drv, &["out"])],
            &[],
            &script,
            &[],
        );
        branch_drvs.push(b_drv);
        branch_outs.push(b_outs["out"].clone());
    }

    let join_script = format!(
        "for f in {files}; do read line < \"$f\"; printf '%s\\n' \"$line\"; done > \"$out\"",
        files = branch_outs
            .iter()
            .map(StorePath::as_str)
            .collect::<Vec<_>>()
            .join(" ")
    );
    let join_deps: Vec<(&StorePath, &[&str])> =
        branch_drvs.iter().map(|d| (d, &["out"][..])).collect();
    let (join_drv, _, join_outs) = make_pure_drv(
        &store,
        "dag-join",
        &["out"],
        &join_deps,
        &[],
        &join_script,
        &[],
    );

    let events = Arc::new(Mutex::new(Vec::<String>::new()));
    let ev_clone = Arc::clone(&events);

    let mut cfg = BuildConfig::default();
    cfg.max_jobs = 4;
    cfg.sandbox.work_dir = Some(work_tmp.path().to_path_buf());
    cfg.event_hook = Some(Arc::new(move |ev| {
        if let BuildEvent::Succeeded { drv_path, .. } = ev {
            ev_clone.lock().unwrap().push(drv_path.name().to_owned());
        }
    }));

    let scheduler = BuildScheduler::new(Arc::clone(&store), cfg.clone());
    let report = scheduler
        .build(&[BuildTarget::all_outputs(join_drv.clone())])
        .expect("diamond DAG build succeeded");

    assert_eq!(report.built.len(), 6);
    assert!(
        report.max_concurrency_observed >= 2,
        "expected parallel execution across branches, observed max concurrency {}",
        report.max_concurrency_observed
    );

    let join_content = fs::read_to_string(store.local_physical_path(&join_outs["out"])).unwrap();
    for i in 0..4 {
        assert!(join_content.contains(&format!("branch-{i}:root-seed:")));
    }

    // Verify ordering invariant: base finished before branches, branches finished before join.
    let finished = events.lock().unwrap().clone();
    let pos = |name: &str| finished.iter().position(|n| n == name).unwrap();
    for i in 0..4 {
        assert!(pos("dag-base.drv") < pos(&format!("dag-branch-{i}.drv")));
        assert!(pos(&format!("dag-branch-{i}.drv")) < pos("dag-join.drv"));
    }

    // Second build of the same target must skip completely!
    let report2 = scheduler
        .build(&[BuildTarget::all_outputs(join_drv.clone())])
        .expect("cached rebuild");
    assert!(report2.built.is_empty());
    assert!(report2.skipped.contains(&join_drv));

    assert_eq!(dir_entry_count(work_tmp.path()), 0);
}

#[test]
fn cycle_detection_reports_exact_cycle() {
    let store_tmp = TempDir::new().unwrap();
    let store = LocalBuildStore::open_local_root(store_tmp.path()).unwrap();

    let drv_a_path = make_text_path(DEFAULT_STORE_DIR, "cycle-a.drv", b"cycle-a", &[]).unwrap();
    let drv_b_path = make_text_path(DEFAULT_STORE_DIR, "cycle-b.drv", b"cycle-b", &[]).unwrap();
    let out_a = make_text_path(DEFAULT_STORE_DIR, "cycle-a", b"out-a", &[]).unwrap();
    let out_b = make_text_path(DEFAULT_STORE_DIR, "cycle-b", b"out-b", &[]).unwrap();

    let drv_a = Derivation {
        outputs: BTreeMap::from([("out".into(), DrvOutput::InputAddressed(out_a))]),
        input_drvs: BTreeMap::from([(drv_b_path.clone(), Input::out())]),
        input_srcs: BTreeSet::new(),
        platform: b"x86_64-linux".to_vec(),
        builder: b"/bin/sh".to_vec(),
        args: vec![],
        env: BTreeMap::new(),
    };
    let drv_b = Derivation {
        outputs: BTreeMap::from([("out".into(), DrvOutput::InputAddressed(out_b))]),
        input_drvs: BTreeMap::from([(drv_a_path.clone(), Input::out())]),
        input_srcs: BTreeSet::new(),
        platform: b"x86_64-linux".to_vec(),
        builder: b"/bin/sh".to_vec(),
        args: vec![],
        env: BTreeMap::new(),
    };
    store.insert_derivation(drv_a_path.clone(), drv_a);
    store.insert_derivation(drv_b_path.clone(), drv_b);

    let err = *nix_rs_build::BuildDag::resolve(
        &store,
        &[BuildTarget::all_outputs(drv_a_path.clone())],
        false,
    )
    .unwrap_err();
    match err {
        BuildError::CycleDetected { cycle } => {
            assert!(cycle.contains(&drv_a_path));
            assert!(cycle.contains(&drv_b_path));
            assert_eq!(cycle.first(), cycle.last());
        }
        other => panic!("expected CycleDetected, got {other:?}"),
    }
}

#[test]
#[cfg(target_os = "linux")]
fn handles_build_failures_missing_outputs_and_cleans_readonly_temp_dirs() {
    let store_tmp = TempDir::new().unwrap();
    let work_tmp = TempDir::new().unwrap();
    let store = Arc::new(
        LocalBuildStore::open_local_root(store_tmp.path())
            .unwrap()
            .with_host_backing_store()
            .unwrap(),
    );

    let mut cfg = BuildConfig::default();
    cfg.sandbox.work_dir = Some(work_tmp.path().to_path_buf());
    let scheduler = BuildScheduler::new(Arc::clone(&store), cfg);

    // 1. Non-zero exit after creating a read-only directory inside /build.
    let coreutils = find_host_coreutils_store_path();
    let (fail_srcs, fail_env_path, fail_script) = if let Some(cu) = coreutils {
        let path_val = format!("{}/bin", cu.as_str());
        (
            vec![cu],
            Some(path_val),
            "mkdir -p /build/locked/sub\n\
             echo trapped > /build/locked/sub/f\n\
             chmod 444 /build/locked/sub/f\n\
             chmod 555 /build/locked/sub /build/locked\n\
             echo 'fatal-build-diagnostic'\n\
             exit 42",
        )
    } else {
        (vec![], None, "echo 'fatal-build-diagnostic'\nexit 42")
    };
    let extra_env: Vec<(&str, &str)> = fail_env_path
        .as_deref()
        .map(|p| vec![("PATH", p)])
        .unwrap_or_default();
    let (fail_drv, _, fail_outs) = make_pure_drv(
        &store,
        "fail-exit-42",
        &["out"],
        &[],
        &fail_srcs,
        fail_script,
        &extra_env,
    );
    let err = *scheduler
        .build(&[BuildTarget::all_outputs(fail_drv)])
        .unwrap_err();
    match err {
        BuildError::BuilderFailed {
            exit_code: Some(42),
            log,
            ..
        } => assert!(log.contains("fatal-build-diagnostic")),
        other => panic!("expected BuilderFailed(42), got {other:?}"),
    }
    assert!(!store.is_valid_path(&fail_outs["out"]).unwrap());
    assert_eq!(
        dir_entry_count(work_tmp.path()),
        0,
        "leaked temp dir after failure"
    );

    // 2. Exits 0 without creating declared `$out`.
    let (missing_drv, _, missing_outs) = make_pure_drv(
        &store,
        "missing-output",
        &["out"],
        &[],
        &[],
        "echo forgot-to-write-out",
        &[],
    );
    let err = *scheduler
        .build(&[BuildTarget::all_outputs(missing_drv)])
        .unwrap_err();
    assert!(
        matches!(err, BuildError::MissingOutput { .. }),
        "got {err:?}"
    );
    assert!(!store.is_valid_path(&missing_outs["out"]).unwrap());
    assert_eq!(
        dir_entry_count(work_tmp.path()),
        0,
        "leaked temp dir after missing output"
    );

    // 3. Rejects special files (FIFO) produced in `$out`.
    if let Some(cu) = find_host_coreutils_store_path() {
        let cu_path = format!("{}/bin", cu.as_str());
        let (fifo_drv, _, fifo_outs) = make_pure_drv(
            &store,
            "special-file-fifo",
            &["out"],
            &[],
            &[cu],
            "mkdir -p \"$out\" && mkfifo \"$out/bad-pipe\"",
            &[("PATH", &cu_path)],
        );
        let err = *scheduler
            .build(&[BuildTarget::all_outputs(fifo_drv)])
            .unwrap_err();
        assert!(
            matches!(err, BuildError::InvalidOutput { .. }),
            "expected InvalidOutput for FIFO, got {err:?}"
        );
        assert!(!store.is_valid_path(&fifo_outs["out"]).unwrap());
        assert_eq!(
            dir_entry_count(work_tmp.path()),
            0,
            "leaked temp dir after FIFO rejection"
        );
    }
}

#[test]
#[cfg(target_os = "linux")]
fn handles_wall_clock_and_silence_timeouts_with_clean_teardown() {
    let store_tmp = TempDir::new().unwrap();
    let work_tmp = TempDir::new().unwrap();
    let store = Arc::new(
        LocalBuildStore::open_local_root(store_tmp.path())
            .unwrap()
            .with_host_backing_store()
            .unwrap(),
    );

    // 1. Wall-clock timeout with background subshell (verifying PID namespace kills grandchildren).
    let (hang_drv, _, _) = make_pure_drv(
        &store,
        "timeout-hang",
        &["out"],
        &[],
        &[],
        "echo starting-infinite-loop\n\
         ( while :; do :; done ) &\n\
         while :; do :; done",
        &[],
    );
    let mut cfg = BuildConfig::default();
    cfg.timeout = Some(Duration::from_millis(250));
    cfg.sandbox.work_dir = Some(work_tmp.path().to_path_buf());
    let scheduler = BuildScheduler::new(Arc::clone(&store), cfg);

    let t0 = Instant::now();
    let err = *scheduler
        .build(&[BuildTarget::all_outputs(hang_drv)])
        .unwrap_err();
    let elapsed = t0.elapsed();
    assert!(
        elapsed < Duration::from_secs(3),
        "timeout took too long: {elapsed:?}"
    );
    match err {
        BuildError::TimedOut {
            silent: false, log, ..
        } => {
            assert!(log.contains("starting-infinite-loop"));
        }
        other => panic!("expected wall-clock TimedOut, got {other:?}"),
    }
    assert_eq!(
        dir_entry_count(work_tmp.path()),
        0,
        "leaked temp dir after timeout"
    );

    // 2. Silence timeout (produces initial output then goes silent).
    let (silent_drv, _, _) = make_pure_drv(
        &store,
        "timeout-silent",
        &["out"],
        &[],
        &[],
        "echo initial-heartbeat\n\
         while :; do :; done",
        &[],
    );
    let mut silent_cfg = BuildConfig::default();
    silent_cfg.max_silent_time = Some(Duration::from_millis(250));
    silent_cfg.sandbox.work_dir = Some(work_tmp.path().to_path_buf());
    let silent_sched = BuildScheduler::new(Arc::clone(&store), silent_cfg);

    let err = *silent_sched
        .build(&[BuildTarget::all_outputs(silent_drv)])
        .unwrap_err();
    match err {
        BuildError::TimedOut {
            silent: true, log, ..
        } => {
            assert!(log.contains("initial-heartbeat"));
        }
        other => panic!("expected silence TimedOut, got {other:?}"),
    }
    assert_eq!(
        dir_entry_count(work_tmp.path()),
        0,
        "leaked temp dir after silence timeout"
    );
}

#[test]
#[cfg(target_os = "linux")]
fn fail_fast_cancels_siblings_while_keep_going_finishes_independent_builds() {
    let store_tmp = TempDir::new().unwrap();
    let work_tmp = TempDir::new().unwrap();
    let store = Arc::new(
        LocalBuildStore::open_local_root(store_tmp.path())
            .unwrap()
            .with_host_backing_store()
            .unwrap(),
    );

    let (bad_drv, _, _) = make_pure_drv(
        &store,
        "sibling-fail",
        &["out"],
        &[],
        &[],
        "echo boom; exit 7",
        &[],
    );
    let (slow_drv, _, slow_outs) = make_pure_drv(
        &store,
        "sibling-slow-ok",
        &["out"],
        &[],
        &[],
        "i=0; while [ \"$i\" -lt 30000 ]; do i=$((i + 1)); done; echo done > \"$out\"",
        &[],
    );

    // 1. Fail-fast (`keep_going = false`) cancels slow sibling quickly.
    let mut ff_cfg = BuildConfig::default();
    ff_cfg.max_jobs = 2;
    ff_cfg.keep_going = false;
    ff_cfg.sandbox.work_dir = Some(work_tmp.path().to_path_buf());
    let ff_sched = BuildScheduler::new(Arc::clone(&store), ff_cfg);
    let err = *ff_sched
        .build(&[
            BuildTarget::all_outputs(bad_drv.clone()),
            BuildTarget::all_outputs(slow_drv.clone()),
        ])
        .unwrap_err();
    assert!(matches!(
        err,
        BuildError::BuilderFailed {
            exit_code: Some(7),
            ..
        }
    ));
    assert_eq!(dir_entry_count(work_tmp.path()), 0);

    // 2. `--keep-going` lets `slow_drv` finish and publish even though `bad_drv` fails.
    let mut kg_cfg = BuildConfig::default();
    kg_cfg.max_jobs = 2;
    kg_cfg.keep_going = true;
    kg_cfg.force_rebuild = true;
    kg_cfg.sandbox.work_dir = Some(work_tmp.path().to_path_buf());
    let kg_sched = BuildScheduler::new(Arc::clone(&store), kg_cfg);
    let err = *kg_sched
        .build(&[
            BuildTarget::all_outputs(bad_drv),
            BuildTarget::all_outputs(slow_drv.clone()),
        ])
        .unwrap_err();
    let BuildError::Partial(report) = err else {
        panic!("missing partial report: {err:?}")
    };
    assert!(matches!(
        report.failed.as_slice(),
        [(
            _,
            BuildError::BuilderFailed {
                exit_code: Some(7),
                ..
            }
        )]
    ));
    assert!(report.built.contains_key(&slow_drv));
    assert_eq!(report.resolved_targets.len(), 1);
    assert_eq!(report.resolved_targets[&slow_drv], slow_outs);
    assert!(
        store.is_valid_path(&slow_outs["out"]).unwrap(),
        "keep_going must still build and register independent sibling derivation"
    );
    assert_eq!(dir_entry_count(work_tmp.path()), 0);
}

#[test]
#[cfg(target_os = "linux")]
fn verifies_fixed_output_hashes_reference_policies_pass_as_file_and_structured_attrs() {
    let store_tmp = TempDir::new().unwrap();
    let work_tmp = TempDir::new().unwrap();
    let store = Arc::new(
        LocalBuildStore::open_local_root(store_tmp.path())
            .unwrap()
            .with_host_backing_store()
            .unwrap(),
    );
    let mut cfg = BuildConfig::default();
    cfg.sandbox.work_dir = Some(work_tmp.path().to_path_buf());
    let scheduler = BuildScheduler::new(Arc::clone(&store), cfg);

    // 1. Flat fixed-output derivation: valid hash succeeds.
    let payload = b"deterministic-fixed-payload\n";
    let expected = Hash::sha256(payload);
    let (fod_ok_drv, fod_ok_out) = make_fod_drv(
        &store,
        "fod-flat-ok",
        FileIngestionMethod::Flat,
        expected,
        "printf 'deterministic-fixed-payload\\n' > \"$out\"",
    );
    let rep = scheduler
        .build(&[BuildTarget::all_outputs(fod_ok_drv)])
        .expect("matching FOD should succeed");
    assert_eq!(rep.built.len(), 1);
    assert!(store.is_valid_path(&fod_ok_out).unwrap());
    assert!(store.query_built_info(&fod_ok_out).unwrap().ca.is_some());

    // 2. Flat fixed-output derivation: mismatched hash is rejected and NOT published.
    let (fod_bad_drv, fod_bad_out) = make_fod_drv(
        &store,
        "fod-flat-bad",
        FileIngestionMethod::Flat,
        Hash::sha256(b"expected-something-else"),
        "printf 'wrong-bytes' > \"$out\"",
    );
    let err = *scheduler
        .build(&[BuildTarget::all_outputs(fod_bad_drv)])
        .unwrap_err();
    assert!(
        matches!(err, BuildError::OutputHashMismatch { .. }),
        "got {err:?}"
    );
    assert!(!store.is_valid_path(&fod_bad_out).unwrap());

    // 3. disallowedReferences catches forbidden store reference.
    let (disallowed_drv, _, disallowed_outs) = make_pure_drv(
        &store,
        "disallowed-ref-check",
        &["out"],
        &[],
        std::slice::from_ref(&fod_ok_out),
        &format!("printf 'leaks %s\\n' '{}' > \"$out\"", fod_ok_out.as_str()),
        &[("disallowedReferences", fod_ok_out.as_str())],
    );
    let err = *scheduler
        .build(&[BuildTarget::all_outputs(disallowed_drv)])
        .unwrap_err();
    assert!(
        matches!(err, BuildError::DisallowedReference { ref reference, .. } if reference == &fod_ok_out),
        "got {err:?}"
    );
    assert!(!store.is_valid_path(&disallowed_outs["out"]).unwrap());

    // 4. passAsFile + __json (__structuredAttrs).
    let (paf_drv, _, paf_outs) = make_pure_drv(
        &store,
        "pass-as-file-test",
        &["out"],
        &[],
        &[],
        "test -f \"$myPayloadPath\" && test -z \"${myPayload:-}\" && { read v < \"$myPayloadPath\" || true; } && printf '%s\\n' \"$v\" > \"$out\"",
        &[("passAsFile", "myPayload"), ("myPayload", "from-pass-as-file")],
    );
    scheduler
        .build(&[BuildTarget::all_outputs(paf_drv)])
        .expect("passAsFile build");
    assert_eq!(
        fs::read_to_string(store.local_physical_path(&paf_outs["out"])).unwrap(),
        "from-pass-as-file\n"
    );

    let (sa_drv, _, sa_outs) = make_pure_drv(
        &store,
        "structured-attrs-test",
        &["out"],
        &[],
        &[],
        "test -f \"$NIX_ATTRS_JSON_FILE\" && test -z \"${__json:-}\" && { read j < \"$NIX_ATTRS_JSON_FILE\" || true; } && printf '%s\\n' \"$j\" > \"$out\"",
        &[("__json", r#"{"hello":"world"}"#)],
    );
    scheduler
        .build(&[BuildTarget::all_outputs(sa_drv)])
        .expect("structured attrs build");
    assert_eq!(
        fs::read_to_string(store.local_physical_path(&sa_outs["out"])).unwrap(),
        "{\"hello\":\"world\"}\n"
    );

    assert_eq!(dir_entry_count(work_tmp.path()), 0);
}

#[test]
#[cfg(target_os = "macos")]
fn seatbelt_restricts_host_access_and_publishes_verified_outputs() {
    let host = TempDir::new().unwrap();
    let work = TempDir::new().unwrap();
    let store = Arc::new(LocalBuildStore::open_local_root(host.path()).unwrap());
    let input = make_text_path(DEFAULT_STORE_DIR, "input", b"allowed\n", &[]).unwrap();
    let input_file = store.local_physical_path(&input);
    fs::write(&input_file, "allowed\n").unwrap();
    let secret = input_file.with_file_name("undeclared");
    fs::write(&secret, "private\n").unwrap();

    // All checks use shell builtins. The input is writable to the host user,
    // so only the sandbox can prevent the attempted append.
    let script = r#"
        read value < "$input"
        test "$value" = allowed
        if read hidden < "$secret"; then exit 10; fi
        if (printf bad >> "$input"); then exit 11; fi
        if (printf bad > "$secret"); then exit 12; fi
        printf '%s\n' "$value" > "$TMPDIR/data"
        read result < "$TMPDIR/data"
        printf '%s' "$result" > "$out"
        printf 'seatbelt-ok\n'
    "#;
    let (drv, _, outputs) = make_pure_drv(
        &store,
        "seatbelt",
        &["out"],
        &[],
        &[input],
        script,
        &[
            ("input", input_file.to_str().unwrap()),
            ("secret", secret.to_str().unwrap()),
        ],
    );
    let (fixed, fixed_out) = make_fod_drv(
        &store,
        "seatbelt-fixed",
        FileIngestionMethod::Flat,
        Hash::sha256(b"fixed"),
        r#"printf fixed > "$out""#,
    );
    let mut config = BuildConfig::default();
    assert_eq!(config.sandbox.mode, SandboxMode::DarwinSeatbelt);
    config.sandbox.work_dir = Some(work.path().to_owned());
    config.sandbox.allow_network_for_fixed_output = true;
    let report = BuildScheduler::new(Arc::clone(&store), config)
        .build(&[
            BuildTarget::all_outputs(drv.clone()),
            BuildTarget::all_outputs(fixed),
        ])
        .unwrap();
    assert!(report.built[&drv].log.contains("seatbelt-ok"));
    let out = store.local_physical_path(&outputs["out"]);
    assert_eq!(fs::read(&out).unwrap(), b"allowed");
    assert_eq!(out.metadata().unwrap().mode() & 0o777, 0o444);
    assert_eq!(
        hash_nar_with_size(&out).unwrap().0,
        report.built[&drv].outputs["out"].nar_hash
    );
    assert_eq!(
        fs::read(store.local_physical_path(&fixed_out)).unwrap(),
        b"fixed"
    );
    assert_eq!(fs::read(input_file).unwrap(), b"allowed\n");
    assert_eq!(fs::read(secret).unwrap(), b"private\n");
    assert_eq!(dir_entry_count(work.path()), 0);
}

#[test]
fn missing_transitive_input_is_reported_before_launch() {
    let dir = TempDir::new().unwrap();
    let store = Arc::new(LocalBuildStore::open_local_root(dir.path()).unwrap());
    let root = make_text_path(DEFAULT_STORE_DIR, "root", b"root", &[]).unwrap();
    let missing = make_text_path(DEFAULT_STORE_DIR, "missing", b"", &[]).unwrap();
    fs::write(store.local_physical_path(&root), b"root").unwrap();
    let mut info = nix_rs_build::BuiltPathInfo::local(root.clone(), Hash::sha256(b"root"), 4);
    info.references.insert(missing.clone());
    store.register_output(info).unwrap();
    let (drv, _, _) = make_pure_drv(
        &store,
        "missing-transitive",
        &["out"],
        &[],
        &[root],
        "exit 42",
        &[],
    );
    let err = *BuildScheduler::new(store, BuildConfig::default())
        .build(&[BuildTarget::all_outputs(drv)])
        .unwrap_err();
    assert!(matches!(err, BuildError::MissingInput { input, .. } if input == missing));
}

#[test]
fn completion_hooks_can_wait_for_a_peer() {
    use std::sync::{Condvar, Mutex};
    let dir = TempDir::new().unwrap();
    let store = Arc::new(LocalBuildStore::open_local_root(dir.path()).unwrap());
    let targets: Vec<_> = ["hook-a", "hook-b"]
        .map(|name| {
            let (drv, _, _) =
                make_pure_drv(&store, name, &["out"], &[], &[], "echo ok > \"$out\"", &[]);
            BuildTarget::all_outputs(drv)
        })
        .into();
    let pair = (Mutex::new(0), Condvar::new());
    let mut config = BuildConfig::default();
    config.max_jobs = 2;
    config.sandbox.mode = SandboxMode::Disabled;
    config.event_hook = Some(Arc::new(move |event| {
        if matches!(event, nix_rs_build::BuildEvent::Succeeded { .. }) {
            let mut count = pair.0.lock().unwrap();
            *count += 1;
            pair.1.notify_all();
            let (count, _) = pair
                .1
                .wait_timeout_while(count, std::time::Duration::from_secs(5), |n| *n < 2)
                .unwrap();
            assert_eq!(*count, 2);
        }
    }));
    BuildScheduler::new(store, config).build(&targets).unwrap();
}

#[test]
fn rebuild_cannot_replace_metadata_for_different_bytes() {
    let dir = TempDir::new().unwrap();
    let store = Arc::new(LocalBuildStore::open_local_root(dir.path()).unwrap());
    let (path, mut drv, outs) = make_pure_drv(
        &store,
        "rebuild-check",
        &["out"],
        &[],
        &[],
        "echo original > \"$out\"",
        &[],
    );
    let targets = [BuildTarget::all_outputs(path.clone())];
    let mut config = BuildConfig::default();
    config.sandbox.mode = SandboxMode::Disabled;
    config.force_rebuild = true;
    let scheduler = BuildScheduler::new(store.clone(), config);
    scheduler.build(&targets).unwrap();
    scheduler.build(&targets).unwrap();
    drv.args[2] = b"echo different > \"$out\"".to_vec();
    store.insert_derivation(path, drv);
    assert!(matches!(
        *scheduler.build(&targets).unwrap_err(),
        BuildError::InvalidOutput { .. }
    ));
    let reopened = LocalBuildStore::open_local_root(dir.path()).unwrap();
    let dest = reopened.local_physical_path(&outs["out"]);
    assert_eq!(fs::read(&dest).unwrap(), b"original\n");
    let info = reopened.query_built_info(&outs["out"]).unwrap();
    assert_eq!(
        (info.nar_hash, info.nar_size),
        hash_nar_with_size(&dest).unwrap()
    );
    assert_eq!(dir_entry_count(store.physical_store_dir()), 2);
}

#[test]
fn invalid_policy_and_fixed_output_references_fail_closed_without_leaks() {
    let dir = TempDir::new().unwrap();
    let store = Arc::new(LocalBuildStore::open_local_root(dir.path()).unwrap());
    let mut config = BuildConfig::default();
    config.sandbox.mode = SandboxMode::Disabled;
    let scheduler = BuildScheduler::new(store.clone(), config);
    let (path, _, _) = make_pure_drv(
        &store,
        "bad-policy",
        &["out"],
        &[],
        &[],
        "echo test > \"$out\"",
        &[("disallowedReferences", "typo")],
    );
    assert!(matches!(
        *scheduler
            .build(&[BuildTarget::all_outputs(path)])
            .unwrap_err(),
        BuildError::UnsupportedDerivation { .. }
    ));
    let source = make_text_path(DEFAULT_STORE_DIR, "input", b"x", &[]).unwrap();
    fs::write(store.local_physical_path(&source), b"x").unwrap();
    let (path, _) = make_fod_drv(
        &store,
        "contains-ref",
        FileIngestionMethod::Flat,
        Hash::sha256(source.hash_part().as_bytes()),
        &format!("printf '{}' > \"$out\"", source.hash_part()),
    );
    let mut drv = store.load_derivation(&path).unwrap();
    drv.input_srcs.insert(source.clone());
    store.insert_derivation(path.clone(), drv);
    assert!(
        matches!(*scheduler.build(&[BuildTarget::all_outputs(path)]).unwrap_err(), BuildError::DisallowedReference { reference, .. } if reference == source)
    );
    let (path, _, _) = make_pure_drv(
        &store,
        "missing-second",
        &["a", "b"],
        &[],
        &[],
        "echo first > \"$a\"",
        &[],
    );
    let before = dir_entry_count(store.physical_store_dir());
    assert!(matches!(
        *scheduler
            .build(&[BuildTarget::all_outputs(path)])
            .unwrap_err(),
        BuildError::MissingOutput { .. }
    ));
    assert_eq!(dir_entry_count(store.physical_store_dir()), before);
    assert!(fs::read_dir(store.physical_store_dir()).unwrap().all(|e| !e
        .unwrap()
        .file_name()
        .to_string_lossy()
        .starts_with(".nix-rs-stage-")));
}

#[test]
#[cfg(target_os = "linux")]
fn sixteen_parallel_sandboxes_reap_pipelines_and_background_children() {
    let dir = TempDir::new().unwrap();
    let work = TempDir::new().unwrap();
    let store = Arc::new(
        LocalBuildStore::open_local_root(dir.path())
            .unwrap()
            .with_host_backing_store()
            .unwrap(),
    );
    let Some(tools) = find_host_coreutils_store_path() else {
        eprintln!("requires a NixOS coreutils closure");
        return;
    };
    let script = format!(
        r#"
        test -L /dev/ptmx
        test -c /dev/ptmx
        test ! -e /etc/resolv.conf
        {tools}/bin/yes | {tools}/bin/head -n1 > "$out"
        if test -n "${{BASH_VERSION:-}}"; then
            {tools}/bin/yes | {tools}/bin/head -n1 > /dev/null
            test "${{PIPESTATUS[0]}}" = 141
        fi
        ( {tools}/bin/sleep 30; echo late ) &
        printf 'done'
    "#
    );
    let targets: Vec<_> = (0..16)
        .map(|i| {
            let (drv, _, _) = make_pure_drv(
                &store,
                &format!("parallel-{i}"),
                &["out"],
                &[],
                std::slice::from_ref(&tools),
                &script,
                &[],
            );
            BuildTarget::all_outputs(drv)
        })
        .collect();
    let barrier = std::sync::Barrier::new(16);
    let mut config = BuildConfig::default();
    config.max_jobs = 16;
    config.timeout = Some(Duration::from_secs(10));
    config.max_silent_time = Some(Duration::from_secs(8));
    config.sandbox.work_dir = Some(work.path().to_owned());
    config.event_hook = Some(Arc::new(move |event| {
        if matches!(event, BuildEvent::Started { .. }) {
            barrier.wait();
        }
    }));
    let report = BuildScheduler::new(store.clone(), config)
        .build(&targets)
        .unwrap();
    assert_eq!(report.max_concurrency_observed, 16);
    assert_eq!(report.built.len(), 16);
    for built in report.built.values() {
        assert_eq!(built.log, "done");
        assert_eq!(
            fs::read(store.local_physical_path(&built.outputs["out"].path)).unwrap(),
            b"y\n"
        );
    }
    assert_eq!(dir_entry_count(work.path()), 0);
}

#[test]
fn staged_exit_does_not_wait_for_background_writer() {
    let dir = TempDir::new().unwrap();
    let store = Arc::new(LocalBuildStore::open_local_root(dir.path()).unwrap());
    let (path, _, _) = make_pure_drv(
        &store,
        "staged-exit",
        &["out"],
        &[],
        &[],
        "( while :; do :; done ) & echo ok > \"$out\"; printf 'last line'",
        &[],
    );
    let mut cfg = BuildConfig::default();
    cfg.sandbox.mode = SandboxMode::Disabled;
    cfg.timeout = Some(std::time::Duration::from_secs(2));
    let before = std::time::Instant::now();
    let report = BuildScheduler::new(store, cfg)
        .build(&[BuildTarget::all_outputs(path.clone())])
        .unwrap();
    assert!(before.elapsed() < std::time::Duration::from_secs(2));
    assert_eq!(report.built[&path].log, "last line");
}

#[test]
#[cfg(target_os = "linux")]
fn reject_sandbox_target_traversal_before_setup() {
    let dir = TempDir::new().unwrap();
    let store = Arc::new(LocalBuildStore::open_local_root(dir.path()).unwrap());
    let (path, _, _) = make_pure_drv(&store, "traversal", &["out"], &[], &[], "exit 42", &[]);
    for build_dir in [false, true] {
        let mut config = BuildConfig::default();
        if build_dir {
            config.sandbox.sandbox_build_dir = "/../escape".into();
        } else {
            config
                .sandbox
                .sandbox_paths
                .push(nix_rs_build::SandboxPathMapping {
                    source: "/dev/null".into(),
                    target: "/a/../../escape".into(),
                    read_only: true,
                });
        }
        let err = *BuildScheduler::new(store.clone(), config)
            .build(&[BuildTarget::all_outputs(path.clone())])
            .unwrap_err();
        assert!(
            matches!(err, BuildError::SandboxSetup { reason, .. } if reason.contains("without '..'"))
        );
    }
}

#[test]
#[cfg(target_os = "linux")]
fn staged_attrs_and_pass_as_file_use_final_paths_and_environment() {
    let dir = TempDir::new().unwrap();
    let store = Arc::new(LocalBuildStore::open_local_root(dir.path()).unwrap());
    let script = r#"
        test "$NIX_STORE" = /nix/store
        test "$NIX_BUILD_CORES" = 3
        test "$NIX_LOG_FD" = 2
        test "$NIX_BUILD_TOP" = "$PWD"
        test "$TMPDIR" = "$PWD"
        test "$PATH" = /custom
        test "$NIX_ATTRS_SH_FILE" = "$PWD/.attrs.sh"
        test "$NIX_ATTRS_JSON_FILE" = "$PWD/.attrs.json"
        test -z "${payload:-}"
        test "$( < "$payloadPath")" = "$out"
        . "$NIX_ATTRS_SH_FILE"
        test "${outputs[out]}" = "$out"
        test "${items[0]}" = "$out"
        test "${items[1]}" = "quote ' and \$HOME"
        test "${meta[flag]}" = 1
        test "$1" = "$out"
        printf '%s\n' "$out" > "$out"
        printf '%s' "$( < "$NIX_ATTRS_JSON_FILE")" >> "$out"
    "#;
    let (path, mut drv, outs) = make_pure_drv(
        &store,
        "staged-files",
        &["out"],
        &[],
        &[],
        script,
        &[
            ("NIX_STORE", "override"),
            ("NIX_BUILD_CORES", "0"),
            ("NIX_LOG_FD", "1"),
            ("NIX_BUILD_TOP", "/x"),
            ("TMPDIR", "/tmp"),
            ("NIX_ATTRS_JSON_FILE", "/x"),
            ("NIX_ATTRS_SH_FILE", "/x"),
            ("PATH", "/custom"),
            ("passAsFile", "payload"),
            ("payloadPath", "/x"),
        ],
    );
    let bash = fs::canonicalize("/bin/sh").unwrap();
    if !bash.ends_with("bash") {
        return;
    }
    drv.builder = bash.as_os_str().as_encoded_bytes().to_vec();
    let logical = outs["out"].as_str();
    drv.args.push(b"bash".to_vec());
    drv.args.push(logical.as_bytes().to_vec());
    drv.env
        .insert(b"payload".to_vec(), logical.as_bytes().to_vec());
    drv.env.insert(
        b"__json".to_vec(),
        serde_json::json!({
            "outputs": ["out"], "items": [logical, "quote ' and $HOME"],
            "ph": nix_rs_core::placeholder("out"), "meta": {"flag": true}
        })
        .to_string()
        .into_bytes(),
    );
    store.insert_derivation(path.clone(), drv);
    let mut config = BuildConfig::default();
    config.sandbox.mode = SandboxMode::Disabled;
    config.cores_per_job = 3;
    BuildScheduler::new(store.clone(), config)
        .build(&[BuildTarget::all_outputs(path)])
        .unwrap();
    let text = fs::read_to_string(store.local_physical_path(&outs["out"])).unwrap();
    let (staged, raw) = text.split_once('\n').unwrap();
    assert_ne!(staged, logical);
    let attrs: serde_json::Value = serde_json::from_str(raw).unwrap();
    assert_eq!(attrs["outputs"]["out"], staged);
    assert_eq!(attrs["items"][0], staged);
    assert_eq!(attrs["ph"], staged);
}

#[test]
#[cfg(target_os = "linux")]
fn network_enabled_fixed_output_gets_resolver_and_ca_bundle() {
    if !Path::new("/etc/ssl/certs/ca-certificates.crt").is_file() {
        return;
    }
    let dir = TempDir::new().unwrap();
    let store = Arc::new(
        LocalBuildStore::open_local_root(dir.path())
            .unwrap()
            .with_host_backing_store()
            .unwrap(),
    );
    let (path, _) = make_fod_drv(
        &store,
        "network-files",
        FileIngestionMethod::Flat,
        Hash::sha256(b"ok"),
        r#"test -s /etc/resolv.conf && test -s /etc/ssl/certs/ca-certificates.crt && printf ok > "$out""#,
    );
    let mut config = BuildConfig::default();
    config.sandbox.allow_network_for_fixed_output = true;
    BuildScheduler::new(store, config)
        .build(&[BuildTarget::all_outputs(path)])
        .unwrap();
}

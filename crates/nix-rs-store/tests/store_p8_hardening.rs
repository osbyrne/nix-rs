#![cfg_attr(
    test,
    allow(clippy::unwrap_used, clippy::expect_used, clippy::disallowed_types)
)]

//! Comprehensive P8-02 hardening & performance verification tests covering:
//! - SQLite `ultimate` preservation over `NULL` and signature set merging
//! - File cache `NarInfo.url` traversal/absolute/NUL rejection
//! - Bounded `ssh_serve` wire limits (string sets, NAR size/depth/items, import count)
//! - Concurrent `gc` vs `copy` safety under advisory `<state_dir>/gc.lock`
//! - Crash-safe GC `.trash/` sweep and multi-batch SQLite deletion
//! - Verification of pre-existing on-disk paths before registration in `copy` & `pull_paths`
//! - Post-order `0o555` directory permissions on unpacked store trees
//! - Direct cache-to-cache blob copy and concurrent HTTP push with request timeouts
//! - CSR `StoreGraph` topo sort, closure sizes, live marking, and single-pass SCCs

use base64::{engine::general_purpose::STANDARD, Engine};
use nix_rs_core::{make_text_path, nar, Hash, StorePath, DEFAULT_STORE_DIR};
use nix_rs_store::ssh_serve::{
    serve_local_store_with_limits, ServeClient, ServeLimits, SERVE_MAGIC_1, SERVE_PROTOCOL_VERSION,
};
use nix_rs_store::{
    collect_garbage, copy_paths, unpack_nar, CopyCompression, CopyConfig, Deduplication, GcConfig,
    NarInfo, SecretKey, StoreDbWriter, StoreEndpoint, StoreGraph, StoreLayout, TrustedKey,
    ValidPathInfo,
};
use ring::signature::{Ed25519KeyPair, KeyPair};
use rusqlite::params;
use std::collections::{BTreeSet, HashMap};
use std::fs;
use std::io::{BufRead, BufReader, Cursor, Read, Write};
use std::net::TcpListener;
use std::os::unix::fs::{symlink, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::{
    atomic::{AtomicBool, AtomicUsize, Ordering},
    Arc, Mutex,
};
use std::thread;
use std::time::{Duration, Instant};

fn make_key_files(dir: &Path) -> (PathBuf, String) {
    let seed = [99u8; 32];
    let kp = Ed25519KeyPair::from_seed_unchecked(&seed).unwrap();
    let mut raw = Vec::with_capacity(64);
    raw.extend_from_slice(&seed);
    raw.extend_from_slice(kp.public_key().as_ref());
    let sk_path = dir.join("secret.key");
    fs::write(&sk_path, format!("p8-key-1:{}", STANDARD.encode(&raw))).unwrap();
    let sk = SecretKey::from_file(&sk_path).unwrap();
    (sk_path, sk.public_key_string())
}

fn populate_entry(
    layout: &StoreLayout,
    writer: &mut StoreDbWriter,
    name: &str,
    files: &[(&str, &[u8], bool)],
    refs: &[&StorePath],
    deriver: Option<&StorePath>,
) -> StorePath {
    fs::create_dir_all(&layout.physical_store_dir).unwrap();
    let mut seed = Vec::new();
    for (rel, body, _) in files {
        seed.extend_from_slice(rel.as_bytes());
        seed.push(0);
        seed.extend_from_slice(body);
    }
    let sp = make_text_path(&layout.store_dir, name, &seed, &[]).unwrap();
    let dir = layout.physical_path(&sp);
    fs::create_dir_all(&dir).unwrap();
    for (rel, body, exec) in files {
        let p = dir.join(rel);
        if let Some(parent) = p.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(&p, body).unwrap();
        fs::set_permissions(
            &p,
            fs::Permissions::from_mode(if *exec { 0o555 } else { 0o444 }),
        )
        .unwrap();
    }
    let mut nar_bytes = Vec::new();
    nar::encode(&dir, &mut nar_bytes).unwrap();
    let nar_hash = Hash::sha256(&nar_bytes);

    let info = ValidPathInfo {
        path: sp.clone(),
        nar_hash,
        nar_size: nar_bytes.len() as u64,
        registration_time: 1_700_000_000,
        deriver: deriver.cloned(),
        references: refs.iter().map(|r| (*r).clone()).collect(),
        ultimate: true,
        signatures: BTreeSet::new(),
        ca: None,
        provenance: None,
        has_provenance_field: false,
    };
    writer.register_valid_paths(&[info]).unwrap();
    sp
}

#[test]
fn store_db_writer_preserves_ultimate_over_null_and_merges_signatures() {
    let tmp = tempfile::tempdir().unwrap();
    let layout = StoreLayout::with_root(tmp.path(), None);
    let mut writer = layout.open_writer().unwrap();

    let sp = make_text_path(DEFAULT_STORE_DIR, "sig-merge-pkg", b"payload", &[]).unwrap();
    let nar_hash = Hash::sha256(b"fake-nar");

    // Seed an upstream-Nix-style row where `ultimate` is explicitly NULL and one sig exists.
    writer
        .connection()
        .execute(
            "INSERT INTO ValidPaths (path, hash, registrationTime, narSize, ultimate, sigs)
             VALUES (?1, ?2, 1700000000, 42, NULL, 'key-a:AAAA')",
            params![sp.as_str(), format!("sha256:{}", nar_hash.to_hex())],
        )
        .unwrap();

    // Re-register with `ultimate = true` and `key-b:BBBB`.
    // Previously `MAX(NULL, 1)` evaluated to NULL and `COALESCE` clobbered `key-a:AAAA`!
    let entry1 = ValidPathInfo {
        path: sp.clone(),
        nar_hash,
        nar_size: 42,
        registration_time: 1_700_000_100,
        deriver: None,
        references: BTreeSet::new(),
        ultimate: true,
        signatures: BTreeSet::from(["key-b:BBBB".to_owned()]),
        ca: None,
        provenance: None,
        has_provenance_field: false,
    };
    writer.register_valid_paths(&[entry1]).unwrap();

    let reader = layout.open_reader().unwrap();
    let got1 = reader.query_path_info(&sp).unwrap().unwrap();
    assert!(
        got1.ultimate,
        "ultimate=true must not be wiped by MAX(NULL, 1)"
    );
    assert_eq!(
        got1.signatures,
        BTreeSet::from(["key-a:AAAA".to_owned(), "key-b:BBBB".to_owned()]),
        "signatures must be merged, not overwritten"
    );

    // Re-register again with `ultimate = false` and `key-c:CCCC`:
    // `ultimate` must stay true and all 3 signatures must be preserved!
    let entry2 = ValidPathInfo {
        path: sp.clone(),
        nar_hash,
        nar_size: 42,
        registration_time: 1_700_000_200,
        deriver: None,
        references: BTreeSet::new(),
        ultimate: false,
        signatures: BTreeSet::from(["key-c:CCCC".to_owned()]),
        ca: None,
        provenance: None,
        has_provenance_field: false,
    };
    writer.register_valid_paths(&[entry2]).unwrap();

    let got2 = reader.query_path_info(&sp).unwrap().unwrap();
    assert!(got2.ultimate, "ultimate=true must never downgrade to false");
    assert_eq!(
        got2.signatures,
        BTreeSet::from([
            "key-a:AAAA".to_owned(),
            "key-b:BBBB".to_owned(),
            "key-c:CCCC".to_owned()
        ])
    );
}

#[test]
fn file_cache_copy_rejects_path_traversal_absolute_and_nul_narinfo_urls() {
    let tmp = tempfile::tempdir().unwrap();
    let cache_dir = tmp.path().join("cache");
    let dst_root = tmp.path().join("dst");
    fs::create_dir_all(cache_dir.join("nar")).unwrap();

    // Write a decoy file outside the cache directory.
    let outside = tmp.path().join("outside.nar");
    fs::write(&outside, b"secret-outside-data").unwrap();

    let sp = make_text_path(DEFAULT_STORE_DIR, "evil-url-pkg", b"x", &[]).unwrap();
    let nar_hash = Hash::sha256(b"dummy");

    for bad_url in [
        "../outside.nar",
        "nar/../../outside.nar",
        "/etc/passwd",
        "nar/bad\0name.nar",
        "file:///etc/passwd",
    ] {
        let narinfo = format!(
            "StorePath: {}\nURL: {bad_url}\nCompression: none\nNarHash: sha256:{}\nNarSize: 10\n",
            sp.as_str(),
            nar_hash.to_base32()
        );
        fs::write(cache_dir.join(format!("{}.narinfo", sp.hash_part())), narinfo).unwrap();

        let mut cfg = CopyConfig::new(
            StoreEndpoint::FileBinaryCache {
                dir: cache_dir.clone(),
                compression: CopyCompression::None,
                secret_key: None,
            },
            StoreEndpoint::Local {
                root: Some(dst_root.clone()),
                store_dir: DEFAULT_STORE_DIR.to_owned(),
            },
        );
        cfg.check_sigs = false;
        let err = copy_paths(&cfg, std::slice::from_ref(&sp)).unwrap_err();
        assert!(
            err.contains("rejected") || err.contains("invalid"),
            "expected file:// traversal/absolute/NUL rejection for {bad_url:?}, got: {err}"
        );
    }
}

#[test]
fn serve_wire_decoding_enforces_string_set_and_nar_limits() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("store");

    let run_server_with_raw_request = |req_bytes: Vec<u8>, limits: ServeLimits| -> Result<(), String> {
        let mut req_cur = Cursor::new(req_bytes);
        let mut resp = Vec::new();
        serve_local_store_with_limits(Some(&root), DEFAULT_STORE_DIR, true, &limits, &mut req_cur, &mut resp)
    };

    let handshake_prefix = || {
        let mut buf = Vec::new();
        buf.extend_from_slice(&SERVE_MAGIC_1.to_le_bytes());
        buf.extend_from_slice(&SERVE_PROTOCOL_VERSION.to_le_bytes());
        buf
    };

    // 1. String set count limit exceeded on CMD_QUERY_VALID_PATHS (cmd = 1).
    {
        let mut req = handshake_prefix();
        req.extend_from_slice(&1u64.to_le_bytes()); // CMD_QUERY_VALID_PATHS
        req.extend_from_slice(&0u64.to_le_bytes()); // lock
        req.extend_from_slice(&0u64.to_le_bytes()); // substitute
        req.extend_from_slice(&5u64.to_le_bytes()); // count = 5 > limit 3
        let limits = ServeLimits {
            max_string_set_count: 3,
            ..Default::default()
        };
        let err = run_server_with_raw_request(req, limits).unwrap_err();
        assert!(err.contains("too many"), "unexpected err: {err}");
    }

    // 2. String set cumulative bytes limit exceeded.
    {
        let mut req = handshake_prefix();
        req.extend_from_slice(&1u64.to_le_bytes()); // CMD_QUERY_VALID_PATHS
        req.extend_from_slice(&0u64.to_le_bytes());
        req.extend_from_slice(&0u64.to_le_bytes());
        req.extend_from_slice(&2u64.to_le_bytes()); // 2 strings of 40 bytes = 80 > 64
        for _ in 0..2 {
            let s = "a".repeat(40);
            req.extend_from_slice(&(s.len() as u64).to_le_bytes());
            req.extend_from_slice(s.as_bytes());
        }
        let limits = ServeLimits {
            max_string_set_bytes: 64,
            ..Default::default()
        };
        let err = run_server_with_raw_request(req, limits).unwrap_err();
        assert!(err.contains("too large"), "unexpected err: {err}");
    }

    // Build a nested tree for NAR size / depth / items tests.
    let fixture = tmp.path().join("fixture");
    fs::create_dir_all(fixture.join("a/b/c")).unwrap();
    fs::write(fixture.join("a/b/c/f1"), vec![b'X'; 2048]).unwrap();
    fs::write(fixture.join("a/f2"), b"hello").unwrap();
    let mut nar_bytes = Vec::new();
    nar::encode(&fixture, &mut nar_bytes).unwrap();

    let import_request_for_nar = |nar: &[u8]| {
        let mut req = handshake_prefix();
        req.extend_from_slice(&4u64.to_le_bytes()); // CMD_IMPORT_PATHS
        req.extend_from_slice(&1u64.to_le_bytes()); // more = 1
        req.extend_from_slice(nar);
        req
    };

    // 3. NAR payload size limit exceeded.
    {
        let limits = ServeLimits {
            max_nar_bytes: 512,
            ..Default::default()
        };
        let err = run_server_with_raw_request(import_request_for_nar(&nar_bytes), limits).unwrap_err();
        assert!(err.contains("maximum allowed size"), "unexpected err: {err}");
    }

    // 4. NAR nesting depth limit exceeded (root -> a -> b -> c = depth 4 > limit 2).
    {
        let limits = ServeLimits {
            max_nar_depth: 2,
            ..Default::default()
        };
        let err = run_server_with_raw_request(import_request_for_nar(&nar_bytes), limits).unwrap_err();
        assert!(err.contains("nesting depth"), "unexpected err: {err}");
    }

    // 5. NAR item count limit exceeded (4 dirs + 2 files = 6 items > limit 3).
    {
        let limits = ServeLimits {
            max_nar_items: 3,
            ..Default::default()
        };
        let err = run_server_with_raw_request(import_request_for_nar(&nar_bytes), limits).unwrap_err();
        assert!(err.contains("item count"), "unexpected err: {err}");
    }
}

#[test]
fn concurrent_gc_and_copy_coordinate_safely_under_gc_lock() {
    let tmp = tempfile::tempdir().unwrap();
    let src_root = tmp.path().join("src");
    let dst_root = tmp.path().join("dst");
    let src_layout = StoreLayout::with_root(&src_root, None);
    let dst_layout = StoreLayout::with_root(&dst_root, None);

    let mut src_writer = src_layout.open_writer().unwrap();
    let mut dst_writer = dst_layout.open_writer().unwrap();
    fs::create_dir_all(dst_layout.state_dir.join("gcroots")).unwrap();

    // Seed a live root and a dead path in destination.
    let live_base = populate_entry(&dst_layout, &mut dst_writer, "live-base", &[("ok", b"1", false)], &[], None);
    let _dead_old = populate_entry(&dst_layout, &mut dst_writer, "dead-old", &[("old", b"0", false)], &[], None);
    symlink(
        live_base.as_str(),
        dst_layout.state_dir.join("gcroots/keep-base"),
    )
    .unwrap();

    // Part A: Hold shared `gc.lock`, spawn exclusive `collect_garbage`, verify GC blocks until released!
    let shared_lock = dst_layout.lock_shared().unwrap();
    let gc_started = Arc::new(AtomicBool::new(false));
    let gc_finished = Arc::new(AtomicBool::new(false));
    let gc_started_c = Arc::clone(&gc_started);
    let gc_finished_c = Arc::clone(&gc_finished);
    let dst_root_c = dst_root.clone();

    let gc_thread = thread::spawn(move || {
        gc_started_c.store(true, Ordering::SeqCst);
        let rep = collect_garbage(&GcConfig::with_root(&dst_root_c, None)).unwrap();
        gc_finished_c.store(true, Ordering::SeqCst);
        rep
    });

    while !gc_started.load(Ordering::SeqCst) {
        thread::sleep(Duration::from_millis(2));
    }
    thread::sleep(Duration::from_millis(60));
    assert!(
        !gc_finished.load(Ordering::SeqCst),
        "GC must block while shared gc.lock is held by a concurrent writer"
    );
    drop(shared_lock);

    let gc_report = gc_thread.join().unwrap();
    assert!(gc_finished.load(Ordering::SeqCst));
    assert!(gc_report.live_paths.contains(&live_base));
    assert_eq!(gc_report.deleted_paths.len(), 1);

    // Part B: Concurrent stress loop of `copy_paths` (with GC roots created) vs `collect_garbage`.
    let mut src_paths = Vec::new();
    for i in 0..8 {
        let sp = populate_entry(
            &src_layout,
            &mut src_writer,
            &format!("concurrent-pkg-{i}"),
            &[("bin/run", format!("payload-{i}").as_bytes(), true)],
            &[],
            None,
        );
        // Pin half of them as GC roots in dst before copying.
        if i % 2 == 0 {
            symlink(
                sp.as_str(),
                dst_layout.state_dir.join(format!("gcroots/root-{i}")),
            )
            .unwrap();
        }
        src_paths.push(sp);
    }

    let copy_cfg = CopyConfig::new(
        StoreEndpoint::Local {
            root: Some(src_root.clone()),
            store_dir: DEFAULT_STORE_DIR.to_owned(),
        },
        StoreEndpoint::Local {
            root: Some(dst_root.clone()),
            store_dir: DEFAULT_STORE_DIR.to_owned(),
        },
    );

    let stop_gc = Arc::new(AtomicBool::new(false));
    let stop_gc_c = Arc::clone(&stop_gc);
    let dst_root_gc = dst_root.clone();
    let gc_loop = thread::spawn(move || {
        while !stop_gc_c.load(Ordering::Relaxed) {
            collect_garbage(&GcConfig::with_root(&dst_root_gc, None)).unwrap();
            thread::sleep(Duration::from_millis(5));
        }
    });

    for sp in &src_paths {
        copy_paths(&copy_cfg, std::slice::from_ref(sp)).unwrap();
    }
    stop_gc.store(true, Ordering::Relaxed);
    gc_loop.join().unwrap();

    // Final GC: every rooted copied path MUST still be valid in SQLite and intact on disk!
    collect_garbage(&GcConfig::with_root(&dst_root, None)).unwrap();
    let reader = dst_layout.open_reader().unwrap();
    for (i, sp) in src_paths.iter().enumerate() {
        if i % 2 == 0 {
            assert!(reader.is_valid_path(sp).unwrap(), "rooted path {sp} lost");
            assert!(dst_layout.physical_path(sp).join("bin/run").is_file());
        }
    }
}

#[test]
fn gc_crash_safe_trash_sweep_and_batched_sqlite_deletion() {
    let tmp = tempfile::tempdir().unwrap();
    let layout = StoreLayout::with_root(tmp.path(), None);
    let mut writer = layout.open_writer().unwrap();
    fs::create_dir_all(layout.state_dir.join("gcroots")).unwrap();

    let live = populate_entry(&layout, &mut writer, "batch-live", &[("a", b"keep", false)], &[], None);
    symlink(live.as_str(), layout.state_dir.join("gcroots/live")).unwrap();

    // Create 265 dead store paths (> GC_DB_BATCH_SIZE = 250) to exercise multi-batch deletion.
    let mut dead_paths = Vec::with_capacity(265);
    for i in 0..265 {
        let sp = populate_entry(
            &layout,
            &mut writer,
            &format!("batch-dead-{i:03}"),
            &[("f", format!("dead-{i}").as_bytes(), false)],
            &[],
            None,
        );
        dead_paths.push(sp);
    }

    // Plant a leftover `.trash` entry simulating a prior crashed GC run.
    let trash_dir = layout.trash_dir();
    fs::create_dir_all(trash_dir.join("leftover-dir")).unwrap();
    fs::write(trash_dir.join("leftover-dir/junk"), b"stale").unwrap();
    fs::set_permissions(trash_dir.join("leftover-dir/junk"), fs::Permissions::from_mode(0o444))
        .unwrap();
    fs::set_permissions(trash_dir.join("leftover-dir"), fs::Permissions::from_mode(0o555))
        .unwrap();

    let report = collect_garbage(&GcConfig::with_root(tmp.path(), None)).unwrap();
    assert_eq!(report.deleted_paths.len(), 265);
    assert!(!trash_dir.exists(), ".trash should be swept and removed");
    assert!(layout.physical_path(&live).exists());
    for sp in &dead_paths {
        assert!(!layout.physical_path(sp).exists());
    }
    let reader = layout.open_reader().unwrap();
    assert_eq!(reader.query_all_valid_paths().unwrap(), BTreeSet::from([live]));
}

#[test]
fn copy_and_pull_verify_preexisting_on_disk_paths_and_seal_unpacked_dirs_0o555() {
    let tmp = tempfile::tempdir().unwrap();
    let src_root = tmp.path().join("src");
    let dst_root = tmp.path().join("dst");
    let src_layout = StoreLayout::with_root(&src_root, None);
    let dst_layout = StoreLayout::with_root(&dst_root, None);

    let mut src_writer = src_layout.open_writer().unwrap();
    let pkg = populate_entry(
        &src_layout,
        &mut src_writer,
        "verify-pkg",
        &[
            ("sub/nested/data.txt", b"authentic-content", false),
            ("bin/tool", b"#!/bin/sh\necho ok\n", true),
        ],
        &[],
        None,
    );

    // 1. Tamper: plant a corrupt unregistered directory at `dst` BEFORE `copy_local_to_local`.
    let dst_phys = dst_layout.physical_path(&pkg);
    fs::create_dir_all(dst_phys.join("sub/nested")).unwrap();
    fs::write(dst_phys.join("sub/nested/data.txt"), b"TAMPERED!").unwrap();

    let cfg = CopyConfig::new(
        StoreEndpoint::Local {
            root: Some(src_root.clone()),
            store_dir: DEFAULT_STORE_DIR.to_owned(),
        },
        StoreEndpoint::Local {
            root: Some(dst_root.clone()),
            store_dir: DEFAULT_STORE_DIR.to_owned(),
        },
    );
    let err = copy_paths(&cfg, std::slice::from_ref(&pkg)).unwrap_err();
    assert!(
        err.contains("conflicting NAR"),
        "expected conflict error for tampered pre-existing path, got: {err}"
    );
    // Must NOT have registered the tampered path in DB!
    assert!(!dst_layout.db_path().exists());

    // 2. Clean destination: unpack must succeed AND seal all directories to 0o555 post-order!
    fs::remove_dir_all(&dst_phys).unwrap();
    let report = copy_paths(&cfg, std::slice::from_ref(&pkg)).unwrap();
    assert_eq!(report.copied_paths, vec![pkg.clone()]);

    assert_eq!(dst_phys.metadata().unwrap().mode() & 0o777, 0o555);
    assert_eq!(dst_phys.join("sub").metadata().unwrap().mode() & 0o777, 0o555);
    assert_eq!(
        dst_phys.join("sub/nested").metadata().unwrap().mode() & 0o777,
        0o555
    );
    assert_eq!(
        dst_phys.join("sub/nested/data.txt").metadata().unwrap().mode() & 0o777,
        0o444
    );
    assert_eq!(
        dst_phys.join("bin/tool").metadata().unwrap().mode() & 0o777,
        0o555
    );

    // 3. Also test `unpack_nar` directly seals nested directories to 0o555.
    let mut nar_bytes = Vec::new();
    nar::encode(&src_layout.physical_path(&pkg), &mut nar_bytes).unwrap();
    let ni = NarInfo {
        path: pkg.clone(),
        nar_hash: Hash::sha256(&nar_bytes),
        nar_size: nar_bytes.len() as u64,
        references: BTreeSet::new(),
        url: String::new(),
        compression: "none".to_owned(),
        file_hash: None,
        file_size: None,
        deriver: None,
        ca: None,
        signature: String::new(),
    };
    let unpack_store = tmp.path().join("unpack-store");
    fs::create_dir_all(&unpack_store).unwrap();
    let unpacked = unpack_nar(
        nar_bytes.as_slice(),
        &ni,
        &unpack_store,
        Deduplication::None,
    )
    .unwrap();
    assert_eq!(unpacked.metadata().unwrap().mode() & 0o777, 0o555);
    assert_eq!(unpacked.join("sub").metadata().unwrap().mode() & 0o777, 0o555);
    assert_eq!(
        unpacked.join("sub/nested").metadata().unwrap().mode() & 0o777,
        0o555
    );

    // 4. Test `ServeClient::dump_store_path_into_dir` (streaming `nar::decode_one`) seals dirs 0o555
    //    and leaves the stream aligned for subsequent protocol commands!
    let (c_read, mut s_write) = std::io::pipe().unwrap();
    let (mut s_read, c_write) = std::io::pipe().unwrap();
    let srv_src = src_root.clone();
    let srv = thread::spawn(move || {
        serve_local_store_with_limits(
            Some(&srv_src),
            DEFAULT_STORE_DIR,
            false,
            &ServeLimits::default(),
            &mut s_read,
            &mut s_write,
        )
    });
    let mut client = ServeClient::handshake(c_read, c_write).unwrap();
    let streamed_root = tmp.path().join("streamed-root");
    let (h, sz) = client.dump_store_path_into_dir(&pkg, &streamed_root).unwrap();
    assert_eq!(h, ni.nar_hash);
    assert_eq!(sz, ni.nar_size);
    assert_eq!(streamed_root.metadata().unwrap().mode() & 0o777, 0o555);
    assert_eq!(
        streamed_root.join("sub/nested").metadata().unwrap().mode() & 0o777,
        0o555
    );
    // Stream must still be perfectly aligned for a follow-up query!
    let valid = client
        .query_valid_paths(DEFAULT_STORE_DIR, std::slice::from_ref(&pkg), false)
        .unwrap();
    assert!(valid.contains(&pkg));
    drop(client);
    srv.join().unwrap().unwrap();
}

#[test]
fn direct_cache_to_cache_copy_and_concurrent_http_push_with_timeout() {
    let tmp = tempfile::tempdir().unwrap();
    let src_root = tmp.path().join("src");
    let src_layout = StoreLayout::with_root(&src_root, None);
    let mut src_writer = src_layout.open_writer().unwrap();

    let (sk_path, pub_key_str) = make_key_files(tmp.path());

    // Create 4 independent paths so concurrent HTTP push can upload them in parallel.
    let mut pkgs = Vec::new();
    for i in 0..4 {
        pkgs.push(populate_entry(
            &src_layout,
            &mut src_writer,
            &format!("conc-http-{i}"),
            &[("data.bin", format!("http-payload-{i}").as_bytes(), false)],
            &[],
            None,
        ));
    }

    // Mock HTTP binary cache that adds a 60ms delay on NAR PUTs and measures peak concurrency.
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let store_map: Arc<Mutex<HashMap<String, Vec<u8>>>> = Arc::new(Mutex::new(HashMap::new()));
    let active_puts = Arc::new(AtomicUsize::new(0));
    let max_concurrent_puts = Arc::new(AtomicUsize::new(0));
    let stop = Arc::new(AtomicBool::new(false));
    let stall_mode = Arc::new(AtomicBool::new(false));

    let map_srv = Arc::clone(&store_map);
    let active_srv = Arc::clone(&active_puts);
    let max_srv = Arc::clone(&max_concurrent_puts);
    let stop_srv = Arc::clone(&stop);
    let stall_srv = Arc::clone(&stall_mode);

    listener.set_nonblocking(true).unwrap();
    let server_thread = thread::spawn(move || {
        while !stop_srv.load(Ordering::Relaxed) {
            let Ok((mut stream, _)) = listener.accept() else {
                thread::sleep(Duration::from_millis(2));
                continue;
            };
            stream.set_nonblocking(false).unwrap();
            let map = Arc::clone(&map_srv);
            let active = Arc::clone(&active_srv);
            let max_c = Arc::clone(&max_srv);
            let stall = Arc::clone(&stall_srv);
            thread::spawn(move || {
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut req_line = String::new();
                if reader.read_line(&mut req_line).unwrap_or(0) == 0 {
                    return;
                }
                let mut parts = req_line.split_whitespace();
                let method = parts.next().unwrap_or("").to_owned();
                let path = parts.next().unwrap_or("").to_owned();
                let mut content_len = 0usize;
                loop {
                    let mut hdr = String::new();
                    if reader.read_line(&mut hdr).unwrap_or(0) == 0 || hdr == "\r\n" {
                        break;
                    }
                    if let Some((k, v)) = hdr.split_once(':') {
                        if k.eq_ignore_ascii_case("content-length") {
                            content_len = v.trim().parse().unwrap_or(0);
                        }
                    }
                }
                let mut body = vec![0u8; content_len];
                if content_len > 0 && reader.read_exact(&mut body).is_err() {
                    return;
                }

                if stall.load(Ordering::Relaxed) {
                    thread::sleep(Duration::from_secs(2));
                    return;
                }

                match method.as_str() {
                    "HEAD" => {
                        let exists = map.lock().unwrap().contains_key(&path);
                        let status = if exists { "200 OK" } else { "404 Not Found" };
                        let _ = write!(
                            stream,
                            "HTTP/1.1 {status}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                        );
                    }
                    "PUT" => {
                        if path.starts_with("/nar/") {
                            let cur = active.fetch_add(1, Ordering::SeqCst) + 1;
                            max_c.fetch_max(cur, Ordering::SeqCst);
                            thread::sleep(Duration::from_millis(60));
                            active.fetch_sub(1, Ordering::SeqCst);
                        }
                        map.lock().unwrap().insert(path, body);
                        let _ = write!(
                            stream,
                            "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                        );
                    }
                    "GET" => {
                        if let Some(data) = map.lock().unwrap().get(&path).cloned() {
                            let _ = write!(
                                stream,
                                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                data.len()
                            );
                            let _ = stream.write_all(&data);
                        } else {
                            let _ = write!(
                                stream,
                                "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                            );
                        }
                    }
                    _ => {}
                }
            });
        }
    });

    let base_url = format!("http://{addr}");

    // 1. Concurrent Local -> HTTP push must overlap NAR PUTs (peak concurrency >= 2).
    let mut push_cfg = CopyConfig::new(
        StoreEndpoint::Local {
            root: Some(src_root.clone()),
            store_dir: DEFAULT_STORE_DIR.to_owned(),
        },
        StoreEndpoint::HttpBinaryCache {
            base_url: base_url.clone(),
            compression: CopyCompression::Zstd,
            secret_key: Some(sk_path.clone()),
        },
    );
    push_cfg.concurrency = 4;
    let push_rep = copy_paths(&push_cfg, &pkgs).unwrap();
    assert_eq!(push_rep.copied_paths.len(), 4);
    assert!(
        max_concurrent_puts.load(Ordering::SeqCst) >= 2,
        "expected concurrent HTTP NAR uploads (peak concurrency was {})",
        max_concurrent_puts.load(Ordering::SeqCst)
    );

    // 2. Direct cache-to-cache copy: HTTP -> file:// -> file:// (no local unpack/re-encode!).
    let file_cache_a = tmp.path().join("fcache-a");
    let file_cache_b = tmp.path().join("fcache-b");

    let mut http_to_file = CopyConfig::new(
        StoreEndpoint::HttpBinaryCache {
            base_url: base_url.clone(),
            compression: CopyCompression::Zstd,
            secret_key: None,
        },
        StoreEndpoint::FileBinaryCache {
            dir: file_cache_a.clone(),
            compression: CopyCompression::Zstd,
            secret_key: None,
        },
    );
    http_to_file.trusted_keys = vec![TrustedKey::parse(&pub_key_str).unwrap()];
    let c2c_1 = copy_paths(&http_to_file, &pkgs).unwrap();
    assert_eq!(c2c_1.copied_paths.len(), 4);
    assert!(file_cache_a.join("nix-cache-info").is_file());

    let mut file_to_file = CopyConfig::new(
        StoreEndpoint::FileBinaryCache {
            dir: file_cache_a.clone(),
            compression: CopyCompression::Zstd,
            secret_key: None,
        },
        StoreEndpoint::FileBinaryCache {
            dir: file_cache_b.clone(),
            compression: CopyCompression::Zstd,
            secret_key: None,
        },
    );
    file_to_file.trusted_keys = vec![TrustedKey::parse(&pub_key_str).unwrap()];
    let c2c_2 = copy_paths(&file_to_file, &pkgs).unwrap();
    assert_eq!(c2c_2.copied_paths.len(), 4);

    // Pull from `file_cache_b` into a fresh local store to verify end-to-end integrity!
    let final_dst = tmp.path().join("final-dst");
    let mut verify_pull = CopyConfig::new(
        StoreEndpoint::FileBinaryCache {
            dir: file_cache_b,
            compression: CopyCompression::Zstd,
            secret_key: None,
        },
        StoreEndpoint::Local {
            root: Some(final_dst.clone()),
            store_dir: DEFAULT_STORE_DIR.to_owned(),
        },
    );
    verify_pull.trusted_keys = vec![TrustedKey::parse(&pub_key_str).unwrap()];
    let pulled = copy_paths(&verify_pull, &pkgs).unwrap();
    assert_eq!(pulled.copied_paths.len(), 4);

    // 3. Stalled HTTP server must fail promptly within `request_timeout`!
    stall_mode.store(true, Ordering::SeqCst);
    let extra_pkg = populate_entry(
        &src_layout,
        &mut src_writer,
        "timeout-pkg",
        &[("x", b"y", false)],
        &[],
        None,
    );
    push_cfg.request_timeout = Duration::from_millis(150);
    let start = Instant::now();
    let err = copy_paths(&push_cfg, std::slice::from_ref(&extra_pkg)).unwrap_err();
    assert!(
        err.contains("timed out"),
        "expected HTTP push timeout error, got: {err}"
    );
    assert!(
        start.elapsed() < Duration::from_secs(2),
        "HTTP push did not respect request_timeout"
    );

    stop.store(true, Ordering::Relaxed);
    server_thread.join().unwrap();
}

#[test]
fn csr_store_graph_handles_topo_sort_closure_sizes_and_cyclic_sccs() {
    let tmp = tempfile::tempdir().unwrap();
    let layout = StoreLayout::with_root(tmp.path(), None);
    let mut writer = layout.open_writer().unwrap();

    // Build a graph with a diamond + a mutual cycle (cyc_a <-> cyc_b) + a deriver.
    let drv = populate_entry(&layout, &mut writer, "pkg.drv", &[("d", b"drv", false)], &[], None);
    let shared = populate_entry(&layout, &mut writer, "shared", &[("s", b"shared", false)], &[], None);
    let left = populate_entry(&layout, &mut writer, "left", &[("l", b"left", false)], &[&shared], None);
    let right = populate_entry(&layout, &mut writer, "right", &[("r", b"right", false)], &[&shared], None);
    let top = populate_entry(
        &layout,
        &mut writer,
        "top",
        &[("t", b"top", false)],
        &[&left, &right],
        Some(&drv),
    );
    let cyc_a = populate_entry(&layout, &mut writer, "cyc-a", &[("a", b"a", false)], &[], None);
    let cyc_b = populate_entry(&layout, &mut writer, "cyc-b", &[("b", b"b", false)], &[&cyc_a], None);
    // Close the cycle in SQLite: cyc_a -> cyc_b.
    {
        let conn = writer.connection();
        let aid: i64 = conn
            .query_row("SELECT id FROM ValidPaths WHERE path = ?1", [cyc_a.as_str()], |r| r.get(0))
            .unwrap();
        let bid: i64 = conn
            .query_row("SELECT id FROM ValidPaths WHERE path = ?1", [cyc_b.as_str()], |r| r.get(0))
            .unwrap();
        conn.execute(
            "INSERT OR IGNORE INTO Refs (referrer, reference) VALUES (?1, ?2)",
            params![aid, bid],
        )
        .unwrap();
    }

    let reader = layout.open_reader().unwrap();
    let graph = reader.load_graph().unwrap();
    assert_eq!(graph.len(), 7);

    let top_id = graph.find(&top).unwrap();
    let drv_id = graph.find(&drv).unwrap();
    let cyc_a_id = graph.find(&cyc_a).unwrap();
    let cyc_b_id = graph.find(&cyc_b).unwrap();

    // `mark_live` with `keep_derivations = true` keeps `drv`!
    let live = graph.mark_live(&[top_id], true, false);
    assert!(live[top_id.index()]);
    assert!(live[drv_id.index()]);
    assert!(!live[cyc_a_id.index()]);
    assert!(!live[cyc_b_id.index()]);

    // `mark_live` starting at `drv` with `keep_outputs = true` keeps `top` and its closure!
    let live_out = graph.mark_live(&[drv_id], false, true);
    assert!(live_out[top_id.index()]);
    assert!(live_out[graph.find(&shared).unwrap().index()]);

    // Single-pass `reverse_topo_sccs` over dead nodes groups `{cyc_a, cyc_b}` into one SCC!
    let dead: Vec<bool> = live.iter().map(|&l| !l).collect();
    let sccs = graph.reverse_topo_sccs(&dead);
    assert_eq!(sccs.len(), 1);
    assert_eq!(sccs[0].len(), 2);
    assert!(sccs[0].contains(&cyc_a_id));
    assert!(sccs[0].contains(&cyc_b_id));

    // Verify `StoreGraph::from_valid_path_infos` agrees with `load_graph` on closure sizes.
    let all_infos = reader.query_all_valid_path_infos().unwrap();
    let mem_graph = StoreGraph::from_valid_path_infos(&all_infos);
    let sz_sql = graph.closure_sizes(&[top_id])[0].1;
    let sz_mem = mem_graph.closure_sizes(&[mem_graph.find(&top).unwrap()])[0].1;
    assert_eq!(sz_sql, sz_mem);
    assert_eq!(
        sz_sql,
        all_infos[&top].nar_size
            + all_infos[&left].nar_size
            + all_infos[&right].nar_size
            + all_infos[&shared].nar_size
    );
}

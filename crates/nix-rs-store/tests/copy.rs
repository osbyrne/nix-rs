#![cfg_attr(
    test,
    allow(clippy::unwrap_used, clippy::expect_used, clippy::disallowed_types)
)]

use base64::{engine::general_purpose::STANDARD, Engine};
use nix_rs_core::{make_text_path, nar, Hash, StorePath, DEFAULT_STORE_DIR};
use nix_rs_store::{
    copy_paths, serve_local_store, CopyCompression, CopyConfig, LocalStoreReader, SecretKey,
    ServeClient, StoreConfig, StoreEndpoint, TrustedKey,
};
use ring::signature::{Ed25519KeyPair, KeyPair};
use rusqlite::{params, Connection};
use std::collections::{BTreeSet, HashMap};
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc, Mutex,
};
use std::thread;

fn init_test_store(root: &Path) {
    fs::create_dir_all(root.join("nix/store")).unwrap();
    fs::create_dir_all(root.join("nix/var/nix/db")).unwrap();
    let conn = Connection::open(root.join("nix/var/nix/db/db.sqlite")).unwrap();
    conn.execute_batch(
        "PRAGMA foreign_keys = ON;
         CREATE TABLE IF NOT EXISTS ValidPaths (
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
         CREATE TABLE IF NOT EXISTS Refs (
             referrer  integer not null,
             reference integer not null,
             primary key (referrer, reference),
             foreign key (referrer) references ValidPaths(id) on delete cascade,
             foreign key (reference) references ValidPaths(id) on delete restrict
         );",
    )
    .unwrap();
}

fn populate_entry(
    root: &Path,
    name: &str,
    files: &[(&str, &[u8], bool)],
    refs: &[&StorePath],
) -> StorePath {
    let mut seed = Vec::new();
    for (rel, body, _) in files {
        seed.extend_from_slice(rel.as_bytes());
        seed.push(0);
        seed.extend_from_slice(body);
    }
    let sp = make_text_path(DEFAULT_STORE_DIR, name, &seed, &[]).unwrap();
    let dir = root.join("nix/store").join(sp.base_name());
    fs::create_dir_all(&dir).unwrap();
    for (rel, body, exec) in files {
        let p = dir.join(rel);
        if let Some(parent) = p.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(&p, body).unwrap();
        fs::set_permissions(&p, fs::Permissions::from_mode(if *exec { 0o555 } else { 0o444 }))
            .unwrap();
    }

    let mut nar_bytes = Vec::new();
    nar::encode(&dir, &mut nar_bytes).unwrap();
    let nar_hash = Hash::sha256(&nar_bytes);

    let conn = Connection::open(root.join("nix/var/nix/db/db.sqlite")).unwrap();
    conn.execute_batch("PRAGMA foreign_keys = ON;").unwrap();
    conn.execute(
        "INSERT INTO ValidPaths (path, hash, registrationTime, narSize, ultimate)
         VALUES (?1, ?2, 1700000000, ?3, 1)",
        params![
            sp.as_str(),
            format!("sha256:{}", nar_hash.to_hex()),
            nar_bytes.len() as i64,
        ],
    )
    .unwrap();
    let id: i64 = conn
        .query_row("SELECT id FROM ValidPaths WHERE path = ?1", [sp.as_str()], |r| {
            r.get(0)
        })
        .unwrap();
    for r in refs {
        let rid: i64 = conn
            .query_row("SELECT id FROM ValidPaths WHERE path = ?1", [r.as_str()], |r| {
                r.get(0)
            })
            .unwrap();
        conn.execute(
            "INSERT OR IGNORE INTO Refs (referrer, reference) VALUES (?1, ?2)",
            params![id, rid],
        )
        .unwrap();
    }
    sp
}

fn make_test_key_files(dir: &Path) -> (PathBuf, String) {
    let seed = [42u8; 32];
    let kp = Ed25519KeyPair::from_seed_unchecked(&seed).unwrap();
    let mut raw_secret = Vec::with_capacity(64);
    raw_secret.extend_from_slice(&seed);
    raw_secret.extend_from_slice(kp.public_key().as_ref());
    let sk_str = format!("test-copy-1:{}", STANDARD.encode(&raw_secret));
    let sk_path = dir.join("secret.key");
    fs::write(&sk_path, &sk_str).unwrap();
    let sk = SecretKey::from_file(&sk_path).unwrap();
    (sk_path, sk.public_key_string())
}

#[test]
fn copy_local_to_local_and_incremental_skip() {
    let tmp = tempfile::tempdir().unwrap();
    let src = tmp.path().join("src");
    let dst = tmp.path().join("dst");
    init_test_store(&src);

    let dep = populate_entry(&src, "copy-dep", &[("lib/dep.txt", b"dep-content", false)], &[]);
    let app = populate_entry(
        &src,
        "copy-app",
        &[("bin/run", b"#!/bin/sh\necho ok\n", true)],
        &[&dep],
    );

    let cfg = CopyConfig::new(
        StoreEndpoint::Local {
            root: Some(src.clone()),
            store_dir: DEFAULT_STORE_DIR.to_owned(),
        },
        StoreEndpoint::Local {
            root: Some(dst.clone()),
            store_dir: DEFAULT_STORE_DIR.to_owned(),
        },
    );

    let report = copy_paths(&cfg, std::slice::from_ref(&app)).unwrap();
    assert_eq!(report.copied_paths, vec![dep.clone(), app.clone()]);
    assert!(report.skipped_paths.is_empty());

    // Verify copied files and SQLite closure in destination
    assert_eq!(
        fs::read_to_string(dst.join("nix/store").join(dep.base_name()).join("lib/dep.txt"))
            .unwrap(),
        "dep-content"
    );
    let reader = LocalStoreReader::open(StoreConfig::with_root(&dst, None)).unwrap();
    let info = reader.query_path_info(&app).unwrap().unwrap();
    assert!(info.references.contains(&dep));

    // Second copy must skip both paths
    let report2 = copy_paths(&cfg, std::slice::from_ref(&app)).unwrap();
    assert!(report2.copied_paths.is_empty());
    assert_eq!(report2.skipped_paths, vec![dep, app]);
}

#[test]
fn copy_local_to_signed_file_cache_and_back_with_sig_verification() {
    let tmp = tempfile::tempdir().unwrap();
    let src = tmp.path().join("src");
    let cache = tmp.path().join("cache");
    let dst = tmp.path().join("dst");
    init_test_store(&src);

    let (sk_path, pub_key_str) = make_test_key_files(tmp.path());

    let dep = populate_entry(&src, "fcache-dep", &[("dep.txt", b"hello-dep", false)], &[]);
    let top = populate_entry(
        &src,
        "fcache-top",
        &[("bin/hi", b"#!/bin/sh\necho hi\n", true)],
        &[&dep],
    );

    // Push Local -> signed file:// binary cache
    let push_cfg = CopyConfig::new(
        StoreEndpoint::Local {
            root: Some(src),
            store_dir: DEFAULT_STORE_DIR.to_owned(),
        },
        StoreEndpoint::FileBinaryCache {
            dir: cache.clone(),
            compression: CopyCompression::Zstd,
            secret_key: Some(sk_path),
        },
    );
    let push = copy_paths(&push_cfg, std::slice::from_ref(&top)).unwrap();
    assert_eq!(push.copied_paths, vec![dep.clone(), top.clone()]);
    assert!(cache.join("nix-cache-info").is_file());
    assert!(cache.join(format!("{}.narinfo", top.hash_part())).is_file());

    // Pull with WRONG key must fail!
    let mut bad_pull = CopyConfig::new(
        StoreEndpoint::FileBinaryCache {
            dir: cache.clone(),
            compression: CopyCompression::Zstd,
            secret_key: None,
        },
        StoreEndpoint::Local {
            root: Some(dst.clone()),
            store_dir: DEFAULT_STORE_DIR.to_owned(),
        },
    );
    bad_pull.trusted_keys = vec![TrustedKey::parse(nix_rs_store::NIXOS_CACHE_KEY).unwrap()];
    assert!(copy_paths(&bad_pull, std::slice::from_ref(&top)).is_err());

    // Pull with CORRECT key succeeds and verifies both NARs + closures!
    let mut good_pull = bad_pull;
    good_pull.trusted_keys = vec![TrustedKey::parse(&pub_key_str).unwrap()];
    let pull = copy_paths(&good_pull, std::slice::from_ref(&top)).unwrap();
    assert_eq!(pull.copied_paths, vec![dep.clone(), top.clone()]);
    assert_eq!(
        fs::read_to_string(dst.join("nix/store").join(dep.base_name()).join("dep.txt")).unwrap(),
        "hello-dep"
    );
    let reader = LocalStoreReader::open(StoreConfig::with_root(&dst, None)).unwrap();
    assert_eq!(
        reader.query_all_valid_paths().unwrap(),
        BTreeSet::from([dep, top])
    );
}

#[test]
fn copy_local_to_http_binary_cache_and_pull_back() {
    let tmp = tempfile::tempdir().unwrap();
    let src = tmp.path().join("src");
    let dst = tmp.path().join("dst");
    init_test_store(&src);

    let (sk_path, pub_key_str) = make_test_key_files(tmp.path());

    let dep = populate_entry(&src, "http-dep", &[("a.txt", b"http-dep-data", false)], &[]);
    let top = populate_entry(
        &src,
        "http-top",
        &[("bin/tool", b"#!/bin/sh\necho http\n", true)],
        &[&dep],
    );

    // Start a tiny read/write HTTP binary cache server (supports HEAD, GET, PUT).
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let base_url = format!("http://{addr}");
    let storage: Arc<Mutex<HashMap<String, Vec<u8>>>> = Arc::new(Mutex::new(HashMap::new()));
    let stop = Arc::new(AtomicBool::new(false));

    let s_storage = Arc::clone(&storage);
    let s_stop = Arc::clone(&stop);
    let server = thread::spawn(move || {
        while !s_stop.load(Ordering::Acquire) {
            let Ok((stream, _)) = listener.accept() else {
                break;
            };
            if s_stop.load(Ordering::Acquire) {
                break;
            }
            let storage = Arc::clone(&s_storage);
            thread::spawn(move || {
                let mut reader = BufReader::new(stream);
                let mut req_line = String::new();
                if reader.read_line(&mut req_line).unwrap_or(0) == 0 {
                    return;
                }
                let mut parts = req_line.split_whitespace();
                let method = parts.next().unwrap_or("").to_owned();
                let path = parts.next().unwrap_or("").to_owned();
                let mut content_len: usize = 0;
                loop {
                    let mut hdr = String::new();
                    if reader.read_line(&mut hdr).unwrap_or(0) == 0 || hdr == "\r\n" {
                        break;
                    }
                    if let Some((k, v)) = hdr.split_once(':') {
                        if k.trim().eq_ignore_ascii_case("content-length") {
                            content_len = v.trim().parse().unwrap_or(0);
                        }
                    }
                }
                let mut body = vec![0u8; content_len];
                if content_len > 0 {
                    let _ = reader.read_exact(&mut body);
                }
                let mut stream = reader.into_inner();
                match method.as_str() {
                    "PUT" => {
                        storage.lock().unwrap().insert(path, body);
                        let _ = stream.write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                        );
                    }
                    "HEAD" => {
                        let exists = storage.lock().unwrap().get(&path).map(Vec::len);
                        if let Some(len) = exists {
                            let resp = format!(
                                "HTTP/1.1 200 OK\r\nContent-Length: {len}\r\nConnection: close\r\n\r\n"
                            );
                            let _ = stream.write_all(resp.as_bytes());
                        } else {
                            let _ = stream.write_all(
                                b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                            );
                        }
                    }
                    "GET" => {
                        let data = storage.lock().unwrap().get(&path).cloned();
                        if let Some(bytes) = data {
                            let resp = format!(
                                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                bytes.len()
                            );
                            let _ = stream.write_all(resp.as_bytes());
                            let _ = stream.write_all(&bytes);
                        } else {
                            let _ = stream.write_all(
                                b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                            );
                        }
                    }
                    _ => {
                        let _ = stream.write_all(
                            b"HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                        );
                    }
                }
            });
        }
    });

    // Push Local -> HTTP binary cache
    let push_cfg = CopyConfig::new(
        StoreEndpoint::Local {
            root: Some(src),
            store_dir: DEFAULT_STORE_DIR.to_owned(),
        },
        StoreEndpoint::HttpBinaryCache {
            base_url: base_url.clone(),
            compression: CopyCompression::Zstd,
            secret_key: Some(sk_path),
        },
    );
    let push = copy_paths(&push_cfg, std::slice::from_ref(&top)).unwrap();
    assert_eq!(push.copied_paths, vec![dep.clone(), top.clone()]);

    // Re-pushing skips both via HEAD
    let push2 = copy_paths(&push_cfg, std::slice::from_ref(&top)).unwrap();
    assert!(push2.copied_paths.is_empty());
    assert_eq!(push2.skipped_paths, vec![dep.clone(), top.clone()]);

    // Pull HTTP binary cache -> fresh Local store with Ed25519 signature verification
    let mut pull_cfg = CopyConfig::new(
        StoreEndpoint::HttpBinaryCache {
            base_url,
            compression: CopyCompression::Zstd,
            secret_key: None,
        },
        StoreEndpoint::Local {
            root: Some(dst.clone()),
            store_dir: DEFAULT_STORE_DIR.to_owned(),
        },
    );
    pull_cfg.trusted_keys = vec![TrustedKey::parse(&pub_key_str).unwrap()];
    let pull = copy_paths(&pull_cfg, std::slice::from_ref(&top)).unwrap();
    assert_eq!(pull.copied_paths, vec![dep.clone(), top.clone()]);
    assert_eq!(
        fs::read_to_string(dst.join("nix/store").join(dep.base_name()).join("a.txt")).unwrap(),
        "http-dep-data"
    );

    stop.store(true, Ordering::Release);
    let _ = std::net::TcpStream::connect(addr);
    let _ = server.join();
}

#[test]
fn ssh_serve_wire_protocol_roundtrip_push_and_pull() {
    let tmp = tempfile::tempdir().unwrap();
    let src = tmp.path().join("src");
    let remote = tmp.path().join("remote");
    init_test_store(&src);

    let dep = populate_entry(&src, "ssh-dep", &[("d.txt", b"ssh-dep-bytes", false)], &[]);
    let top = populate_entry(
        &src,
        "ssh-top",
        &[("bin/go", b"#!/bin/sh\necho ssh\n", true)],
        &[&dep],
    );

    // Connect ServeClient directly to serve_local_store over a loopback TCP socket pair!
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let remote_for_srv = remote.clone();
    let srv_handle = thread::spawn(move || {
        let (stream, _) = listener.accept().unwrap();
        let mut r = BufReader::new(stream.try_clone().unwrap());
        let mut w = std::io::BufWriter::new(stream);
        serve_local_store(
            Some(&remote_for_srv),
            DEFAULT_STORE_DIR,
            true,
            &mut r,
            &mut w,
        )
        .unwrap();
    });

    let stream = std::net::TcpStream::connect(addr).unwrap();
    let mut client = ServeClient::handshake(
        BufReader::new(stream.try_clone().unwrap()),
        std::io::BufWriter::new(stream),
    )
    .unwrap();

    // Initially nothing valid on remote
    assert!(client
        .query_valid_paths(DEFAULT_STORE_DIR, &[dep.clone(), top.clone()], false)
        .unwrap()
        .is_empty());

    // Push dep + top via CMD_IMPORT_PATHS
    let src_reader = LocalStoreReader::open(StoreConfig::with_root(&src, None)).unwrap();
    let infos = src_reader
        .query_closure(std::slice::from_ref(&top))
        .unwrap();
    let ordered = [dep.clone(), top.clone()];
    client
        .import_paths(ordered.len(), |idx, writer| {
            let sp = &ordered[idx];
            let phys = src.join("nix/store").join(sp.base_name());
            nar::encode(&phys, writer).map_err(|e| e.to_string())?;
            Ok(infos[sp].clone())
        })
        .unwrap();

    // Query valid paths, closure, path infos, and stream NAR back
    let valid = client
        .query_valid_paths(DEFAULT_STORE_DIR, &[dep.clone(), top.clone()], false)
        .unwrap();
    assert_eq!(valid, BTreeSet::from([dep.clone(), top.clone()]));

    let closure = client
        .query_closure(DEFAULT_STORE_DIR, std::slice::from_ref(&top))
        .unwrap();
    assert_eq!(closure, BTreeSet::from([dep.clone(), top.clone()]));

    let remote_infos = client
        .query_path_infos(DEFAULT_STORE_DIR, &[dep.clone(), top.clone()])
        .unwrap();
    assert!(remote_infos[&top].references.contains(&dep));

    let mut dumped = Vec::new();
    let (hash, size) = client.dump_store_path_to(&top, &mut dumped).unwrap();
    assert_eq!(size, dumped.len() as u64);
    assert_eq!(hash, remote_infos[&top].nar_hash);

    drop(client);
    srv_handle.join().unwrap();
}

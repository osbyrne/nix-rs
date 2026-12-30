#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]

use nix_rs_core::StorePath;
use nix_rs_store::{
    compute_closure_sizes, follow_links_to_store_path, topo_sort_paths, LocalStoreReader,
    RetryPolicy, StoreConfig,
};
use rusqlite::Connection;
use std::fs;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Barrier};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        static COUNTER: AtomicUsize = AtomicUsize::new(0);
        let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "nix-rs-store-{tag}-{}-{seq}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::set_permissions(&self.0, fs::Permissions::from_mode(0o755));
        if let Ok(entries) = fs::read_dir(&self.0) {
            for e in entries.flatten() {
                let _ = fs::set_permissions(e.path(), fs::Permissions::from_mode(0o644));
            }
        }
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn make_store_path(idx: usize, name: &str) -> StorePath {
    const ALPHABET: &[u8] = b"0123456789abcdfghijklmnpqrsvwxyz";
    let mut hash = String::with_capacity(32);
    let mut v = idx + 1;
    for i in 0..32 {
        hash.push(ALPHABET[(v + i * 7) % ALPHABET.len()] as char);
        v = v.wrapping_mul(31).wrapping_add(13);
    }
    StorePath::parse(&format!("/nix/store/{hash}-{name}")).unwrap()
}

fn create_schema(conn: &Connection, with_provenance: bool, wal: bool) {
    if wal {
        conn.pragma_update(None, "journal_mode", "WAL").unwrap();
    } else {
        conn.pragma_update(None, "journal_mode", "DELETE").unwrap();
    }
    let prov = if with_provenance {
        ", provenance text"
    } else {
        ""
    };
    conn.execute_batch(&format!(
        "CREATE TABLE ValidPaths (
            id               integer primary key autoincrement not null,
            path             text unique not null,
            hash             text not null,
            registrationTime integer not null,
            deriver          text,
            narSize          integer,
            ultimate         integer,
            sigs             text,
            ca               text
            {prov}
        );
        CREATE TABLE Refs (
            referrer  integer not null,
            reference integer not null,
            primary key (referrer, reference),
            foreign key (referrer) references ValidPaths(id) on delete cascade,
            foreign key (reference) references ValidPaths(id) on delete restrict
        );
        CREATE INDEX IndexReference on Refs(reference);"
    ))
    .unwrap();
}

const ZERO_HASH: &str =
    "sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

#[test]
fn reads_valid_paths_refs_closures_and_schema_variants() {
    for with_provenance in [false, true] {
        let dir = TempDir::new(if with_provenance { "prov" } else { "stock" });
        let db_path = dir.path().join("db.sqlite");
        let conn = Connection::open(&db_path).unwrap();
        create_schema(&conn, with_provenance, true);

        let p_base = make_store_path(1, "base");
        let p_mid = make_store_path(2, "mid");
        let p_top = make_store_path(3, "top");
        let p_drv = make_store_path(4, "top.drv");
        let p_missing = make_store_path(99, "missing");

        if with_provenance {
            conn.execute(
                "INSERT INTO ValidPaths (id, path, hash, registrationTime, deriver, narSize, ultimate, sigs, ca, provenance)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
                rusqlite::params![
                    1,
                    p_base.as_str(),
                    ZERO_HASH,
                    1700000001i64,
                    Option::<String>::None,
                    100i64,
                    0i64,
                    "cache.example-1:bbb cache.example-0:aaa",
                    "fixed:r:sha256:10w02iccr1pnkrfnhxb0ghfizq42pq6nxgplrdgl9f0bfazxdli2",
                    r#"{"type":"tree"}"#
                ],
            )
            .unwrap();
        } else {
            conn.execute(
                "INSERT INTO ValidPaths (id, path, hash, registrationTime, deriver, narSize, ultimate, sigs, ca)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
                rusqlite::params![
                    1,
                    p_base.as_str(),
                    ZERO_HASH,
                    1700000001i64,
                    Option::<String>::None,
                    100i64,
                    0i64,
                    "cache.example-1:bbb cache.example-0:aaa",
                    "fixed:r:sha256:10w02iccr1pnkrfnhxb0ghfizq42pq6nxgplrdgl9f0bfazxdli2",
                ],
            )
            .unwrap();
        }
        conn.execute(
            "INSERT INTO ValidPaths (id, path, hash, registrationTime, deriver, narSize, ultimate, sigs, ca)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, NULL, NULL)",
            rusqlite::params![2, p_mid.as_str(), ZERO_HASH, 1700000002i64, p_drv.as_str(), 250i64, 1i64],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO ValidPaths (id, path, hash, registrationTime, deriver, narSize, ultimate, sigs, ca)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, NULL, NULL, NULL)",
            rusqlite::params![3, p_top.as_str(), ZERO_HASH, 1700000003i64, p_drv.as_str(), 400i64],
        )
        .unwrap();
        // Self-ref on base, mid -> base, top -> mid + base (diamond)
        conn.execute_batch(
            "INSERT INTO Refs VALUES (1, 1);
             INSERT INTO Refs VALUES (2, 1);
             INSERT INTO Refs VALUES (3, 1);
             INSERT INTO Refs VALUES (3, 2);",
        )
        .unwrap();
        drop(conn);

        let reader = LocalStoreReader::open(StoreConfig::new("/nix/store", &db_path)).unwrap();
        assert_eq!(reader.has_provenance_column().unwrap(), with_provenance);
        assert!(reader.is_valid_path(&p_top).unwrap());
        assert!(!reader.is_valid_path(&p_missing).unwrap());

        let base_info = reader.query_path_info(&p_base).unwrap().unwrap();
        assert_eq!(base_info.nar_size, 100);
        assert!(!base_info.ultimate);
        assert_eq!(
            base_info.signatures.iter().cloned().collect::<Vec<_>>(),
            vec!["cache.example-0:aaa", "cache.example-1:bbb"]
        );
        assert_eq!(base_info.ca.as_ref().unwrap().method(), "nar");
        assert_eq!(
            base_info.provenance.as_deref(),
            if with_provenance {
                Some(r#"{"type":"tree"}"#)
            } else {
                None
            }
        );
        assert!(base_info.references.contains(&p_base));

        let closure = reader.query_closure(&[p_top.clone(), p_missing.clone()]).unwrap();
        assert_eq!(closure.len(), 3);
        assert!(!closure.contains_key(&p_missing));

        let sizes = compute_closure_sizes(&[p_base.clone(), p_mid.clone(), p_top.clone()], &closure);
        assert_eq!(sizes[&p_base], 100);
        assert_eq!(sizes[&p_mid], 350);
        assert_eq!(sizes[&p_top], 750);

        let sorted = topo_sort_paths(&closure);
        assert_eq!(sorted, vec![p_base, p_mid, p_top]);
    }
}

#[test]
fn concurrent_8x_readers_under_active_writer_zero_sqlite_busy() {
    let dir = TempDir::new("stress-8x");
    let db_path = dir.path().join("db.sqlite");
    let writer_conn = Connection::open(&db_path).unwrap();
    create_schema(&writer_conn, false, true);

    let mut seed_paths = Vec::new();
    {
        let tx = writer_conn.unchecked_transaction().unwrap();
        for i in 1..=120usize {
            let p = make_store_path(i, &format!("pkg-{i}"));
            tx.execute(
                "INSERT INTO ValidPaths (id, path, hash, registrationTime, narSize)
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                rusqlite::params![i as i64, p.as_str(), ZERO_HASH, 1700000000i64 + i as i64, (i * 64) as i64],
            )
            .unwrap();
            if i > 1 {
                tx.execute(
                    "INSERT INTO Refs (referrer, reference) VALUES (?1, ?2)",
                    rusqlite::params![i as i64, (i - 1) as i64],
                )
                .unwrap();
            }
            seed_paths.push(p);
        }
        tx.commit().unwrap();
    }

    let reader = Arc::new(LocalStoreReader::open(StoreConfig::new("/nix/store", &db_path)).unwrap());
    let stop_writer = Arc::new(AtomicBool::new(false));
    let start_barrier = Arc::new(Barrier::new(9)); // 8 readers + 1 writer

    let writer_stop = Arc::clone(&stop_writer);
    let writer_barrier = Arc::clone(&start_barrier);
    let writer_handle = thread::spawn(move || {
        writer_conn.busy_timeout(Duration::from_millis(5_000)).unwrap();
        writer_barrier.wait();
        let mut next_id = 1000i64;
        while !writer_stop.load(Ordering::Relaxed) {
            let p = make_store_path(next_id as usize, &format!("live-{next_id}"));
            let _ = writer_conn.execute(
                "INSERT OR IGNORE INTO ValidPaths (id, path, hash, registrationTime, narSize)
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                rusqlite::params![next_id, p.as_str(), ZERO_HASH, 1700010000i64, 512i64],
            );
            if next_id % 10 == 0 {
                let _ = writer_conn.execute_batch("PRAGMA wal_checkpoint(PASSIVE);");
            }
            next_id += 1;
        }
    });

    let mut handles = Vec::new();
    for tid in 0..8usize {
        let reader = Arc::clone(&reader);
        let paths = seed_paths.clone();
        let barrier = Arc::clone(&start_barrier);
        handles.push(thread::spawn(move || {
            barrier.wait();
            for iter in 0..80usize {
                let target = &paths[(tid * 13 + iter) % paths.len()];
                let info = reader
                    .query_path_info(target)
                    .expect("zero SQLITE_BUSY under 8x concurrency")
                    .expect("seeded path must exist");
                assert_eq!(&info.path, target);

                if iter % 8 == 0 {
                    let closure = reader
                        .query_closure(std::slice::from_ref(target))
                        .expect("closure query must not fail with SQLITE_BUSY");
                    let sizes = compute_closure_sizes(std::slice::from_ref(target), &closure);
                    assert!(sizes[target] >= info.nar_size);
                }
                if iter % 20 == 0 {
                    let all = reader
                        .query_all_valid_paths()
                        .expect("query_all_valid_paths must not fail");
                    assert!(all.len() >= 120);
                }
            }
        }));
    }

    for h in handles {
        h.join().expect("reader thread panicked");
    }
    stop_writer.store(true, Ordering::Relaxed);
    writer_handle.join().expect("writer thread panicked");
}

#[test]
fn retries_transient_exclusive_lock_with_backoff() {
    let dir = TempDir::new("retry-backoff");
    let db_path = dir.path().join("db.sqlite");
    let writer = Connection::open(&db_path).unwrap();
    // Rollback journal + EXCLUSIVE lock guarantees SQLITE_BUSY on concurrent readers.
    create_schema(&writer, false, false);
    let p = make_store_path(42, "locked-pkg");
    writer
        .execute(
            "INSERT INTO ValidPaths (id, path, hash, registrationTime, narSize)
             VALUES (1, ?1, ?2, 1700000000, 128)",
            rusqlite::params![p.as_str(), ZERO_HASH],
        )
        .unwrap();

    let mut cfg = StoreConfig::new("/nix/store", &db_path);
    cfg.busy_timeout = Duration::from_millis(5);
    cfg.retry_policy = RetryPolicy {
        max_retries: 20,
        initial_backoff: Duration::from_millis(5),
        max_backoff: Duration::from_millis(25),
    };
    let reader = LocalStoreReader::open(cfg).unwrap();

    writer.execute_batch("BEGIN EXCLUSIVE;").unwrap();
    let locker = thread::spawn(move || {
        thread::sleep(Duration::from_millis(60));
        writer.execute_batch("COMMIT;").unwrap();
    });

    let info = reader
        .query_path_info(&p)
        .expect("retry backoff should overcome transient SQLITE_BUSY")
        .unwrap();
    locker.join().unwrap();

    assert_eq!(info.path, p);
    assert!(
        reader.busy_retry_count() >= 1,
        "expected at least one SQLITE_BUSY retry, got {}",
        reader.busy_retry_count()
    );
}

#[test]
fn readonly_directory_without_shm_falls_back_cleanly() {
    let dir = TempDir::new("ro-dir");
    let db_path = dir.path().join("db.sqlite");
    let conn = Connection::open(&db_path).unwrap();
    create_schema(&conn, false, true);
    let p = make_store_path(7, "immutable-pkg");
    conn.execute(
        "INSERT INTO ValidPaths (id, path, hash, registrationTime, narSize)
         VALUES (1, ?1, ?2, 1700000000, 256)",
        rusqlite::params![p.as_str(), ZERO_HASH],
    )
    .unwrap();
    conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);").unwrap();
    drop(conn);

    // Ensure no -shm or non-empty -wal remain, then lock down permissions.
    let _ = fs::remove_file(dir.path().join("db.sqlite-shm"));
    let _ = fs::remove_file(dir.path().join("db.sqlite-wal"));
    fs::set_permissions(&db_path, fs::Permissions::from_mode(0o444)).unwrap();
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o555)).unwrap();

    let reader = LocalStoreReader::open(StoreConfig::new("/nix/store", &db_path)).unwrap();
    let info = reader.query_path_info(&p).unwrap().unwrap();
    assert_eq!(info.nar_size, 256);
}

#[test]
fn follow_links_resolves_symlinks_and_stops_at_store_dir() {
    let dir = TempDir::new("links");
    let store_dir = dir.path().join("store");
    fs::create_dir(&store_dir).unwrap();
    let store_str = store_dir.canonicalize().unwrap().to_str().unwrap().to_owned();

    let obj_name = "0123456789abcdfghijklmnpqrsvwxyz-demo";
    let obj_dir = PathBuf::from(&store_str).join(obj_name);
    fs::create_dir_all(obj_dir.join("bin")).unwrap();
    fs::write(obj_dir.join("bin/tool"), b"ok").unwrap();

    // 1. Direct non-existent store path still resolves without touching disk.
    let missing_name = "0123456789abcdfghijklmnpqrsvwxyz-missing";
    let missing = PathBuf::from(&store_str).join(missing_name);
    assert_eq!(
        follow_links_to_store_path(&store_str, &missing).unwrap().base_name(),
        missing_name
    );

    // 2. Subpath inside store object extracts top-level store path.
    assert_eq!(
        follow_links_to_store_path(&store_str, &obj_dir.join("bin/tool"))
            .unwrap()
            .base_name(),
        obj_name
    );

    // 3. Symlink outside store resolves into store path.
    let ext_link = dir.path().join("current-tool");
    symlink(obj_dir.join("bin/tool"), &ext_link).unwrap();
    assert_eq!(
        follow_links_to_store_path(&store_str, &ext_link)
            .unwrap()
            .base_name(),
        obj_name
    );

    // 4. Top-level store object symlink does NOT dereference to another store object.
    let sym_name = "1123456789abcdfghijklmnpqrsvwxyz-alias";
    let sym_obj = PathBuf::from(&store_str).join(sym_name);
    symlink(&obj_dir, &sym_obj).unwrap();
    assert_eq!(
        follow_links_to_store_path(&store_str, &sym_obj)
            .unwrap()
            .base_name(),
        sym_name
    );

    // 5. Path outside store fails cleanly.
    let outside = dir.path().join("not-in-store");
    fs::write(&outside, b"hi").unwrap();
    assert!(follow_links_to_store_path(&store_str, &outside).is_err());
}

#[test]
fn live_store_8x_concurrent_reads() {
    let default_cfg = StoreConfig::from_env();
    if !default_cfg.db_path.exists() {
        return;
    }
    let reader = Arc::new(LocalStoreReader::open(default_cfg).unwrap());
    let sample: Vec<StorePath> = reader
        .query_all_valid_paths()
        .unwrap()
        .into_iter()
        .take(32)
        .collect();
    if sample.is_empty() {
        return;
    }

    let barrier = Arc::new(Barrier::new(8));
    let mut handles = Vec::new();
    for tid in 0..8usize {
        let reader = Arc::clone(&reader);
        let sample = sample.clone();
        let barrier = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            barrier.wait();
            for i in 0..16usize {
                let target = &sample[(tid * 3 + i) % sample.len()];
                let info = reader
                    .query_path_info(target)
                    .expect("live store read must not fail")
                    .expect("sampled valid path must exist");
                assert_eq!(&info.path, target);
                let closure = reader
                    .query_closure(std::slice::from_ref(target))
                    .expect("live closure query must not fail");
                assert!(closure.contains_key(target));
            }
        }));
    }
    for h in handles {
        h.join().expect("live reader thread panicked");
    }
}

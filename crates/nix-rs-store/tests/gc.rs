#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]

use nix_rs_core::{make_text_path, nar, Hash, StorePath, DEFAULT_STORE_DIR};
use nix_rs_store::{collect_garbage, discover_gc_roots, GcConfig, LocalStoreReader, StoreConfig};
use rusqlite::{params, Connection};
use std::collections::BTreeSet;
use std::fs;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::Path;

struct TestStore {
    _dir: tempfile::TempDir,
    root: std::path::PathBuf,
}

impl TestStore {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().to_path_buf();
        fs::create_dir_all(root.join("nix/store")).unwrap();
        fs::create_dir_all(root.join("nix/var/nix/db")).unwrap();
        fs::create_dir_all(root.join("nix/var/nix/gcroots/auto")).unwrap();
        fs::create_dir_all(root.join("nix/var/nix/profiles")).unwrap();
        fs::create_dir_all(root.join("nix/var/nix/temproots")).unwrap();

        let conn = Connection::open(root.join("nix/var/nix/db/db.sqlite")).unwrap();
        conn.execute_batch(
            "PRAGMA foreign_keys = ON;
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
                 primary key (referrer, reference),
                 foreign key (referrer) references ValidPaths(id) on delete cascade,
                 foreign key (reference) references ValidPaths(id) on delete restrict
             );",
        )
        .unwrap();

        Self { _dir: dir, root }
    }

    fn root(&self) -> &Path {
        &self.root
    }

    fn phys(&self, sp: &StorePath) -> std::path::PathBuf {
        self.root.join("nix/store").join(sp.base_name())
    }

    fn add_dir_entry(
        &self,
        name: &str,
        files: &[(&str, &[u8])],
        refs: &[&StorePath],
        deriver: Option<&StorePath>,
    ) -> StorePath {
        let mut payload = Vec::new();
        for (rel, body) in files {
            payload.extend_from_slice(rel.as_bytes());
            payload.push(0);
            payload.extend_from_slice(body);
        }
        let sp = make_text_path(DEFAULT_STORE_DIR, name, &payload, &[]).unwrap();
        let dir = self.phys(&sp);
        fs::create_dir_all(&dir).unwrap();
        for (rel, body) in files {
            let p = dir.join(rel);
            if let Some(parent) = p.parent() {
                fs::create_dir_all(parent).unwrap();
            }
            fs::write(&p, body).unwrap();
            fs::set_permissions(&p, fs::Permissions::from_mode(0o444)).unwrap();
        }
        // Canonical read-only store directory permissions to verify GC handles 0o555 trees.
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o555)).unwrap();

        let mut nar_bytes = Vec::new();
        nar::encode(&dir, &mut nar_bytes).unwrap();
        let nar_hash = Hash::sha256(&nar_bytes);

        let conn = Connection::open(self.root.join("nix/var/nix/db/db.sqlite")).unwrap();
        conn.execute_batch("PRAGMA foreign_keys = ON;").unwrap();
        conn.execute(
            "INSERT INTO ValidPaths (path, hash, registrationTime, deriver, narSize, ultimate)
             VALUES (?1, ?2, 1700000000, ?3, ?4, 1)",
            params![
                sp.as_str(),
                format!("sha256:{}", nar_hash.to_hex()),
                deriver.map(StorePath::as_str),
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

    fn add_ref(&self, from: &StorePath, to: &StorePath) {
        let conn = Connection::open(self.root.join("nix/var/nix/db/db.sqlite")).unwrap();
        conn.execute_batch("PRAGMA foreign_keys = ON;").unwrap();
        let fid: i64 = conn
            .query_row(
                "SELECT id FROM ValidPaths WHERE path = ?1",
                [from.as_str()],
                |r| r.get(0),
            )
            .unwrap();
        let tid: i64 = conn
            .query_row(
                "SELECT id FROM ValidPaths WHERE path = ?1",
                [to.as_str()],
                |r| r.get(0),
            )
            .unwrap();
        conn.execute(
            "INSERT OR IGNORE INTO Refs (referrer, reference) VALUES (?1, ?2)",
            params![fid, tid],
        )
        .unwrap();
    }

    fn valid_paths(&self) -> BTreeSet<StorePath> {
        let reader =
            LocalStoreReader::open(StoreConfig::with_root(&self.root, None)).unwrap();
        reader.query_all_valid_paths().unwrap()
    }
}

#[test]
fn gc_preserves_direct_indirect_profile_and_temproot_closures_and_deletes_garbage() {
    let store = TestStore::new();

    // Live DAG:
    //   direct_root -> mid_lib -> base_lib (shared!)
    //   indirect_root -> base_lib
    //   profile_root -> prof_dep
    //   temp_root (no deps)
    let base_lib = store.add_dir_entry("base-lib", &[("lib/base.so", b"base-payload")], &[], None);
    let mid_lib = store.add_dir_entry(
        "mid-lib",
        &[("lib/mid.so", b"mid-payload")],
        &[&base_lib],
        None,
    );
    let direct_root = store.add_dir_entry(
        "direct-app",
        &[("bin/app", b"direct-app")],
        &[&mid_lib],
        None,
    );
    let indirect_root = store.add_dir_entry(
        "indirect-app",
        &[("bin/ind", b"indirect-app")],
        &[&base_lib],
        None,
    );
    let prof_dep = store.add_dir_entry("prof-dep", &[("share/data", b"prof-dep")], &[], None);
    let profile_root = store.add_dir_entry(
        "profile-pkg",
        &[("bin/prof", b"profile-pkg")],
        &[&prof_dep],
        None,
    );
    let temp_root = store.add_dir_entry("temp-pkg", &[("tmp", b"temp-data")], &[], None);

    // Dead DAGs:
    //   dead_app -> dead_dep (and also references live `base_lib`!)
    //   dead_cycle_a <-> dead_cycle_b (mutual cycle in dead subgraph!)
    //   dead_self -> dead_self (self-reference!)
    let dead_dep = store.add_dir_entry("dead-dep", &[("lib/dead.so", b"dead-dep-bytes")], &[], None);
    let dead_app = store.add_dir_entry(
        "dead-app",
        &[("bin/dead", b"dead-app-bytes")],
        &[&dead_dep, &base_lib],
        None,
    );
    let dead_cycle_a = store.add_dir_entry("dead-cycle-a", &[("a", b"cycle-a")], &[], None);
    let dead_cycle_b = store.add_dir_entry(
        "dead-cycle-b",
        &[("b", b"cycle-b")],
        &[&dead_cycle_a],
        None,
    );
    store.add_ref(&dead_cycle_a, &dead_cycle_b);

    let dead_self = store.add_dir_entry("dead-self", &[("s", b"self-ref")], &[], None);
    store.add_ref(&dead_self, &dead_self);

    // Orphaned unregistered garbage entry in nix/store
    let orphan = make_text_path(DEFAULT_STORE_DIR, "orphan-junk", b"orphan", &[]).unwrap();
    fs::write(store.phys(&orphan), b"orphan-data").unwrap();

    // Wire up GC roots:
    // 1. Direct root pointing to a subpath inside direct_root (logical `/nix/store/.../bin/app`)
    symlink(
        format!("{}/bin/app", direct_root.as_str()),
        store.root().join("nix/var/nix/gcroots/direct-link"),
    )
    .unwrap();

    // 2. Indirect root in `gcroots/auto/` -> external `result` symlink -> physical store path
    let ext_result = store.root().join("project-result");
    symlink(store.phys(&indirect_root), &ext_result).unwrap();
    symlink(
        &ext_result,
        store.root().join("nix/var/nix/gcroots/auto/ext-hash"),
    )
    .unwrap();

    // 3. Profile chain: profiles/default -> default-1-link -> profile_root
    let gen1 = store.root().join("nix/var/nix/profiles/default-1-link");
    symlink(profile_root.as_str(), &gen1).unwrap();
    symlink("default-1-link", store.root().join("nix/var/nix/profiles/default")).unwrap();

    // 4. Temp root file (NUL-separated)
    fs::write(
        store.root().join("nix/var/nix/temproots/pid-1234"),
        format!("{}\0", temp_root.as_str()),
    )
    .unwrap();

    // Verify root discovery
    let mut cfg = GcConfig::with_root(store.root(), None);
    let roots = discover_gc_roots(&cfg).unwrap();
    assert_eq!(
        roots,
        BTreeSet::from([
            direct_root.clone(),
            indirect_root.clone(),
            profile_root.clone(),
            temp_root.clone(),
        ])
    );

    // Dry run must report exact dead paths without deleting anything
    cfg.dry_run = true;
    let dry = collect_garbage(&cfg).unwrap();
    assert!(dry.dry_run);
    assert!(dry.bytes_freed > 0);
    let expected_dead = BTreeSet::from([
        dead_app.clone(),
        dead_dep.clone(),
        dead_cycle_a.clone(),
        dead_cycle_b.clone(),
        dead_self.clone(),
        orphan.clone(),
    ]);
    assert_eq!(
        dry.deleted_paths.iter().cloned().collect::<BTreeSet<_>>(),
        expected_dead
    );
    // Dry run didn't delete anything on disk or in SQLite
    for p in &expected_dead {
        assert!(store.phys(p).exists(), "dry run deleted {p}");
    }

    // Real GC run
    cfg.dry_run = false;
    let report = collect_garbage(&cfg).unwrap();
    assert_eq!(
        report.deleted_paths.iter().cloned().collect::<BTreeSet<_>>(),
        expected_dead
    );
    assert!(report.bytes_freed > 0);

    // Every live root and referenced closure path MUST still exist on disk and in SQLite!
    let expected_live = BTreeSet::from([
        base_lib.clone(),
        mid_lib.clone(),
        direct_root.clone(),
        indirect_root.clone(),
        prof_dep.clone(),
        profile_root.clone(),
        temp_root.clone(),
    ]);
    assert_eq!(store.valid_paths(), expected_live);
    for p in &expected_live {
        assert!(store.phys(p).exists(), "live path missing after GC: {p}");
    }

    // Every dead path MUST be removed from disk and SQLite!
    for p in &expected_dead {
        assert!(!store.phys(p).exists(), "dead path remained after GC: {p}");
    }

    // Now remove the external indirect root symlink (`project-result`) and run GC again:
    // `indirect_root` becomes collectible, while `base_lib` is STILL kept by `direct_root -> mid_lib -> base_lib`!
    fs::remove_file(&ext_result).unwrap();
    let report2 = collect_garbage(&cfg).unwrap();
    assert_eq!(report2.deleted_paths, vec![indirect_root.clone()]);
    assert!(!store.phys(&indirect_root).exists());
    assert!(store.phys(&base_lib).exists(), "shared live dep was deleted!");
    assert!(store.valid_paths().contains(&base_lib));
    // Dead auto symlink was pruned cleanly
    assert!(fs::symlink_metadata(store.root().join("nix/var/nix/gcroots/auto/ext-hash")).is_err());
}

#[test]
fn gc_max_freed_stops_early_and_preserves_referential_integrity() {
    let store = TestStore::new();

    // Create 3 dead paths of 2 KiB each in a chain: top -> mid -> leaf
    let leaf = store.add_dir_entry("leaf", &[("data", &vec![b'a'; 2048])], &[], None);
    let mid = store.add_dir_entry("mid", &[("data", &vec![b'b'; 2048])], &[&leaf], None);
    let top = store.add_dir_entry("top", &[("data", &vec![b'c'; 2048])], &[&mid], None);

    // Budget allows deleting 1 path (~2 KiB) and stopping before deleting all 3!
    let mut cfg = GcConfig::with_root(store.root(), None);
    cfg.max_freed = Some(1024);

    let report = collect_garbage(&cfg).unwrap();
    // Reverse-topo guarantees `top` (dependent) is deleted first, leaving `mid -> leaf` intact!
    assert_eq!(report.deleted_paths, vec![top.clone()]);
    assert!(!store.phys(&top).exists());
    assert!(store.phys(&mid).exists());
    assert!(store.phys(&leaf).exists());
    assert_eq!(
        store.valid_paths(),
        BTreeSet::from([mid.clone(), leaf.clone()])
    );

    // Second GC without --max cleans up the rest
    cfg.max_freed = None;
    let report2 = collect_garbage(&cfg).unwrap();
    assert_eq!(report2.deleted_paths, vec![mid.clone(), leaf.clone()]);
    assert!(store.valid_paths().is_empty());
}

#[test]
fn gc_keep_derivations_protects_live_deriver_and_its_closure() {
    let store = TestStore::new();

    let drv_dep = store.add_dir_entry("drv-input-src", &[("src.txt", b"hello")], &[], None);
    let drv = store.add_dir_entry(
        "pkg.drv",
        &[("drv", b"Derive(...)")],
        &[&drv_dep],
        None,
    );
    let out = store.add_dir_entry("pkg-out", &[("bin/pkg", b"ok")], &[], Some(&drv));

    symlink(out.as_str(), store.root().join("nix/var/nix/gcroots/keep-out")).unwrap();

    // With keep_derivations = true, `drv` and `drv_dep` stay alive
    let mut cfg = GcConfig::with_root(store.root(), None);
    cfg.keep_derivations = true;
    let report = collect_garbage(&cfg).unwrap();
    assert!(report.deleted_paths.is_empty());
    assert_eq!(
        store.valid_paths(),
        BTreeSet::from([drv_dep.clone(), drv.clone(), out.clone()])
    );

    // With keep_derivations = false, `drv` and `drv_dep` are collected while `out` remains
    cfg.keep_derivations = false;
    let report2 = collect_garbage(&cfg).unwrap();
    assert_eq!(
        report2.deleted_paths.iter().cloned().collect::<BTreeSet<_>>(),
        BTreeSet::from([drv.clone(), drv_dep.clone()])
    );
    assert_eq!(store.valid_paths(), BTreeSet::from([out]));
}

#[test]
fn gc_recovers_a_live_trashed_path_and_honors_backing_refs() {
    let store = TestStore::new();
    let root = store.add_dir_entry("root", &[], &[], None);
    let dep = store.add_dir_entry("dep", &[("value", b"live")], &[], None);
    let config = GcConfig::with_root(store.root(), None);
    symlink(root.as_str(), config.state_dir.join("gcroots/root")).unwrap();
    let db = Connection::open(config.db_path()).unwrap();
    db.execute_batch("CREATE TABLE ExternalRefs(referrer integer, reference_path text)")
        .unwrap();
    db.execute(
        "INSERT INTO ExternalRefs SELECT id, ?1 FROM ValidPaths WHERE path = ?2",
        [dep.as_str(), root.as_str()],
    )
    .unwrap();
    let trash = config.physical_store_dir.join(".trash");
    fs::create_dir(&trash).unwrap();
    // Match move_to_trash, which allows the directory's parent link to change.
    fs::set_permissions(store.phys(&dep), fs::Permissions::from_mode(0o755)).unwrap();
    fs::rename(store.phys(&dep), trash.join(dep.base_name())).unwrap();
    let report = collect_garbage(&config).unwrap();
    assert!(report.live_paths.contains(&dep));
    assert_eq!(fs::read(store.phys(&dep).join("value")).unwrap(), b"live");
    assert_eq!(fs::metadata(store.phys(&dep)).unwrap().permissions().mode() & 0o777, 0o555);
    assert!(!trash.exists());
}

#[test]
fn root_symlink_cycle_aborts_collection() {
    let store = TestStore::new();
    let config = GcConfig::with_root(store.root(), None);
    let dep = store.add_dir_entry("dep", &[], &[], None);
    symlink("cycle", config.state_dir.join("gcroots/cycle")).unwrap();
    assert!(collect_garbage(&config).is_err());
    assert!(store.phys(&dep).is_dir());
}

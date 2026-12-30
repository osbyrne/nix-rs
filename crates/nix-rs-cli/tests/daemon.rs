#![forbid(unsafe_code)]
#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]

use nix_rs_build::{BuiltPathInfo, LocalBuildStore};
use nix_rs_core::{make_text_path, nar, Hash, StorePath, DEFAULT_STORE_DIR};
use nix_rs_store::daemon;
#[cfg(target_os = "linux")]
use nix_rs_store::{LocalStoreReader, StoreConfig};
use std::fs;
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::process::{Child, Command};
#[cfg(target_os = "linux")]
use std::sync::Barrier;
use std::thread;
use std::time::{Duration, Instant};

fn cli(dir: &Path) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_nix-rs"));
    cmd.env_clear()
        .env("PATH", "/missing")
        .env("NIX_RS_NO_BOOTSTRAP", "1")
        .env("NIX_RS_DAEMON_SOCKET", dir.join("socket"))
        .env("NIX_STATE_DIR", dir.join("nonexistent"))
        .current_dir(dir);
    cmd
}

struct Server(Child);

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn start(dir: &Path, write: bool) -> Server {
    fs::set_permissions(dir, fs::Permissions::from_mode(0o750)).unwrap();
    let mut cmd = cli(dir);
    cmd.args(["daemon", "--store"]).arg(dir);
    if write {
        cmd.arg("--write");
    }
    let mut server = Server(cmd.spawn().unwrap());
    let start = Instant::now();
    loop {
        assert!(server.0.try_wait().unwrap().is_none());
        if daemon::connect(&dir.join("socket")).is_ok() {
            break;
        }
        assert!(start.elapsed() < Duration::from_secs(5));
        thread::sleep(Duration::from_millis(10));
    }
    server
}

fn register(store: &LocalBuildStore, name: &str, refs: &[StorePath]) -> StorePath {
    let path = make_text_path(DEFAULT_STORE_DIR, name, name.as_bytes(), refs).unwrap();
    let file = store.local_physical_path(&path);
    fs::write(&file, name).unwrap();
    let mut bytes = Vec::new();
    nar::encode(&file, &mut bytes).unwrap();
    store
        .register_output(BuiltPathInfo {
            references: refs.iter().cloned().collect(),
            ..BuiltPathInfo::local(path.clone(), Hash::sha256(&bytes), bytes.len() as u64)
        })
        .unwrap();
    path
}

#[test]
fn shared_reader_handles_live_builds_idle_peers_and_restart() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    let socket = dir.join("socket");
    let server = start(dir, false);
    assert_eq!(
        fs::metadata(&socket).unwrap().permissions().mode() & 0o777,
        0o660
    );
    let _idle = UnixStream::connect(&socket).unwrap();
    let mut malformed = UnixStream::connect(&socket).unwrap();
    malformed.write_all(&[0; 8]).unwrap();
    let mut denied = daemon::connect(&socket).unwrap();
    assert!(denied.import_paths(0, |_, _| unreachable!()).is_err());
    assert!(!dir.join("nix").exists());

    let store = LocalBuildStore::open_local_root(dir).unwrap();
    let dep = register(&store, "dep", &[]);
    let top = register(&store, "top", &[dep]);
    let uri = format!("unix://{}", socket.display());
    for flags in [
        vec!["--all"],
        vec!["-rS", top.as_str()],
        vec!["-S", top.as_str()],
        vec![top.as_str()],
    ] {
        let query = |spec: &str| {
            let out = cli(dir)
                .args(["path-info", "--json", "--json-format", "3", "--store", spec])
                .args(&flags)
                .output()
                .unwrap();
            assert!(
                out.status.success(),
                "{}",
                String::from_utf8_lossy(&out.stderr)
            );
            out.stdout
        };
        let local = query(dir.to_str().unwrap());
        assert_eq!(query("daemon"), local);
        assert_eq!(query(&uri), local);
    }

    let second = cli(dir)
        .args(["daemon", "--store"])
        .arg(dir)
        .output()
        .unwrap();
    assert!(!second.status.success());
    assert_eq!(
        cli(dir)
            .args(["path-info", top.as_str()])
            .output()
            .unwrap()
            .stdout,
        format!("{top}\n").as_bytes()
    );
    drop(server);
    let missing = cli(dir)
        .args(["path-info", "--store", "daemon", "--all"])
        .output()
        .unwrap();
    assert!(!missing.status.success());
    let _restarted = start(dir, false);
    let mut client = daemon::connect(&socket).unwrap();
    let mut bytes = Vec::new();
    let (hash, _) = client.dump_store_path_to(&top, &mut bytes).unwrap();
    assert_eq!(hash.to_sri(), Hash::sha256(&bytes).to_sri());
}

#[test]
fn refuses_to_replace_an_unrelated_file() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    let socket = dir.join("socket");
    fs::write(&socket, b"preserve").unwrap();
    let out = cli(dir)
        .args(["daemon", "--socket"])
        .arg(&socket)
        .arg("--store")
        .arg(dir)
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert_eq!(fs::read(socket).unwrap(), b"preserve");
}

#[cfg(target_os = "linux")]
#[test]
fn simultaneous_imports_and_queries_share_one_wal_writer() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    let socket = dir.join("socket");
    let _server = start(dir, true);
    let src = dir.join("src");
    let store = LocalBuildStore::open_local_root(&src).unwrap();
    let paths: Vec<_> = (0..12)
        .map(|i| register(&store, &format!("client-{i}"), &[]))
        .collect();
    let reader = LocalStoreReader::open(StoreConfig::with_root(&src, None)).unwrap();
    let infos = reader.query_path_infos(&paths).unwrap();
    let ready = Barrier::new(paths.len());
    thread::scope(|scope| {
        for path in &paths {
            let socket = &socket;
            let info = &infos[path];
            let file = store.local_physical_path(path);
            let ready = &ready;
            scope.spawn(move || {
                ready.wait();
                let mut client = daemon::connect(socket).unwrap();
                client
                    .import_paths(1, |_, writer| {
                        nar::encode(&file, writer).map_err(|e| e.to_string())?;
                        Ok(info.clone())
                    })
                    .unwrap();
                let result = client
                    .query_path_infos(DEFAULT_STORE_DIR, std::slice::from_ref(path))
                    .unwrap();
                assert_eq!(result[path].nar_hash, info.nar_hash);
            });
        }
    });
    let out = cli(dir).args(["path-info", "--all"]).output().unwrap();
    assert!(out.status.success());
    assert_eq!(
        String::from_utf8(out.stdout).unwrap().lines().count(),
        paths.len()
    );
}

#[cfg(target_os = "linux")]
#[test]
fn copy_round_trips_a_closure_over_the_unix_socket() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    let _server = start(dir, true);
    let src = dir.join("source");
    let dst = dir.join("destination");
    let store = LocalBuildStore::open_local_root(&src).unwrap();
    let dep = register(&store, "dependency", &[]);
    let top = register(&store, "package", std::slice::from_ref(&dep));
    let uri = format!("unix://{}", dir.join("socket").display());
    for (from, to) in [
        (src.to_str().unwrap(), "daemon"),
        (&uri, dst.to_str().unwrap()),
    ] {
        let out = cli(dir)
            .args(["copy", "--from", from, "--to", to, top.as_str()])
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
    let reader = LocalStoreReader::open(StoreConfig::with_root(&dst, None)).unwrap();
    assert_eq!(reader.query_closure(&[top]).unwrap().len(), 2);
    assert_eq!(
        fs::read(dst.join("nix/store").join(dep.base_name())).unwrap(),
        b"dependency"
    );
}

//! Native Nix `nix-store --serve` wire protocol client and server for SSH store
//! copy (`ssh://` / `ssh-ng://`).
//!
//! Speaks the standard Nix serve binary protocol (`SERVE_MAGIC_1 = 0x390c9deb`,
//! `SERVE_MAGIC_2 = 0x5452eecb`, protocol version `0x0206`) over any `Read + Write`
//! byte stream (such as an `ssh` subprocess or an in-memory pipe in tests).

use crate::{ContentAddress, LocalStoreReader, StoreConfig, StoreHash, ValidPathInfo};
use nix_rs_core::{
    nar::{self, Event as NarEvent},
    Hash, StorePath, DEFAULT_STORE_DIR,
};
use ring::digest::{Context, SHA256};
use rusqlite::{params, Connection, OptionalExtension};
use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fs::{self, File};
use std::io::{self, BufReader, BufWriter, Read, Write};
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub const SERVE_MAGIC_1: u64 = 0x390c_9deb;
pub const SERVE_MAGIC_2: u64 = 0x5452_eecb;
pub const SERVE_PROTOCOL_VERSION: u64 = 0x0206;
pub const EXPORT_MAGIC: u64 = 0x4558_494e;

const CMD_QUERY_VALID_PATHS: u64 = 1;
const CMD_QUERY_PATH_INFOS: u64 = 2;
const CMD_DUMP_STORE_PATH: u64 = 3;
const CMD_IMPORT_PATHS: u64 = 4;
const CMD_QUERY_CLOSURE: u64 = 7;

// Private extensions used only by nix-rs Unix clients. The ordinary serve
// response omits registration time, ultimate and provenance.
const CMD_STORE_DIR: u64 = 0x5253_0001;
const CMD_FULL_INFOS: u64 = 0x5253_0002;

#[derive(Clone, Copy)]
pub enum PathQuery {
    Paths,
    Closure,
    All,
}

impl PathQuery {
    pub fn execute(
        self,
        reader: &LocalStoreReader,
        paths: &[StorePath],
    ) -> Result<BTreeMap<StorePath, ValidPathInfo>, String> {
        match self {
            Self::Paths => reader.query_path_infos(paths),
            Self::Closure => reader.query_closure(paths),
            Self::All => reader.query_all_valid_path_infos(),
        }
        .map_err(|e| e.to_string())
    }
}

const ZERO_PAD: [u8; 8] = [0u8; 8];

/// Options for spawning an SSH transport session to a remote Nix store.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SshOptions {
    /// `[user@]host` target passed to `ssh`.
    pub target: String,
    /// Optional TCP port (`-p PORT`).
    pub port: Option<u16>,
    /// Optional SSH private key file (`-i KEY`).
    pub ssh_key: Option<PathBuf>,
    /// Enable SSH compression (`-C`).
    pub compress: bool,
    /// Optional `--store` URI forwarded to remote `nix-store --serve`.
    pub remote_store: Option<String>,
    /// Open the remote serve session in write mode (`--write`).
    pub write: bool,
    /// Override the `ssh` binary path (defaults to `NIX_RS_SSH` env var or `"ssh"`).
    pub ssh_program: Option<String>,
}

/// Active SSH child process speaking the Nix serve wire protocol.
pub struct SshServeSession {
    child: Child,
    pub client: ServeClient<BufReader<ChildStdout>, BufWriter<ChildStdin>>,
}

impl SshServeSession {
    /// Spawn `ssh` (or `NIX_RS_SSH`) connecting to the remote serve endpoint
    /// and complete the binary protocol handshake.
    pub fn connect(opts: &SshOptions) -> Result<Self, String> {
        let ssh_bin = opts
            .ssh_program
            .clone()
            .or_else(|| env::var("NIX_RS_SSH").ok().filter(|s| !s.is_empty()))
            .unwrap_or_else(|| "ssh".to_owned());

        let mut cmd = Command::new(&ssh_bin);
        if let Some(port) = opts.port {
            cmd.arg("-p").arg(port.to_string());
        }
        if let Some(key) = &opts.ssh_key {
            cmd.arg("-i").arg(key);
        }
        if opts.compress {
            cmd.arg("-C");
        }
        cmd.arg("-x"); // Disable X11 forwarding
        cmd.arg("--").arg(&opts.target);

        let mut remote_cmd = String::from(if nix_rs_core::no_bootstrap() {
            "NIX_RS_NO_BOOTSTRAP=1 nix-rs internal serve"
        } else {
            "nix-store --serve"
        });
        if opts.write {
            remote_cmd.push_str(" --write");
        }
        if let Some(remote_store) = &opts.remote_store {
            remote_cmd.push_str(" --store ");
            remote_cmd.push_str(&shell_quote(remote_store));
        }
        cmd.arg(remote_cmd);

        cmd.stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit());

        let mut child = cmd
            .spawn()
            .map_err(|e| format!("failed to spawn SSH transport '{ssh_bin}': {e}"))?;
        let stdin = child.stdin.take().ok_or("missing SSH child stdin")?;
        let stdout = child.stdout.take().ok_or("missing SSH child stdout")?;

        let client = ServeClient::handshake(BufReader::new(stdout), BufWriter::new(stdin))
            .map_err(|e| {
                let _ = child.kill();
                let _ = child.wait();
                format!("SSH serve handshake with '{}' failed: {e}", opts.target)
            })?;

        Ok(Self { child, client })
    }

    /// Close stdin cleanly and wait for the SSH process to exit.
    pub fn close(mut self) -> Result<(), String> {
        drop(self.client);
        let status = self
            .child
            .wait()
            .map_err(|e| format!("waiting for SSH transport: {e}"))?;
        if !status.success() {
            return Err(format!("SSH transport exited with {status}"));
        }
        Ok(())
    }
}

fn shell_quote(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('\'');
    for ch in s.chars() {
        if ch == '\'' {
            out.push_str("'\\''");
        } else {
            out.push(ch);
        }
    }
    out.push('\'');
    out
}

/// Wire-protocol client for `nix-store --serve`.
pub struct ServeClient<R: Read, W: Write> {
    reader: R,
    writer: W,
    server_version: u64,
}

impl<R: Read, W: Write> ServeClient<R, W> {
    /// Perform the Nix serve protocol handshake.
    pub fn handshake(mut reader: R, mut writer: W) -> Result<Self, String> {
        write_u64(&mut writer, SERVE_MAGIC_1)?;
        write_u64(&mut writer, SERVE_PROTOCOL_VERSION)?;
        writer
            .flush()
            .map_err(|e| format!("flush handshake: {e}"))?;

        let magic = read_u64(&mut reader)?;
        if magic != SERVE_MAGIC_2 {
            return Err(format!(
                "unexpected serve magic: expected 0x{SERVE_MAGIC_2:x}, got 0x{magic:x}"
            ));
        }
        let server_version = read_u64(&mut reader)?;
        if (server_version >> 8) != 2 {
            return Err(format!(
                "unsupported remote serve protocol major version 0x{server_version:x}"
            ));
        }
        Ok(Self {
            reader,
            writer,
            server_version,
        })
    }

    pub fn server_version(&self) -> u64 {
        self.server_version
    }

    /// Query which paths in `paths` are valid on the remote store.
    pub fn query_valid_paths(
        &mut self,
        store_dir: &str,
        paths: &[StorePath],
        substitute: bool,
    ) -> Result<BTreeSet<StorePath>, String> {
        write_u64(&mut self.writer, CMD_QUERY_VALID_PATHS)?;
        write_u64(&mut self.writer, 0)?; // lock = false
        write_u64(&mut self.writer, u64::from(substitute))?;
        write_string_set(&mut self.writer, paths.iter().map(StorePath::as_str))?;
        self.writer.flush().map_err(|e| e.to_string())?;

        let raw = read_string_set(&mut self.reader)?;
        raw.into_iter()
            .map(|s| StorePath::parse_in(store_dir, &s).map_err(|e| e.to_string()))
            .collect()
    }

    /// Query `ValidPathInfo` metadata for `paths` on the remote store.
    pub fn query_path_infos(
        &mut self,
        store_dir: &str,
        paths: &[StorePath],
    ) -> Result<BTreeMap<StorePath, ValidPathInfo>, String> {
        write_u64(&mut self.writer, CMD_QUERY_PATH_INFOS)?;
        write_string_set(&mut self.writer, paths.iter().map(StorePath::as_str))?;
        self.writer.flush().map_err(|e| e.to_string())?;

        self.read_infos(store_dir, false)
    }

    /// Discover the logical store directory of a nix-rs daemon.
    pub fn daemon_store_dir(&mut self) -> Result<String, String> {
        write_u64(&mut self.writer, CMD_STORE_DIR)?;
        self.writer.flush().map_err(|e| e.to_string())?;
        read_str(&mut self.reader)
    }

    /// Fetch metadata in one consistent snapshot, including fields omitted
    /// by the legacy SSH protocol. Only available on a nix-rs server.
    pub fn daemon_path_infos(
        &mut self,
        store_dir: &str,
        query: PathQuery,
        paths: &[StorePath],
    ) -> Result<BTreeMap<StorePath, ValidPathInfo>, String> {
        write_u64(&mut self.writer, CMD_FULL_INFOS)?;
        write_u64(
            &mut self.writer,
            match query {
                PathQuery::Paths => 0,
                PathQuery::Closure => 1,
                PathQuery::All => 2,
            },
        )?;
        write_string_set(&mut self.writer, paths.iter().map(StorePath::as_str))?;
        self.writer.flush().map_err(|e| e.to_string())?;
        self.read_infos(store_dir, true)
    }

    fn read_infos(
        &mut self,
        store_dir: &str,
        full: bool,
    ) -> Result<BTreeMap<StorePath, ValidPathInfo>, String> {
        let mut infos = BTreeMap::new();
        loop {
            let path_str = read_str(&mut self.reader)?;
            if path_str.is_empty() {
                break;
            }
            let path = StorePath::parse_in(store_dir, &path_str).map_err(|e| e.to_string())?;
            let deriver_str = read_str(&mut self.reader)?;
            let deriver = if deriver_str.is_empty() {
                None
            } else {
                Some(StorePath::parse_in(store_dir, &deriver_str).map_err(|e| e.to_string())?)
            };
            let refs_raw = read_string_set(&mut self.reader)?;
            let mut references = BTreeSet::new();
            for r in refs_raw {
                references.insert(StorePath::parse_in(store_dir, &r).map_err(|e| e.to_string())?);
            }
            let _download_size = read_u64(&mut self.reader)?;
            let nar_size = read_u64(&mut self.reader)?;

            let (nar_hash, ca, signatures) = if self.server_version >= 0x0204 {
                let hash_str = read_str(&mut self.reader)?;
                let nar_hash = if hash_str.is_empty() {
                    StoreHash::new("sha256", vec![0u8; 32])?
                } else {
                    StoreHash::parse(&hash_str)?
                };
                let ca_str = read_str(&mut self.reader)?;
                let ca = if ca_str.is_empty() {
                    None
                } else {
                    Some(ContentAddress::parse(&ca_str)?)
                };
                let sigs: BTreeSet<String> =
                    read_string_set(&mut self.reader)?.into_iter().collect();
                (nar_hash, ca, sigs)
            } else {
                (
                    StoreHash::new("sha256", vec![0u8; 32])?,
                    None,
                    BTreeSet::new(),
                )
            };

            let mut info = ValidPathInfo {
                path,
                nar_hash,
                nar_size,
                deriver,
                references,
                signatures,
                ca,
                registration_time: 0,
                ultimate: false,
                provenance: None,
                has_provenance_field: false,
            };
            if full {
                info.registration_time = read_u64(&mut self.reader)? as i64;
                info.ultimate = read_u64(&mut self.reader)? != 0;
                info.has_provenance_field = read_u64(&mut self.reader)? != 0;
                if info.has_provenance_field && read_u64(&mut self.reader)? != 0 {
                    info.provenance = Some(read_str(&mut self.reader)?);
                }
            }
            infos.insert(info.path.clone(), info);
        }
        Ok(infos)
    }

    /// Query the complete transitive closure of `roots` on the remote store.
    pub fn query_closure(
        &mut self,
        store_dir: &str,
        roots: &[StorePath],
    ) -> Result<BTreeSet<StorePath>, String> {
        write_u64(&mut self.writer, CMD_QUERY_CLOSURE)?;
        write_u64(&mut self.writer, 0)?; // includeOutputs = false
        write_string_set(&mut self.writer, roots.iter().map(StorePath::as_str))?;
        self.writer.flush().map_err(|e| e.to_string())?;

        let raw = read_string_set(&mut self.reader)?;
        raw.into_iter()
            .map(|s| StorePath::parse_in(store_dir, &s).map_err(|e| e.to_string()))
            .collect()
    }

    /// Stream a single store object's NAR from the remote store into `sink`,
    /// returning `(sha256_hash, nar_size)` without over-reading past the NAR.
    pub fn dump_store_path_to(
        &mut self,
        path: &StorePath,
        sink: &mut dyn Write,
    ) -> Result<(StoreHash, u64), String> {
        write_u64(&mut self.writer, CMD_DUMP_STORE_PATH)?;
        write_str(&mut self.writer, path.as_str())?;
        self.writer.flush().map_err(|e| e.to_string())?;

        let mut hasher = HashingWriter {
            inner: sink,
            hash: Context::new(&SHA256),
            bytes: 0,
        };
        copy_single_nar(&mut self.reader, &mut hasher)
            .map_err(|e| format!("streaming NAR for '{path}': {e}"))?;
        let digest = hasher.hash.finish();
        let hash = StoreHash::new("sha256", digest.as_ref().to_vec())?;
        Ok((hash, hasher.bytes))
    }

    /// Push a sequence of store objects to the remote store via `CMD_IMPORT_PATHS`.
    ///
    /// Each item provides `(ValidPathInfo, producer)` where `producer` writes
    /// the raw canonical NAR bytes to the given writer.
    pub fn import_paths<F>(&mut self, count: usize, mut emit_item: F) -> Result<(), String>
    where
        F: FnMut(usize, &mut dyn Write) -> Result<ValidPathInfo, String>,
    {
        write_u64(&mut self.writer, CMD_IMPORT_PATHS)?;
        for idx in 0..count {
            write_u64(&mut self.writer, 1)?;
            let info = emit_item(idx, &mut self.writer)?;
            write_u64(&mut self.writer, EXPORT_MAGIC)?;
            write_str(&mut self.writer, info.path.as_str())?;
            write_string_set(
                &mut self.writer,
                info.references.iter().map(StorePath::as_str),
            )?;
            write_str(
                &mut self.writer,
                info.deriver.as_ref().map_or("", StorePath::as_str),
            )?;
            write_u64(&mut self.writer, 0)?; // no legacy signature
        }
        write_u64(&mut self.writer, 0)?;
        self.writer.flush().map_err(|e| e.to_string())?;

        let status = read_u64(&mut self.reader)?;
        if status != 1 {
            return Err(format!("remote importPaths failed (status {status})"));
        }
        Ok(())
    }
}

/// Serve a local Nix store over `reader`/`writer` using the standard Nix
/// `nix-store --serve [--write]` binary wire protocol.
///
/// Used both by `nix-rs internal serve` and by in-process / loopback SSH tests.
pub fn serve_local_store(
    root: Option<&Path>,
    store_dir: &str,
    allow_write: bool,
    reader: &mut impl Read,
    writer: &mut impl Write,
) -> Result<(), String> {
    let store = ServeStore::open(root, store_dir, allow_write)?;
    serve_session(&store, allow_write, reader, writer)
}

/// Shared between socket sessions. SQLite reads use the existing independent
/// connection pool. Only the publication phase of imports holds the writer.
pub(crate) struct ServeStore {
    config: StoreConfig,
    physical: PathBuf,
    db: OnceLock<LocalStoreReader>,
    writer: Option<Mutex<Connection>>,
}

impl ServeStore {
    pub(crate) fn open(root: Option<&Path>, store_dir: &str, write: bool) -> Result<Self, String> {
        let store_dir = if store_dir.is_empty() {
            DEFAULT_STORE_DIR
        } else {
            store_dir
        };
        if !store_dir.starts_with('/')
            || store_dir[1..]
                .split('/')
                .any(|p| matches!(p, "" | "." | ".."))
        {
            return Err("expected a canonical absolute store directory".into());
        }
        let physical = match root {
            Some(root) => root.join(store_dir.trim_start_matches('/')),
            None => PathBuf::from(store_dir),
        };
        let config = match root {
            Some(root) => StoreConfig::with_root(root, Some(store_dir.to_owned())),
            None => StoreConfig::new(store_dir, StoreConfig::from_env().db_path),
        };
        let writer = if write {
            fs::create_dir_all(&physical).map_err(|e| format!("creating store directory: {e}"))?;
            Some(Mutex::new(open_or_init_store_db(&config.db_path)?))
        } else {
            None
        };
        let store = Self {
            config,
            physical,
            db: OnceLock::new(),
            writer,
        };
        store.reader()?;
        Ok(store)
    }

    // A read-only daemon may start before the first local build creates
    // the DB. Leave the slot empty until it can actually be opened.
    fn reader(&self) -> Result<Option<&LocalStoreReader>, String> {
        if self.db.get().is_none()
            && self
                .config
                .db_path
                .try_exists()
                .map_err(|e| e.to_string())?
        {
            let reader = LocalStoreReader::open(self.config.clone()).map_err(|e| e.to_string())?;
            let _ = self.db.set(reader);
        }
        Ok(self.db.get())
    }
}

pub(crate) fn serve_session(
    store: &ServeStore,
    allow_write: bool,
    reader: &mut impl Read,
    writer: &mut impl Write,
) -> Result<(), String> {
    let store_dir = store.config.store_dir.as_str();
    let physical_store_dir = &store.physical;
    let magic = read_u64(reader)?;
    if magic != SERVE_MAGIC_1 {
        return Err(format!("invalid client serve magic 0x{magic:x}"));
    }
    let client_ver = read_u64(reader)?;
    write_u64(writer, SERVE_MAGIC_2)?;
    write_u64(writer, SERVE_PROTOCOL_VERSION)?;
    writer.flush().map_err(|e| e.to_string())?;

    let proto = client_ver.min(SERVE_PROTOCOL_VERSION);

    loop {
        let cmd = match read_u64_eof(reader)? {
            Some(c) => c,
            None => break,
        };
        match cmd {
            CMD_QUERY_VALID_PATHS => {
                let _lock = read_u64(reader)?;
                let _substitute = read_u64(reader)?;
                let requested = read_paths(reader)?;
                let parsed: Vec<StorePath> = requested
                    .iter()
                    .filter_map(|s| StorePath::parse_in(store_dir, s).ok())
                    .collect();
                let mut valid = BTreeSet::new();
                if let Some(store_reader) = store.reader()? {
                    let infos = store_reader
                        .query_path_infos(&parsed)
                        .map_err(|e| e.to_string())?;
                    for sp in infos.into_keys() {
                        if fs::symlink_metadata(physical_store_dir.join(sp.base_name())).is_ok() {
                            valid.insert(sp);
                        }
                    }
                }
                write_string_set(writer, valid.iter().map(StorePath::as_str))?;
                writer.flush().map_err(|e| e.to_string())?;
            }
            CMD_STORE_DIR => {
                write_str(writer, store_dir)?;
                writer.flush().map_err(|e| e.to_string())?;
            }
            CMD_QUERY_PATH_INFOS | CMD_FULL_INFOS => {
                let full = cmd == CMD_FULL_INFOS;
                let query = match if full { read_u64(reader)? } else { 0 } {
                    0 => PathQuery::Paths,
                    1 => PathQuery::Closure,
                    2 => PathQuery::All,
                    _ => return Err("unknown metadata query".into()),
                };
                let requested = read_paths(reader)?;
                let parsed: Vec<StorePath> = requested
                    .iter()
                    .filter_map(|s| StorePath::parse_in(store_dir, s).ok())
                    .collect();
                if let Some(store_reader) = store.reader()? {
                    let infos = query.execute(store_reader, &parsed)?;
                    for info in infos.values() {
                        write_str(writer, info.path.as_str())?;
                        write_str(writer, info.deriver.as_ref().map_or("", StorePath::as_str))?;
                        write_string_set(writer, info.references.iter().map(StorePath::as_str))?;
                        write_u64(writer, info.nar_size)?; // downloadSize
                        write_u64(writer, info.nar_size)?;
                        if proto >= 0x0204 {
                            write_str(
                                writer,
                                &format!(
                                    "{}:{}",
                                    info.nar_hash.algorithm(),
                                    info.nar_hash.to_base32()
                                ),
                            )?;
                            write_str(writer, info.ca.as_ref().map_or("", ContentAddress::as_raw))?;
                            write_string_set(writer, info.signatures.iter().map(String::as_str))?;
                        }
                        if full {
                            write_u64(writer, info.registration_time as u64)?;
                            write_u64(writer, u64::from(info.ultimate))?;
                            write_u64(writer, u64::from(info.has_provenance_field))?;
                            if info.has_provenance_field {
                                write_u64(writer, u64::from(info.provenance.is_some()))?;
                                if let Some(raw) = &info.provenance {
                                    write_str(writer, raw)?;
                                }
                            }
                        }
                    }
                }
                write_str(writer, "")?;
                writer.flush().map_err(|e| e.to_string())?;
            }
            CMD_DUMP_STORE_PATH => {
                let path_str = read_bounded_str(reader, 4096)?;
                let sp = StorePath::parse_in(store_dir, &path_str).map_err(|e| e.to_string())?;
                let db = store.reader()?.ok_or("empty store")?;
                if !db.is_valid_path(&sp).map_err(|e| e.to_string())? {
                    return Err("cannot dump an unregistered store path".into());
                }
                let phys = physical_store_dir.join(sp.base_name());
                nar::encode(&phys, writer)
                    .map_err(|e| format!("encoding NAR for '{}': {e}", phys.display()))?;
                writer.flush().map_err(|e| e.to_string())?;
            }
            CMD_IMPORT_PATHS => {
                if !allow_write {
                    return Err("remote serve session is read-only (pass --write)".into());
                }
                let db = store.writer.as_ref().ok_or("read-only store")?;
                let mut staged = Vec::new();
                let mut imported: Vec<ValidPathInfo> = Vec::new();
                loop {
                    let more = read_u64(reader)?;
                    if more == 0 {
                        break;
                    }
                    let stage = tempfile::Builder::new()
                        .prefix(".nix-rs-serve-imp-")
                        .tempdir_in(physical_store_dir)
                        .map_err(|e| format!("creating staging dir: {e}"))?;
                    let staged_root = stage.path().join("root");

                    let (nar_hash, nar_size) = decode_nar_and_hash(reader, &staged_root)?;

                    let magic = read_u64(reader)?;
                    if magic != EXPORT_MAGIC {
                        return Err(format!(
                            "invalid export magic 0x{magic:x} (expected 0x{EXPORT_MAGIC:x})"
                        ));
                    }
                    let path_str = read_str(reader)?;
                    let sp =
                        StorePath::parse_in(store_dir, &path_str).map_err(|e| e.to_string())?;
                    let refs_raw = read_string_set(reader)?;
                    let mut references = BTreeSet::new();
                    for r in refs_raw {
                        references
                            .insert(StorePath::parse_in(store_dir, &r).map_err(|e| e.to_string())?);
                    }
                    let deriver_str = read_str(reader)?;
                    let deriver = if deriver_str.is_empty() {
                        None
                    } else {
                        Some(
                            StorePath::parse_in(store_dir, &deriver_str)
                                .map_err(|e| e.to_string())?,
                        )
                    };
                    let has_sig = read_u64(reader)?;
                    if has_sig != 0 {
                        let _legacy_sig = read_str(reader)?;
                    }

                    staged.push(stage);
                    imported.push(ValidPathInfo {
                        path: sp,
                        nar_hash,
                        nar_size,
                        registration_time: 0,
                        deriver,
                        references,
                        ultimate: false,
                        signatures: BTreeSet::new(),
                        ca: None,
                        provenance: None,
                        has_provenance_field: false,
                    });
                }

                if !imported.is_empty() {
                    // No socket I/O while holding the single writer lock.
                    let mut conn = db.lock().map_err(|_| "store writer poisoned")?;
                    for (stage, info) in staged.iter().zip(&imported) {
                        let dest = physical_store_dir.join(info.path.base_name());
                        match fs::symlink_metadata(&dest) {
                            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                                fs::rename(stage.path().join("root"), &dest)
                                    .map_err(|e| format!("publishing '{}': {e}", dest.display()))?;
                            }
                            Err(e) => return Err(e.to_string()),
                            Ok(_) => {
                                let mut hash = HashingWriter {
                                    inner: &mut io::sink(),
                                    hash: Context::new(&SHA256),
                                    bytes: 0,
                                };
                                nar::encode(&dest, &mut hash).map_err(|e| e.to_string())?;
                                if hash.hash.finish().as_ref() != info.nar_hash.as_bytes() {
                                    return Err(format!(
                                        "conflicting contents for '{}'",
                                        info.path
                                    ));
                                }
                            }
                        }
                    }
                    register_valid_paths_in_sqlite(&mut conn, &imported)?;
                }

                write_u64(writer, 1)?;
                writer.flush().map_err(|e| e.to_string())?;
            }
            CMD_QUERY_CLOSURE => {
                let _include_outputs = read_u64(reader)?;
                let roots_raw = read_paths(reader)?;
                let roots: Vec<StorePath> = roots_raw
                    .iter()
                    .filter_map(|s| StorePath::parse_in(store_dir, s).ok())
                    .collect();
                let mut closure = BTreeSet::new();
                if let Some(store_reader) = store.reader()? {
                    let infos = store_reader
                        .query_closure(&roots)
                        .map_err(|e| e.to_string())?;
                    closure.extend(infos.into_keys());
                }
                write_string_set(writer, closure.iter().map(StorePath::as_str))?;
                writer.flush().map_err(|e| e.to_string())?;
            }
            other => {
                return Err(format!("unsupported serve command {other}"));
            }
        }
    }

    Ok(())
}

/// Open or create a Nix-compatible SQLite store database at `db_path`.
pub(crate) fn open_or_init_store_db(db_path: &Path) -> Result<Connection, String> {
    if let Some(parent) = db_path.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| format!("creating db directory '{}': {e}", parent.display()))?;
    }
    let conn = Connection::open(db_path)
        .map_err(|e| format!("opening SQLite db '{}': {e}", db_path.display()))?;
    conn.busy_timeout(Duration::from_secs(5))
        .map_err(|e| format!("setting busy_timeout: {e}"))?;
    conn.execute_batch(
        "PRAGMA journal_mode = WAL;
         PRAGMA synchronous = NORMAL;
         PRAGMA foreign_keys = ON;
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
         );
         CREATE INDEX IF NOT EXISTS IndexReferrer on Refs(referrer);
         CREATE INDEX IF NOT EXISTS IndexReference on Refs(reference);
         CREATE TABLE IF NOT EXISTS ExternalRefs (
             referrer       integer not null,
             reference_path text not null,
             primary key (referrer, reference_path),
             foreign key (referrer) references ValidPaths(id) on delete cascade
         );",
    )
    .map_err(|e| format!("initializing SQLite store schema: {e}"))?;
    Ok(conn)
}

/// Register a batch of `ValidPathInfo` records atomically in SQLite (two-pass
/// so forward references and self-references resolve cleanly).
pub(crate) fn register_valid_paths_in_sqlite(
    conn: &mut Connection,
    entries: &[ValidPathInfo],
) -> Result<(), String> {
    if entries.is_empty() {
        return Ok(());
    }
    let tx = conn
        .transaction()
        .map_err(|e| format!("starting SQLite transaction: {e}"))?;
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64;

    let mut ids = Vec::with_capacity(entries.len());
    for info in entries {
        let hash_field = format!("{}:{}", info.nar_hash.algorithm(), info.nar_hash.to_hex());
        let deriver_field = info.deriver.as_ref().map(|d| d.as_str().to_owned());
        let reg_time = if info.registration_time > 0 {
            info.registration_time
        } else {
            now
        };
        let sigs_field = if info.signatures.is_empty() {
            None
        } else {
            Some(
                info.signatures
                    .iter()
                    .cloned()
                    .collect::<Vec<_>>()
                    .join(" "),
            )
        };
        let ca_field = info.ca.as_ref().map(|c| c.as_raw().to_owned());
        let ultimate_int: i64 = i64::from(info.ultimate);

        tx.execute(
            "INSERT INTO ValidPaths
                (path, hash, registrationTime, deriver, narSize, ultimate, sigs, ca)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
             ON CONFLICT(path) DO UPDATE SET
                hash = excluded.hash,
                registrationTime = excluded.registrationTime,
                deriver = COALESCE(excluded.deriver, ValidPaths.deriver),
                narSize = excluded.narSize,
                ultimate = MAX(ValidPaths.ultimate, excluded.ultimate),
                sigs = COALESCE(excluded.sigs, ValidPaths.sigs),
                ca = COALESCE(excluded.ca, ValidPaths.ca)",
            params![
                info.path.as_str(),
                hash_field,
                reg_time,
                deriver_field,
                info.nar_size as i64,
                ultimate_int,
                sigs_field,
                ca_field,
            ],
        )
        .map_err(|e| format!("inserting ValidPaths '{}': {e}", info.path))?;

        let id: i64 = tx
            .query_row(
                "SELECT id FROM ValidPaths WHERE path = ?1",
                [info.path.as_str()],
                |r| r.get(0),
            )
            .map_err(|e| format!("fetching ValidPaths id: {e}"))?;
        ids.push(id);
    }

    for (info, referrer_id) in entries.iter().zip(ids) {
        tx.execute("DELETE FROM Refs WHERE referrer = ?1", [referrer_id])
            .map_err(|e| format!("clearing Refs: {e}"))?;
        let has_ext: i64 = tx
            .query_row(
                "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='ExternalRefs'",
                [],
                |r| r.get(0),
            )
            .unwrap_or(0);
        if has_ext > 0 {
            tx.execute(
                "DELETE FROM ExternalRefs WHERE referrer = ?1",
                [referrer_id],
            )
            .map_err(|e| format!("clearing ExternalRefs: {e}"))?;
        }
        for ref_path in &info.references {
            let ref_id: Option<i64> = tx
                .query_row(
                    "SELECT id FROM ValidPaths WHERE path = ?1",
                    [ref_path.as_str()],
                    |r| r.get(0),
                )
                .optional()
                .map_err(|e| format!("looking up reference '{ref_path}': {e}"))?;
            if let Some(ref_id) = ref_id {
                tx.execute(
                    "INSERT OR IGNORE INTO Refs (referrer, reference) VALUES (?1, ?2)",
                    params![referrer_id, ref_id],
                )
                .map_err(|e| format!("inserting Ref: {e}"))?;
            } else if has_ext > 0 {
                tx.execute(
                    "INSERT OR IGNORE INTO ExternalRefs (referrer, reference_path) VALUES (?1, ?2)",
                    params![referrer_id, ref_path.as_str()],
                )
                .map_err(|e| format!("inserting ExternalRef: {e}"))?;
            }
        }
    }

    tx.commit()
        .map_err(|e| format!("committing SQLite transaction: {e}"))?;
    Ok(())
}

/// Decode a single self-delimiting NAR stream directly onto disk at `root`,
/// returning `(sha256_hash, nar_size)` without reading past the end of the NAR.
pub(crate) fn decode_nar_and_hash(
    reader: &mut impl Read,
    root: &Path,
) -> Result<(StoreHash, u64), String> {
    // Isolate exactly one NAR using `copy_single_nar` (which stops on the final
    // closing `)` without reading ahead into subsequent protocol fields such as
    // `EXPORT_MAGIC`) while hashing and decoding into `root`.
    let mut nar_bytes = Vec::new();
    let mut hasher = HashingWriter {
        inner: &mut nar_bytes,
        hash: Context::new(&SHA256),
        bytes: 0,
    };
    copy_single_nar(reader, &mut hasher).map_err(|e| format!("reading NAR from stream: {e}"))?;
    let digest = hasher.hash.finish();
    let nar_size = hasher.bytes;

    let mut cursor = io::Cursor::new(&nar_bytes);
    let mut path = root.to_path_buf();
    nar::decode(&mut cursor, |event| {
        match event {
            NarEvent::Directory => {
                fs::create_dir(&path)?;
                return Ok(());
            }
            NarEvent::Entry(name) => {
                path.push(name);
                return Ok(());
            }
            NarEvent::EndDirectory => {}
            NarEvent::Symlink(target) => symlink(target, &path)?,
            NarEvent::Regular {
                executable,
                contents,
                ..
            } => {
                let mut file = File::create(&path)?;
                io::copy(contents, &mut file)?;
                let mode = if executable { 0o555 } else { 0o444 };
                fs::set_permissions(&path, fs::Permissions::from_mode(mode))?;
            }
        }
        path.pop();
        Ok(())
    })
    .map_err(|e| format!("decoding NAR stream: {e}"))?;

    let hash = StoreHash::new("sha256", digest.as_ref().to_vec())?;
    let _ = Hash::sha256(b""); // ensure nix_rs_core::Hash stays linked
    Ok((hash, nar_size))
}

/// Stream one exact self-delimiting NAR from `reader` into `writer` in O(1)
/// memory without reading past the final byte of the NAR.
pub(crate) fn copy_single_nar(reader: &mut impl Read, writer: &mut impl Write) -> io::Result<()> {
    // 1. Read and forward the magic header string `"nix-archive-1"`.
    let magic = read_forward_token(reader, writer)?;
    if magic != b"nix-archive-1" {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid NAR header in stream",
        ));
    }

    let mut depth: usize = 0;
    let mut expect_payload = false;
    let mut buf = vec![0u8; 64 * 1024];

    loop {
        if expect_payload {
            let mut len_bytes = [0u8; 8];
            reader.read_exact(&mut len_bytes)?;
            writer.write_all(&len_bytes)?;
            let len = u64::from_le_bytes(len_bytes);
            let pad = ((8 - (len % 8)) % 8) as usize;
            let mut remaining = len;
            while remaining > 0 {
                let chunk = (remaining as usize).min(buf.len());
                reader.read_exact(&mut buf[..chunk])?;
                writer.write_all(&buf[..chunk])?;
                remaining -= chunk as u64;
            }
            if pad > 0 {
                let mut pad_bytes = [0u8; 8];
                reader.read_exact(&mut pad_bytes[..pad])?;
                writer.write_all(&pad_bytes[..pad])?;
            }
            expect_payload = false;
            continue;
        }

        let token = read_forward_token(reader, writer)?;
        match token.as_slice() {
            b"(" => depth += 1,
            b")" => {
                depth = depth.checked_sub(1).ok_or_else(|| {
                    io::Error::new(io::ErrorKind::InvalidData, "unmatched ')' in NAR")
                })?;
                if depth == 0 {
                    return Ok(());
                }
            }
            b"type" | b"executable" | b"contents" | b"target" | b"name" => {
                expect_payload = true;
            }
            b"entry" | b"node" => {}
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "unexpected NAR structural token",
                ));
            }
        }
    }
}

fn read_forward_token(reader: &mut impl Read, writer: &mut impl Write) -> io::Result<Vec<u8>> {
    let mut len_bytes = [0u8; 8];
    reader.read_exact(&mut len_bytes)?;
    writer.write_all(&len_bytes)?;
    let len = u64::from_le_bytes(len_bytes);
    if len > 64 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "NAR structural token unexpectedly long",
        ));
    }
    let mut data = vec![0u8; len as usize];
    reader.read_exact(&mut data)?;
    writer.write_all(&data)?;
    let pad = ((8 - (len % 8)) % 8) as usize;
    if pad > 0 {
        let mut pad_bytes = [0u8; 8];
        reader.read_exact(&mut pad_bytes[..pad])?;
        writer.write_all(&pad_bytes[..pad])?;
    }
    Ok(data)
}

struct HashingWriter<'a> {
    inner: &'a mut dyn Write,
    hash: Context,
    bytes: u64,
}

impl Write for HashingWriter<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.inner.write_all(buf)?;
        self.hash.update(buf);
        self.bytes = self.bytes.saturating_add(buf.len() as u64);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

fn write_u64(w: &mut impl Write, v: u64) -> Result<(), String> {
    w.write_all(&v.to_le_bytes()).map_err(|e| e.to_string())
}

fn read_u64(r: &mut impl Read) -> Result<u64, String> {
    let mut buf = [0u8; 8];
    r.read_exact(&mut buf).map_err(|e| e.to_string())?;
    Ok(u64::from_le_bytes(buf))
}

fn read_u64_eof(r: &mut impl Read) -> Result<Option<u64>, String> {
    let mut buf = [0u8; 8];
    let mut read = 0usize;
    while read < 8 {
        match r.read(&mut buf[read..]) {
            Ok(0) if read == 0 => return Ok(None),
            Ok(0) => return Err("unexpected EOF in serve wire stream".into()),
            Ok(n) => read += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e.to_string()),
        }
    }
    Ok(Some(u64::from_le_bytes(buf)))
}

fn write_str(w: &mut impl Write, s: &str) -> Result<(), String> {
    let bytes = s.as_bytes();
    write_u64(w, bytes.len() as u64)?;
    w.write_all(bytes).map_err(|e| e.to_string())?;
    let pad = (8 - (bytes.len() % 8)) % 8;
    if pad > 0 {
        w.write_all(&ZERO_PAD[..pad]).map_err(|e| e.to_string())?;
    }
    Ok(())
}

fn read_str(r: &mut impl Read) -> Result<String, String> {
    read_bounded_str(r, 64 * 1024 * 1024)
}

fn read_bounded_str(r: &mut impl Read, limit: usize) -> Result<String, String> {
    let len = usize::try_from(read_u64(r)?).map_err(|_| "invalid string size")?;
    if len > limit {
        return Err(format!("serve wire string too large ({len} bytes)"));
    }
    let mut bytes = vec![0u8; len];
    r.read_exact(&mut bytes).map_err(|e| e.to_string())?;
    let pad = (8 - (len % 8)) % 8;
    if pad > 0 {
        let mut discard = [0u8; 8];
        r.read_exact(&mut discard[..pad])
            .map_err(|e| e.to_string())?;
    }
    String::from_utf8(bytes).map_err(|e| format!("invalid UTF-8 in serve stream: {e}"))
}

fn write_string_set<'a>(
    w: &mut impl Write,
    items: impl ExactSizeIterator<Item = &'a str>,
) -> Result<(), String> {
    write_u64(w, items.len() as u64)?;
    for s in items {
        write_str(w, s)?;
    }
    Ok(())
}

fn read_string_set(r: &mut impl Read) -> Result<Vec<String>, String> {
    let count = read_u64(r)? as usize;
    if count > 1_000_000 {
        return Err(format!("serve wire string set too large ({count} entries)"));
    }
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        out.push(read_str(r)?);
    }
    Ok(out)
}

// Bound both allocation and total request size before reading untrusted paths.
fn read_paths(reader: &mut impl Read) -> Result<Vec<String>, String> {
    let count = read_u64(reader)?;
    if count > 100_000 {
        return Err("too many requested store paths".into());
    }
    let mut budget = 16 * 1024 * 1024;
    let mut paths = Vec::new();
    for _ in 0..count {
        let path = read_bounded_str(reader, budget.min(4096))?;
        budget -= path.len();
        paths.push(path);
    }
    Ok(paths)
}

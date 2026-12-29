//! Native `nix-rs copy` engine supporting local stores, `file://` binary caches,
//! HTTP(S) binary caches (GET pull and PUT push), and `ssh://` / `ssh-ng://`
//! remote stores via the Nix `nix-store --serve` wire protocol.

use crate::narinfo::compute_fingerprint;
use crate::ssh_serve::{
    decode_nar_and_hash, open_or_init_store_db, register_valid_paths_in_sqlite, ServeClient,
    SshOptions, SshServeSession,
};
use crate::{
    topo_sort_paths, unpack_nar, Deduplication, LocalStoreReader, NarInfo, NarInfoClient,
    NarInfoConfig, NarInfoHit, SecretKey, StoreConfig, StoreHash, TrustedKey, ValidPathInfo,
};
use futures_util::{stream::FuturesUnordered, StreamExt};
use http_body_util::{BodyExt, Full};
use hyper::body::Bytes;
use hyper::{Method, Request, StatusCode, Uri};
use hyper_rustls::HttpsConnectorBuilder;
use hyper_util::{
    client::legacy::{connect::HttpConnector, Client},
    rt::{TokioExecutor, TokioTimer},
};
use nix_rs_core::{nar, Hash, StorePath, DEFAULT_STORE_DIR};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fs::{self, File};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Semaphore;

/// NAR compression algorithm for binary cache writes (`file://` and `http(s)://`).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum CopyCompression {
    #[default]
    Zstd,
    Xz,
    None,
}

impl CopyCompression {
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "zstd" | "zst" => Ok(Self::Zstd),
            "xz" => Ok(Self::Xz),
            "none" => Ok(Self::None),
            other => Err(format!(
                "unsupported binary cache compression '{other}' (expected zstd, xz, or none)"
            )),
        }
    }

    pub fn as_narinfo_str(self) -> &'static str {
        match self {
            Self::Zstd => "zstd",
            Self::Xz => "xz",
            Self::None => "none",
        }
    }

    pub fn extension(self) -> &'static str {
        match self {
            Self::Zstd => ".nar.zst",
            Self::Xz => ".nar.xz",
            Self::None => ".nar",
        }
    }

    fn compress(self, nar_bytes: &[u8]) -> Result<Vec<u8>, String> {
        match self {
            Self::Zstd => zstd::encode_all(nar_bytes, 3)
                .map_err(|e| format!("zstd compressing NAR: {e}")),
            Self::Xz => {
                let mut encoder = liblzma::write::XzEncoder::new(Vec::new(), 6);
                encoder
                    .write_all(nar_bytes)
                    .map_err(|e| format!("xz compressing NAR: {e}"))?;
                encoder
                    .finish()
                    .map_err(|e| format!("finalizing xz stream: {e}"))
            }
            Self::None => Ok(nar_bytes.to_vec()),
        }
    }
}

/// Parsed Nix store URI for `--from` / `--to` endpoints.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum StoreEndpoint {
    /// Local host store (`local`/`auto`) or chroot local store (`local?root=DIR` or `/DIR`).
    Local {
        root: Option<PathBuf>,
        store_dir: String,
    },
    /// A nix-rs daemon socket (`unix:///path/to/socket` or `daemon`).
    Unix(PathBuf),
    /// Local filesystem binary cache (`file:///path/to/cache`).
    FileBinaryCache {
        dir: PathBuf,
        compression: CopyCompression,
        secret_key: Option<PathBuf>,
    },
    /// Remote HTTP or HTTPS binary cache (`http://...`, `https://...`).
    HttpBinaryCache {
        base_url: String,
        compression: CopyCompression,
        secret_key: Option<PathBuf>,
    },
    /// Remote SSH Nix store (`ssh://[user@]host[:port]` or `ssh-ng://...`).
    Ssh {
        target: String,
        port: Option<u16>,
        remote_store: Option<String>,
        ssh_key: Option<PathBuf>,
        compress: bool,
        ssh_ng: bool,
    },
}

impl StoreEndpoint {
    /// Parse a Nix store URI (e.g. `local?root=/tmp/s`, `file:///tmp/cache`,
    /// `http://127.0.0.1:8080`, `https://cache.nixos.org`, `ssh://user@host`).
    pub fn parse(raw: &str, default_store_dir: &str) -> Result<Self, String> {
        let store_dir = if default_store_dir.is_empty() {
            DEFAULT_STORE_DIR.to_owned()
        } else {
            default_store_dir.to_owned()
        };

        match raw {
            "daemon" => return Ok(Self::Unix(crate::daemon::default_socket())),
            "" | "auto" | "local" => {
                return Ok(Self::Local {
                    root: None,
                    store_dir,
                });
            }
            _ => {}
        }

        if let Some(socket) = raw.strip_prefix("unix://") {
            return Ok(Self::Unix(PathBuf::from(socket)));
        }

        if let Some(query) = raw.strip_prefix("local?") {
            let mut root = None;
            let mut custom_store = store_dir;
            for (k, v) in parse_query(query)? {
                match k.as_str() {
                    "root" => root = Some(PathBuf::from(v)),
                    "store" => custom_store = v,
                    "read-only" => {}
                    _ => {
                        return Err(format!(
                            "unsupported local store query parameter '{k}' in '{raw}'"
                        ));
                    }
                }
            }
            return Ok(Self::Local {
                root,
                store_dir: custom_store,
            });
        }

        if raw.starts_with('/') {
            let (path_part, query) = split_query(raw);
            let mut custom_store = store_dir;
            if let Some(q) = query {
                for (k, v) in parse_query(q)? {
                    match k.as_str() {
                        "store" => custom_store = v,
                        "read-only" => {}
                        _ => {
                            return Err(format!(
                                "unsupported store query parameter '{k}' in '{raw}'"
                            ));
                        }
                    }
                }
            }
            return Ok(Self::Local {
                root: Some(PathBuf::from(path_part)),
                store_dir: custom_store,
            });
        }

        if let Some(rest) = raw.strip_prefix("file://") {
            let (path_part, query) = split_query(rest);
            if path_part.is_empty() {
                return Err(format!("empty directory in '{raw}'"));
            }
            let mut compression = CopyCompression::default();
            let mut secret_key = None;
            if let Some(q) = query {
                for (k, v) in parse_query(q)? {
                    match k.as_str() {
                        "compression" => compression = CopyCompression::parse(&v)?,
                        "secret-key" => secret_key = Some(PathBuf::from(v)),
                        "write-nar-listing" | "ls-compression" | "parallel-compression"
                        | "compression-level" | "priority" | "want-mass-query" => {}
                        _ => {
                            return Err(format!(
                                "unsupported file binary cache parameter '{k}' in '{raw}'"
                            ));
                        }
                    }
                }
            }
            return Ok(Self::FileBinaryCache {
                dir: PathBuf::from(path_part),
                compression,
                secret_key,
            });
        }

        if raw.starts_with("http://") || raw.starts_with("https://") {
            let (base, query) = split_query(raw);
            let base_url = base.trim_end_matches('/').to_owned();
            let uri = base_url
                .parse::<Uri>()
                .map_err(|e| format!("invalid HTTP binary cache URL '{raw}': {e}"))?;
            if uri.host().is_none() {
                return Err(format!("missing host in binary cache URL '{raw}'"));
            }
            let mut compression = CopyCompression::default();
            let mut secret_key = None;
            if let Some(q) = query {
                for (k, v) in parse_query(q)? {
                    match k.as_str() {
                        "compression" => compression = CopyCompression::parse(&v)?,
                        "secret-key" => secret_key = Some(PathBuf::from(v)),
                        "write-nar-listing" | "compression-level" | "priority"
                        | "want-mass-query" => {}
                        _ => {
                            return Err(format!(
                                "unsupported HTTP binary cache parameter '{k}' in '{raw}'"
                            ));
                        }
                    }
                }
            }
            return Ok(Self::HttpBinaryCache {
                base_url,
                compression,
                secret_key,
            });
        }

        if let Some((ssh_ng, rest)) = raw
            .strip_prefix("ssh-ng://")
            .map(|r| (true, r))
            .or_else(|| raw.strip_prefix("ssh://").map(|r| (false, r)))
        {
            let (authority_and_path, query) = split_query(rest);
            let authority = authority_and_path.split('/').next().unwrap_or("");
            if authority.is_empty() {
                return Err(format!("missing host in SSH store URI '{raw}'"));
            }
            let (target, port) = parse_ssh_authority(authority)?;
            let mut remote_store = None;
            let mut ssh_key = None;
            let mut compress = false;
            if let Some(q) = query {
                for (k, v) in parse_query(q)? {
                    match k.as_str() {
                        "remote-store" => remote_store = Some(v),
                        "ssh-key" => ssh_key = Some(PathBuf::from(v)),
                        "compress" => compress = matches!(v.as_str(), "true" | "1" | "yes"),
                        "base64-small-stores" | "max-connections" => {}
                        _ => {
                            return Err(format!(
                                "unsupported SSH store parameter '{k}' in '{raw}'"
                            ));
                        }
                    }
                }
            }
            return Ok(Self::Ssh {
                target,
                port,
                remote_store,
                ssh_key,
                compress,
                ssh_ng,
            });
        }

        Err(format!("unsupported store URI '{raw}' for native copy"))
    }

    fn local_paths(&self) -> Option<(PathBuf, PathBuf, String)> {
        if let Self::Local { root, store_dir } = self {
            let (phys, db) = match root {
                Some(r) => {
                    let rel = store_dir.trim_start_matches('/');
                    (r.join(rel), r.join("nix/var/nix/db/db.sqlite"))
                }
                None => {
                    let cfg = StoreConfig::from_env();
                    (PathBuf::from(store_dir), cfg.db_path)
                }
            };
            Some((phys, db, store_dir.clone()))
        } else {
            None
        }
    }
}

fn split_query(raw: &str) -> (&str, Option<&str>) {
    match raw.split_once('?') {
        Some((left, right)) => (left, Some(right)),
        None => (raw, None),
    }
}

fn parse_query(query: &str) -> Result<Vec<(String, String)>, String> {
    let mut out = Vec::new();
    for pair in query.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (k, v) = pair
            .split_once('=')
            .ok_or_else(|| format!("invalid query parameter '{pair}'"))?;
        out.push((percent_decode(k), percent_decode(v)));
    }
    Ok(out)
}

fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                out.push((hi << 4) | lo);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn parse_ssh_authority(authority: &str) -> Result<(String, Option<u16>), String> {
    // Handle optional `user@host:port` (including IPv6 `[::1]:22`).
    let (user_prefix, host_port) = match authority.rsplit_once('@') {
        Some((user, rest)) => (Some(user), rest),
        None => (None, authority),
    };
    let (host, port) = if let Some(rest) = host_port.strip_prefix('[') {
        let (addr, tail) = rest
            .split_once(']')
            .ok_or_else(|| format!("invalid IPv6 host in '{authority}'"))?;
        let port = if let Some(p) = tail.strip_prefix(':') {
            Some(
                p.parse::<u16>()
                    .map_err(|_| format!("invalid SSH port '{p}' in '{authority}'"))?,
            )
        } else {
            None
        };
        (addr, port)
    } else if let Some((h, p)) = host_port.rsplit_once(':') {
        let port = p
            .parse::<u16>()
            .map_err(|_| format!("invalid SSH port '{p}' in '{authority}'"))?;
        (h, Some(port))
    } else {
        (host_port, None)
    };
    if host.is_empty() {
        return Err(format!("empty SSH host in '{authority}'"));
    }
    let target = match user_prefix {
        Some(u) if !u.is_empty() => format!("{u}@{host}"),
        _ => host.to_owned(),
    };
    Ok((target, port))
}

/// Configuration for copying store paths between two `StoreEndpoint`s.
#[derive(Clone, Debug)]
pub struct CopyConfig {
    pub from: StoreEndpoint,
    pub to: StoreEndpoint,
    pub store_dir: String,
    /// Copy complete transitive runtime closures (default `true`).
    pub recursive: bool,
    /// Verify Ed25519 `.narinfo` signatures when pulling from binary caches (default `true`).
    pub check_sigs: bool,
    /// Ask remote SSH destinations to substitute missing paths first (`-s`).
    pub substitute_on_destination: bool,
    /// Trusted Ed25519 public keys for binary cache signature verification.
    pub trusted_keys: Vec<TrustedKey>,
    /// File deduplication policy when unpacking NARs into a local store.
    pub deduplication: Deduplication,
    /// Maximum concurrent HTTP transfers.
    pub concurrency: usize,
    /// Optional explicit SSH binary path (defaults to `NIX_RS_SSH` or `"ssh"`).
    pub ssh_program: Option<String>,
}

impl CopyConfig {
    pub fn new(from: StoreEndpoint, to: StoreEndpoint) -> Self {
        Self {
            from,
            to,
            store_dir: DEFAULT_STORE_DIR.to_owned(),
            recursive: true,
            check_sigs: true,
            substitute_on_destination: false,
            trusted_keys: Vec::new(),
            deduplication: Deduplication::default(),
            concurrency: 16,
            ssh_program: None,
        }
    }
}

/// Outcome of a `copy_paths` transfer.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct CopyReport {
    /// Store paths transferred into the destination store (in topological order).
    pub copied_paths: Vec<StorePath>,
    /// Store paths already present in the destination store and skipped.
    pub skipped_paths: Vec<StorePath>,
    /// Total NAR/compressed payload bytes transferred.
    pub bytes_transferred: u64,
}

/// Copy `roots` (and their transitive closures when `config.recursive` is true)
/// from `config.from` to `config.to`.
pub fn copy_paths(config: &CopyConfig, roots: &[StorePath]) -> Result<CopyReport, String> {
    if roots.is_empty() {
        return Ok(CopyReport::default());
    }

    match (&config.from, &config.to) {
        (StoreEndpoint::Local { .. }, StoreEndpoint::Local { .. }) => {
            copy_local_to_local(config, roots)
        }
        (StoreEndpoint::Local { .. }, StoreEndpoint::FileBinaryCache { .. }) => {
            copy_local_to_file_cache(config, roots)
        }
        (StoreEndpoint::FileBinaryCache { .. }, StoreEndpoint::Local { .. }) => {
            copy_file_cache_to_local(config, roots)
        }
        (StoreEndpoint::HttpBinaryCache { .. }, StoreEndpoint::Local { .. }) => {
            copy_http_cache_to_local(config, roots)
        }
        (StoreEndpoint::Local { .. }, StoreEndpoint::HttpBinaryCache { .. }) => {
            copy_local_to_http_cache(config, roots)
        }
        (StoreEndpoint::Local { .. }, StoreEndpoint::Unix(_) | StoreEndpoint::Ssh { .. }) => {
            copy_serve(config, roots, true)
        }
        (StoreEndpoint::Unix(_) | StoreEndpoint::Ssh { .. }, StoreEndpoint::Local { .. }) => {
            copy_serve(config, roots, false)
        }
        _ => {
            // General N×N bridge (e.g. HTTP -> file://, SSH -> HTTP, SSH -> SSH):
            // stage through a temporary local store and push to destination.
            let stage = tempfile::Builder::new()
                .prefix("nix-rs-copy-stage-")
                .tempdir()
                .map_err(|e| format!("creating copy staging store: {e}"))?;
            let mid = StoreEndpoint::Local {
                root: Some(stage.path().to_path_buf()),
                store_dir: config.store_dir.clone(),
            };
            let mut pull_cfg = config.clone();
            pull_cfg.to = mid.clone();
            let _ = copy_paths(&pull_cfg, roots)?;

            let mut push_cfg = config.clone();
            push_cfg.from = mid;
            copy_paths(&push_cfg, roots)
        }
    }
}

/// Enumerate all valid paths in a local source store (used by `nix-rs copy --all`).
pub fn query_all_local_paths(endpoint: &StoreEndpoint) -> Result<Vec<StorePath>, String> {
    let (_, db_path, store_dir) = endpoint
        .local_paths()
        .ok_or("--all is currently supported only when --from is a local store")?;
    let reader = LocalStoreReader::open(StoreConfig::new(store_dir, db_path))
        .map_err(|e| e.to_string())?;
    let all = reader.query_all_valid_paths().map_err(|e| e.to_string())?;
    Ok(all.into_iter().collect())
}

fn load_local_source_graph(
    endpoint: &StoreEndpoint,
    roots: &[StorePath],
    recursive: bool,
) -> Result<(PathBuf, Vec<StorePath>, BTreeMap<StorePath, ValidPathInfo>), String> {
    let (src_phys, src_db, store_dir) = endpoint
        .local_paths()
        .ok_or("expected local source store")?;
    let reader = LocalStoreReader::open(StoreConfig::new(&store_dir, &src_db))
        .map_err(|e| e.to_string())?;
    let infos = if recursive {
        reader.query_closure(roots).map_err(|e| e.to_string())?
    } else {
        reader.query_path_infos(roots).map_err(|e| e.to_string())?
    };
    for root in roots {
        if !infos.contains_key(root) {
            return Err(format!("path '{root}' is not valid in source store"));
        }
    }
    let ordered = topo_sort_paths(&infos);
    Ok((src_phys, ordered, infos))
}

fn query_local_existing(
    dst_phys: &Path,
    dst_db: &Path,
    store_dir: &str,
    candidates: &[StorePath],
) -> BTreeSet<StorePath> {
    let mut existing = BTreeSet::new();
    if !dst_db.exists() {
        return existing;
    }
    if let Ok(reader) = LocalStoreReader::open(StoreConfig::new(store_dir, dst_db)) {
        if let Ok(infos) = reader.query_path_infos(candidates) {
            for sp in infos.into_keys() {
                if fs::symlink_metadata(dst_phys.join(sp.base_name())).is_ok() {
                    existing.insert(sp);
                }
            }
        }
    }
    existing
}

fn copy_local_to_local(config: &CopyConfig, roots: &[StorePath]) -> Result<CopyReport, String> {
    let (src_phys, ordered, infos) =
        load_local_source_graph(&config.from, roots, config.recursive)?;
    let (dst_phys, dst_db, dst_store_dir) = config
        .to
        .local_paths()
        .ok_or("expected local destination store")?;

    fs::create_dir_all(&dst_phys)
        .map_err(|e| format!("creating destination store '{}': {e}", dst_phys.display()))?;
    let existing = query_local_existing(&dst_phys, &dst_db, &dst_store_dir, &ordered);

    let mut report = CopyReport::default();
    let mut newly_copied: Vec<ValidPathInfo> = Vec::new();

    for sp in ordered {
        if existing.contains(&sp) {
            report.skipped_paths.push(sp);
            continue;
        }
        let info = &infos[&sp];
        let src_path = src_phys.join(sp.base_name());
        if fs::symlink_metadata(&src_path).is_err() {
            return Err(format!(
                "source store path '{}' is missing on disk at '{}'",
                sp,
                src_path.display()
            ));
        }

        let dst_path = dst_phys.join(sp.base_name());
        if fs::symlink_metadata(&dst_path).is_err() {
            let nar_info = NarInfo {
                path: sp.clone(),
                nar_hash: info.nar_hash.clone(),
                nar_size: info.nar_size,
                references: info.references.clone(),
                url: String::new(),
                compression: "none".to_owned(),
                file_hash: None,
                file_size: None,
                deriver: info.deriver.clone(),
                ca: info.ca.clone(),
                signature: info.signatures.iter().next().cloned().unwrap_or_default(),
            };
            stream_local_nar_to_unpack(&src_path, &nar_info, &dst_phys, config.deduplication)?;
        }

        report.bytes_transferred = report.bytes_transferred.saturating_add(info.nar_size);
        report.copied_paths.push(sp.clone());
        newly_copied.push(info.clone());
    }

    if !newly_copied.is_empty() {
        let mut conn = open_or_init_store_db(&dst_db)?;
        register_valid_paths_in_sqlite(&mut conn, &newly_copied)?;
    }

    Ok(report)
}

fn stream_local_nar_to_unpack(
    src_path: &Path,
    info: &NarInfo,
    dst_store_dir: &Path,
    dedup: Deduplication,
) -> Result<(), String> {
    let mut nar_bytes = Vec::new();
    nar::encode(src_path, &mut nar_bytes)
        .map_err(|e| format!("encoding NAR for '{}': {e}", src_path.display()))?;
    let mut effective = info.clone();
    if effective.nar_size == 0 {
        effective.nar_size = nar_bytes.len() as u64;
    }
    match unpack_nar(io::Cursor::new(nar_bytes), &effective, dst_store_dir, dedup) {
        Ok(_) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => Ok(()),
        Err(e) => Err(format!("unpacking '{}' into store: {e}", info.path)),
    }
}

fn prepare_cache_nar_and_info(
    src_path: &Path,
    info: &ValidPathInfo,
    compression: CopyCompression,
    secret_key: Option<&SecretKey>,
) -> Result<(String, Vec<u8>, String), String> {
    let mut nar_bytes = Vec::new();
    nar::encode(src_path, &mut nar_bytes)
        .map_err(|e| format!("encoding NAR for '{}': {e}", src_path.display()))?;
    let nar_hash_core = Hash::sha256(&nar_bytes);
    let nar_hash = StoreHash::new("sha256", nar_hash_core.as_bytes().to_vec())?;
    let nar_size = nar_bytes.len() as u64;

    if info.nar_size > 0 && info.nar_size != nar_size {
        return Err(format!(
            "NAR size mismatch for '{}': db={}, actual={nar_size}",
            info.path, info.nar_size
        ));
    }
    if info.nar_hash.algorithm() == "sha256" && info.nar_hash.as_bytes() != nar_hash.as_bytes() {
        return Err(format!("NAR hash mismatch for '{}'", info.path));
    }

    let compressed = compression.compress(&nar_bytes)?;
    let file_hash_core = Hash::sha256(&compressed);
    let file_hash = StoreHash::new("sha256", file_hash_core.as_bytes().to_vec())?;
    let nar_rel_url = format!("nar/{}{}", file_hash.to_base32(), compression.extension());

    let mut sigs: Vec<String> = info.signatures.iter().cloned().collect();
    if let Some(sk) = secret_key {
        let fp = compute_fingerprint(&info.path, &nar_hash, nar_size, &info.references);
        sigs.push(sk.sign_fingerprint(&fp));
    }

    let narinfo = NarInfo {
        path: info.path.clone(),
        nar_hash,
        nar_size,
        references: info.references.clone(),
        url: nar_rel_url.clone(),
        compression: compression.as_narinfo_str().to_owned(),
        file_hash: Some(file_hash),
        file_size: Some(compressed.len() as u64),
        deriver: info.deriver.clone(),
        ca: info.ca.clone(),
        signature: String::new(),
    };

    let narinfo_text = narinfo.to_narinfo_string(&sigs);
    Ok((nar_rel_url, compressed, narinfo_text))
}

fn atomic_write_file(dest: &Path, bytes: &[u8]) -> Result<(), String> {
    if let Some(parent) = dest.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| format!("creating directory '{}': {e}", parent.display()))?;
    }
    let parent = dest.parent().unwrap_or_else(|| Path::new("."));
    let tmp = tempfile::Builder::new()
        .prefix(".nix-rs-cache-")
        .tempfile_in(parent)
        .map_err(|e| format!("creating temp file in '{}': {e}", parent.display()))?;
    fs::write(tmp.path(), bytes)
        .map_err(|e| format!("writing temp file for '{}': {e}", dest.display()))?;
    tmp.persist(dest)
        .map_err(|e| format!("publishing '{}': {}", dest.display(), e.error))?;
    Ok(())
}

fn copy_local_to_file_cache(
    config: &CopyConfig,
    roots: &[StorePath],
) -> Result<CopyReport, String> {
    let (src_phys, ordered, infos) =
        load_local_source_graph(&config.from, roots, config.recursive)?;
    let StoreEndpoint::FileBinaryCache {
        dir,
        compression,
        secret_key,
    } = &config.to
    else {
        return Err("expected file binary cache destination".into());
    };

    let signing_key = match secret_key {
        Some(p) => Some(SecretKey::from_file(p)?),
        None => None,
    };

    fs::create_dir_all(dir.join("nar"))
        .map_err(|e| format!("creating binary cache directory '{}': {e}", dir.display()))?;

    let cache_info_path = dir.join("nix-cache-info");
    if !cache_info_path.exists() {
        let info_txt = format!("StoreDir: {}\nWantMassQuery: 1\nPriority: 40\n", config.store_dir);
        atomic_write_file(&cache_info_path, info_txt.as_bytes())?;
    }

    let mut report = CopyReport::default();

    for sp in ordered {
        let narinfo_path = dir.join(format!("{}.narinfo", sp.hash_part()));
        if narinfo_path.exists() {
            report.skipped_paths.push(sp);
            continue;
        }
        let info = &infos[&sp];
        let src_path = src_phys.join(sp.base_name());
        let (nar_rel_url, compressed, narinfo_text) =
            prepare_cache_nar_and_info(&src_path, info, *compression, signing_key.as_ref())?;

        let nar_dest = dir.join(&nar_rel_url);
        if !nar_dest.exists() {
            atomic_write_file(&nar_dest, &compressed)?;
        }
        atomic_write_file(&narinfo_path, narinfo_text.as_bytes())?;

        report.bytes_transferred = report
            .bytes_transferred
            .saturating_add(compressed.len() as u64);
        report.copied_paths.push(sp);
    }

    Ok(report)
}

fn copy_file_cache_to_local(
    config: &CopyConfig,
    roots: &[StorePath],
) -> Result<CopyReport, String> {
    let StoreEndpoint::FileBinaryCache { dir, .. } = &config.from else {
        return Err("expected file binary cache source".into());
    };
    let (dst_phys, dst_db, dst_store_dir) = config
        .to
        .local_paths()
        .ok_or("expected local destination store")?;

    if config.check_sigs && config.trusted_keys.is_empty() {
        return Err(
            "no trusted public keys configured for signature verification (pass --trusted-public-keys or --no-check-sigs)"
                .into(),
        );
    }

    // BFS closure discovery via `<hash>.narinfo`.
    let mut narinfos: BTreeMap<StorePath, NarInfo> = BTreeMap::new();
    let mut graph: BTreeMap<StorePath, ValidPathInfo> = BTreeMap::new();
    let mut queue: VecDeque<StorePath> = roots.iter().cloned().collect();
    let mut seen: BTreeSet<StorePath> = roots.iter().cloned().collect();

    while let Some(sp) = queue.pop_front() {
        let narinfo_path = dir.join(format!("{}.narinfo", sp.hash_part()));
        let text = fs::read_to_string(&narinfo_path).map_err(|e| {
            format!(
                "path '{sp}' not found in binary cache '{}' ({e})",
                dir.display()
            )
        })?;
        let ni = if config.check_sigs {
            NarInfo::parse_and_verify(&text, &sp, &config.trusted_keys)
                .map_err(|e| format!("verifying '{sp}' from '{}': {e}", dir.display()))?
        } else {
            NarInfo::parse_unverified(&text, &sp)
                .map_err(|e| format!("parsing '{sp}' from '{}': {e}", dir.display()))?
        };

        if config.recursive {
            for r in &ni.references {
                if seen.insert(r.clone()) {
                    queue.push_back(r.clone());
                }
            }
        }
        graph.insert(sp.clone(), narinfo_to_valid_path_info(&ni));
        narinfos.insert(sp, ni);
    }

    let ordered = topo_sort_paths(&graph);
    fs::create_dir_all(&dst_phys)
        .map_err(|e| format!("creating destination store '{}': {e}", dst_phys.display()))?;
    let existing = query_local_existing(&dst_phys, &dst_db, &dst_store_dir, &ordered);

    let mut report = CopyReport::default();
    let mut newly_copied: Vec<ValidPathInfo> = Vec::new();

    for sp in ordered {
        if existing.contains(&sp) {
            report.skipped_paths.push(sp);
            continue;
        }
        let ni = &narinfos[&sp];
        let nar_file_path = dir.join(ni.url.trim_start_matches('/'));
        let file = File::open(&nar_file_path).map_err(|e| {
            format!(
                "opening NAR '{}' for '{sp}': {e}",
                nar_file_path.display()
            )
        })?;
        let file_len = file.metadata().map(|m| m.len()).unwrap_or(ni.nar_size);
        match unpack_nar(file, ni, &dst_phys, config.deduplication) {
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(format!("unpacking '{sp}': {e}")),
        }
        report.bytes_transferred = report.bytes_transferred.saturating_add(file_len);
        report.copied_paths.push(sp.clone());
        newly_copied.push(graph[&sp].clone());
    }

    if !newly_copied.is_empty() {
        let mut conn = open_or_init_store_db(&dst_db)?;
        register_valid_paths_in_sqlite(&mut conn, &newly_copied)?;
    }

    Ok(report)
}

fn copy_http_cache_to_local(
    config: &CopyConfig,
    roots: &[StorePath],
) -> Result<CopyReport, String> {
    let StoreEndpoint::HttpBinaryCache { base_url, .. } = &config.from else {
        return Err("expected HTTP binary cache source".into());
    };
    let (dst_phys, dst_db, dst_store_dir) = config
        .to
        .local_paths()
        .ok_or("expected local destination store")?;

    let sub_cfg = NarInfoConfig {
        substituters: vec![base_url.clone()],
        trusted_keys: config.trusted_keys.clone(),
        check_sigs: config.check_sigs,
        concurrency: config.concurrency.max(1),
        ..Default::default()
    };
    let client = Arc::new(NarInfoClient::new(sub_cfg)?);

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| format!("starting async runtime for HTTP copy: {e}"))?;

    let hits: BTreeMap<StorePath, NarInfoHit> = rt.block_on(async {
        let mut found = BTreeMap::new();
        if config.recursive {
            let mut stream = std::pin::pin!(client.lookup_closure(roots.iter().cloned()));
            while let Some((sp, res)) = stream.next().await {
                match res? {
                    Some(hit) => {
                        found.insert(sp, hit);
                    }
                    None => {
                        return Err(format!("path '{sp}' not found on binary cache '{base_url}'"));
                    }
                }
            }
        } else {
            let mut stream = std::pin::pin!(client.lookup_many(roots.iter().cloned()));
            while let Some((sp, res)) = stream.next().await {
                match res? {
                    Some(hit) => {
                        found.insert(sp, hit);
                    }
                    None => {
                        return Err(format!("path '{sp}' not found on binary cache '{base_url}'"));
                    }
                }
            }
        }
        Ok::<_, String>(found)
    })?;

    let graph: BTreeMap<StorePath, ValidPathInfo> = hits
        .iter()
        .map(|(sp, hit)| (sp.clone(), narinfo_to_valid_path_info(&hit.info)))
        .collect();
    let ordered = topo_sort_paths(&graph);

    fs::create_dir_all(&dst_phys)
        .map_err(|e| format!("creating destination store '{}': {e}", dst_phys.display()))?;
    let existing = query_local_existing(&dst_phys, &dst_db, &dst_store_dir, &ordered);

    let mut report = CopyReport::default();
    let mut to_download: Vec<StorePath> = Vec::new();
    for sp in &ordered {
        if existing.contains(sp) {
            report.skipped_paths.push(sp.clone());
        } else {
            to_download.push(sp.clone());
        }
    }

    if !to_download.is_empty() {
        let dedup = config.deduplication;
        let concurrency = config.concurrency.max(1);
        let dst_dir = dst_phys.clone();

        rt.block_on(async {
            let mut pending = to_download.iter().cloned();
            let mut active = FuturesUnordered::new();

            let spawn_dl = |sp: StorePath,
                            hit: NarInfoHit,
                            client: Arc<NarInfoClient>,
                            dir: PathBuf| async move {
                let res = client.download_and_unpack(&hit, &dir, dedup).await;
                (sp, hit, res)
            };

            for _ in 0..concurrency {
                let Some(sp) = pending.next() else { break };
                let hit = hits[&sp].clone();
                active.push(spawn_dl(sp, hit, Arc::clone(&client), dst_dir.clone()));
            }

            while let Some((sp, hit, res)) = active.next().await {
                res?;
                let bytes = hit.info.file_size.unwrap_or(hit.info.nar_size);
                report.bytes_transferred = report.bytes_transferred.saturating_add(bytes);
                if let Some(next_sp) = pending.next() {
                    let next_hit = hits[&next_sp].clone();
                    active.push(spawn_dl(
                        next_sp,
                        next_hit,
                        Arc::clone(&client),
                        dst_dir.clone(),
                    ));
                }
                let _ = sp;
            }
            Ok::<_, String>(())
        })?;

        let newly_copied: Vec<ValidPathInfo> = to_download
            .iter()
            .map(|sp| graph[sp].clone())
            .collect();
        let mut conn = open_or_init_store_db(&dst_db)?;
        register_valid_paths_in_sqlite(&mut conn, &newly_copied)?;
        report.copied_paths = to_download;
    }

    Ok(report)
}

fn copy_local_to_http_cache(
    config: &CopyConfig,
    roots: &[StorePath],
) -> Result<CopyReport, String> {
    let (src_phys, ordered, infos) =
        load_local_source_graph(&config.from, roots, config.recursive)?;
    let StoreEndpoint::HttpBinaryCache {
        base_url,
        compression,
        secret_key,
    } = &config.to
    else {
        return Err("expected HTTP binary cache destination".into());
    };

    let signing_key = match secret_key {
        Some(p) => Some(Arc::new(SecretKey::from_file(p)?)),
        None => None,
    };

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| format!("starting async runtime for HTTP push: {e}"))?;

    let base_url = base_url.trim_end_matches('/').to_owned();
    let compression = *compression;
    let concurrency = config.concurrency.max(1);
    let store_dir = config.store_dir.clone();

    rt.block_on(async {
        let mut tcp = HttpConnector::new();
        tcp.enforce_http(false);
        tcp.set_connect_timeout(Some(Duration::from_secs(10)));
        #[allow(deprecated)]
        let provider = rustls::crypto::ring::default_provider();
        let https = HttpsConnectorBuilder::new()
            .with_provider_and_webpki_roots(provider)
            .map_err(|e| e.to_string())?
            .https_or_http()
            .enable_http1()
            .enable_http2()
            .wrap_connector(tcp);
        let http: Client<_, Full<Bytes>> = Client::builder(TokioExecutor::new())
            .pool_timer(TokioTimer::new())
            .build(https);
        let http = Arc::new(http);
        let sem = Arc::new(Semaphore::new(concurrency));

        // Best-effort ensure `/nix-cache-info` exists on the target binary cache.
        let cache_info_uri: Uri = format!("{base_url}/nix-cache-info")
            .parse()
            .map_err(|e| format!("invalid URI: {e}"))?;
        let head_req = Request::builder()
            .method(Method::HEAD)
            .uri(cache_info_uri.clone())
            .body(Full::new(Bytes::new()))
            .map_err(|e| e.to_string())?;
        if let Ok(resp) = http.request(head_req).await {
            if resp.status() == StatusCode::NOT_FOUND {
                let body = format!("StoreDir: {store_dir}\nWantMassQuery: 1\nPriority: 40\n");
                let put_req = Request::builder()
                    .method(Method::PUT)
                    .uri(cache_info_uri)
                    .header("content-type", "text/x-nix-cache-info")
                    .body(Full::new(Bytes::from(body)))
                    .map_err(|e| e.to_string())?;
                let _ = http.request(put_req).await;
            }
        }

        let mut report = CopyReport::default();

        // Check presence & upload missing paths in topological order so every
        // `.narinfo` published has its dependencies already uploaded.
        for sp in ordered {
            let _permit = sem.acquire().await.expect("semaphore open");
            let narinfo_uri: Uri = format!("{base_url}/{}.narinfo", sp.hash_part())
                .parse()
                .map_err(|e| format!("invalid narinfo URI: {e}"))?;
            let head_req = Request::builder()
                .method(Method::HEAD)
                .uri(narinfo_uri.clone())
                .body(Full::new(Bytes::new()))
                .map_err(|e| e.to_string())?;
            let head_resp = http
                .request(head_req)
                .await
                .map_err(|e| format!("HEAD '{narinfo_uri}': {e}"))?;
            if head_resp.status() == StatusCode::OK {
                report.skipped_paths.push(sp);
                continue;
            }
            let _ = head_resp.into_body().collect().await;

            let info = &infos[&sp];
            let src_path = src_phys.join(sp.base_name());
            let (nar_rel_url, compressed, narinfo_text) =
                prepare_cache_nar_and_info(&src_path, info, compression, signing_key.as_deref())?;
            let comp_len = compressed.len() as u64;

            // Upload NAR blob first.
            let nar_uri: Uri = format!("{base_url}/{nar_rel_url}")
                .parse()
                .map_err(|e| format!("invalid NAR URI: {e}"))?;
            let nar_req = Request::builder()
                .method(Method::PUT)
                .uri(nar_uri.clone())
                .header("content-type", "application/octet-stream")
                .body(Full::new(Bytes::from(compressed)))
                .map_err(|e| e.to_string())?;
            let nar_resp = http
                .request(nar_req)
                .await
                .map_err(|e| format!("PUT '{nar_uri}': {e}"))?;
            if !nar_resp.status().is_success() {
                return Err(format!(
                    "uploading NAR '{nar_uri}' failed: HTTP {}",
                    nar_resp.status()
                ));
            }
            let _ = nar_resp.into_body().collect().await;

            // Upload `.narinfo` record second so references never dangle.
            let ni_req = Request::builder()
                .method(Method::PUT)
                .uri(narinfo_uri.clone())
                .header("content-type", "text/x-nix-narinfo")
                .body(Full::new(Bytes::from(narinfo_text)))
                .map_err(|e| e.to_string())?;
            let ni_resp = http
                .request(ni_req)
                .await
                .map_err(|e| format!("PUT '{narinfo_uri}': {e}"))?;
            if !ni_resp.status().is_success() {
                return Err(format!(
                    "uploading narinfo '{narinfo_uri}' failed: HTTP {}",
                    ni_resp.status()
                ));
            }
            let _ = ni_resp.into_body().collect().await;

            report.bytes_transferred = report.bytes_transferred.saturating_add(comp_len);
            report.copied_paths.push(sp);
        }

        Ok(report)
    })
}

fn copy_serve(config: &CopyConfig, roots: &[StorePath], push: bool) -> Result<CopyReport, String> {
    let endpoint = if push { &config.to } else { &config.from };
    if let StoreEndpoint::Unix(socket) = endpoint {
        let mut client = crate::daemon::connect(socket)?;
        if client.daemon_store_dir()? != config.store_dir {
            return Err("daemon and local store directories differ".into());
        }
        return if push {
            push_paths(config, roots, &mut client)
        } else {
            pull_paths(config, roots, &mut client)
        };
    }
    let StoreEndpoint::Ssh {
        target,
        port,
        remote_store,
        ssh_key,
        compress,
        ..
    } = endpoint
    else {
        return Err("expected a serve endpoint".into());
    };

    let ssh_opts = SshOptions {
        target: target.clone(),
        port: *port,
        ssh_key: ssh_key.clone(),
        compress: *compress,
        remote_store: remote_store.clone(),
        write: push,
        ssh_program: config.ssh_program.clone(),
    };
    let mut session = SshServeSession::connect(&ssh_opts)?;

    let report = if push {
        push_paths(config, roots, &mut session.client)
    } else {
        pull_paths(config, roots, &mut session.client)
    };
    let closed = session.close();
    let report = report?;
    closed?;
    Ok(report)
}

fn push_paths(
    config: &CopyConfig,
    roots: &[StorePath],
    client: &mut ServeClient<impl io::Read, impl Write>,
) -> Result<CopyReport, String> {
    let (src_phys, ordered, infos) =
        load_local_source_graph(&config.from, roots, config.recursive)?;
    let existing = client.query_valid_paths(
        &config.store_dir,
        &ordered,
        config.substitute_on_destination,
    )?;

    let mut report = CopyReport::default();
    let mut missing: Vec<StorePath> = Vec::new();
    for sp in ordered {
        if existing.contains(&sp) {
            report.skipped_paths.push(sp);
        } else {
            missing.push(sp);
        }
    }

    if !missing.is_empty() {
        let mut bytes_sent = 0u64;
        client.import_paths(missing.len(), |idx, writer| {
            let sp = &missing[idx];
            let info = infos[sp].clone();
            let src_path = src_phys.join(sp.base_name());
            let mut counter = CountingWriter {
                inner: writer,
                written: 0,
            };
            nar::encode(&src_path, &mut counter)
                .map_err(|e| format!("encoding NAR for '{sp}': {e}"))?;
            bytes_sent = bytes_sent.saturating_add(counter.written);
            Ok(info)
        })?;
        report.bytes_transferred = bytes_sent;
        report.copied_paths = missing;
    }

    Ok(report)
}

fn pull_paths(
    config: &CopyConfig,
    roots: &[StorePath],
    client: &mut ServeClient<impl io::Read, impl Write>,
) -> Result<CopyReport, String> {
    let (dst_phys, dst_db, dst_store_dir) = config
        .to
        .local_paths()
        .ok_or("expected local destination store")?;

    let closure_vec: Vec<StorePath> = if config.recursive {
        client
            .query_closure(&config.store_dir, roots)?
            .into_iter()
            .collect()
    } else {
        roots.to_vec()
    };
    let infos = client
        .query_path_infos(&config.store_dir, &closure_vec)?;
    for root in roots {
        if !infos.contains_key(root) {
            return Err(format!(
                "path '{root}' is not valid on the remote store"
            ));
        }
    }

    let ordered = topo_sort_paths(&infos);
    fs::create_dir_all(&dst_phys)
        .map_err(|e| format!("creating destination store '{}': {e}", dst_phys.display()))?;
    let existing = query_local_existing(&dst_phys, &dst_db, &dst_store_dir, &ordered);

    let mut report = CopyReport::default();
    let mut newly_copied: Vec<ValidPathInfo> = Vec::new();

    for sp in ordered {
        if existing.contains(&sp) {
            report.skipped_paths.push(sp);
            continue;
        }
        let mut info = infos[&sp].clone();
        let dest = dst_phys.join(sp.base_name());
        if fs::symlink_metadata(&dest).is_err() {
            let mut nar_buf = Vec::new();
            let (actual_hash, actual_size) = client.dump_store_path_to(&sp, &mut nar_buf)?;
            if info.nar_size > 0 && info.nar_size != actual_size {
                return Err(format!(
                    "Remote NAR size mismatch for '{sp}': expected {}, got {actual_size}",
                    info.nar_size
                ));
            }
            if info.nar_hash.algorithm() == "sha256"
                && info.nar_hash.as_bytes().iter().any(|&b| b != 0)
                && info.nar_hash.as_bytes() != actual_hash.as_bytes()
            {
                return Err(format!("Remote NAR hash mismatch for '{sp}'"));
            }
            info.nar_hash = actual_hash;
            info.nar_size = actual_size;

            let stage = tempfile::Builder::new()
                .prefix(".nix-rs-serve-")
                .tempdir_in(&dst_phys)
                .map_err(|e| format!("creating staging dir: {e}"))?;
            let staged_root = stage.path().join("root");
            let mut cursor = io::Cursor::new(&nar_buf);
            let _ = decode_nar_and_hash(&mut cursor, &staged_root)?;
            if fs::symlink_metadata(&dest).is_err() {
                fs::rename(&staged_root, &dest)
                    .map_err(|e| format!("publishing '{}': {e}", dest.display()))?;
            }
            report.bytes_transferred = report.bytes_transferred.saturating_add(actual_size);
        }

        report.copied_paths.push(sp);
        newly_copied.push(info);
    }

    if !newly_copied.is_empty() {
        let mut conn = open_or_init_store_db(&dst_db)?;
        register_valid_paths_in_sqlite(&mut conn, &newly_copied)?;
    }

    Ok(report)
}

fn narinfo_to_valid_path_info(ni: &NarInfo) -> ValidPathInfo {
    let mut signatures = BTreeSet::new();
    if !ni.signature.is_empty() {
        signatures.insert(ni.signature.clone());
    }
    ValidPathInfo {
        path: ni.path.clone(),
        nar_hash: ni.nar_hash.clone(),
        nar_size: ni.nar_size,
        registration_time: 0,
        deriver: ni.deriver.clone(),
        references: ni.references.clone(),
        ultimate: false,
        signatures,
        ca: ni.ca.clone(),
        provenance: None,
        has_provenance_field: false,
    }
}

struct CountingWriter<'a> {
    inner: &'a mut dyn Write,
    written: u64,
}

impl Write for CountingWriter<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let n = self.inner.write(buf)?;
        self.written = self.written.saturating_add(n as u64);
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_supported_store_endpoints() {
        assert_eq!(
            StoreEndpoint::parse("local?root=/tmp/s", DEFAULT_STORE_DIR).unwrap(),
            StoreEndpoint::Local {
                root: Some(PathBuf::from("/tmp/s")),
                store_dir: DEFAULT_STORE_DIR.to_owned(),
            }
        );
        assert_eq!(
            StoreEndpoint::parse("/tmp/chroot", DEFAULT_STORE_DIR).unwrap(),
            StoreEndpoint::Local {
                root: Some(PathBuf::from("/tmp/chroot")),
                store_dir: DEFAULT_STORE_DIR.to_owned(),
            }
        );
        assert_eq!(
            StoreEndpoint::parse(
                "file:///tmp/cache?compression=xz&secret-key=/tmp/key",
                DEFAULT_STORE_DIR
            )
            .unwrap(),
            StoreEndpoint::FileBinaryCache {
                dir: PathBuf::from("/tmp/cache"),
                compression: CopyCompression::Xz,
                secret_key: Some(PathBuf::from("/tmp/key")),
            }
        );
        assert_eq!(
            StoreEndpoint::parse(
                "https://cache.example.com/nix/?compression=zstd",
                DEFAULT_STORE_DIR
            )
            .unwrap(),
            StoreEndpoint::HttpBinaryCache {
                base_url: "https://cache.example.com/nix".to_owned(),
                compression: CopyCompression::Zstd,
                secret_key: None,
            }
        );
        assert_eq!(
            StoreEndpoint::parse(
                "ssh://alice@builder.local:2222?remote-store=local%3Froot%3D%2Ftmp%2Fr&compress=true",
                DEFAULT_STORE_DIR
            )
            .unwrap(),
            StoreEndpoint::Ssh {
                target: "alice@builder.local".to_owned(),
                port: Some(2222),
                remote_store: Some("local?root=/tmp/r".to_owned()),
                ssh_key: None,
                compress: true,
                ssh_ng: false,
            }
        );
        assert!(StoreEndpoint::parse("s3://my-bucket", DEFAULT_STORE_DIR).is_err());
    }
}

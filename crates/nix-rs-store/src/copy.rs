//! Native `nix-rs copy` engine supporting local stores, `file://` binary caches,
//! HTTP(S) binary caches (GET pull, concurrent PUT push, and direct cache-to-cache
//! blob copy), and `ssh://` / `ssh-ng://` remote stores via the Nix
//! `nix-store --serve` wire protocol.

use crate::gc::remove_path_force;
use crate::layout::StoreLayout;
use crate::narinfo::compute_fingerprint;
use crate::ssh_serve::{
    decode_nar_and_hash_with_limits, ServeClient, ServeLimits, SshOptions, SshServeSession,
};
use crate::util::{hex_nibble, publish_noclobber, verify_on_disk_nar};
use crate::{
    topo_sort_paths, unpack_nar, Deduplication, LocalStoreReader, NarInfo, NarInfoClient,
    NarInfoConfig, NarInfoHit, SecretKey, StoreConfig, TrustedKey, ValidPathInfo,
};
use futures_util::{stream::FuturesUnordered, StreamExt};
use http_body_util::{BodyExt, Full};
use hyper::body::Bytes;
use hyper::{Method, Request, StatusCode, Uri};
use hyper_rustls::{HttpsConnector, HttpsConnectorBuilder};
use hyper_util::{
    client::legacy::{connect::HttpConnector, Client},
    rt::{TokioExecutor, TokioTimer},
};
use nix_rs_core::{nar, Hash, StorePath, DEFAULT_STORE_DIR};
use rustc_hash::FxHashMap;
use rustc_hash::FxHashSet;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::mpsc::{sync_channel, Receiver, SyncSender};
use std::sync::Arc;
use std::thread;
use std::time::Duration;
use tokio::time::timeout;

use crate::limits::PIPE_CHUNK;
use crate::limits::PIPE_SLOTS;
const DEFAULT_REQUEST_TIMEOUT: Duration = Duration::from_secs(60);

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
            Self::Zstd => {
                zstd::encode_all(nar_bytes, 3).map_err(|e| format!("zstd compressing NAR: {e}"))
            }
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

    fn local_layout(&self) -> Option<StoreLayout> {
        if let Self::Local { root, store_dir } = self {
            Some(match root {
                Some(r) => StoreLayout::with_root(r, Some(store_dir.clone())),
                None => {
                    let mut l = StoreLayout::from_env();
                    l.store_dir = store_dir.clone();
                    l.physical_store_dir = PathBuf::from(store_dir);
                    l
                }
            })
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
            if let (Some(hi), Some(lo)) = (hex_nibble(bytes[i + 1]), hex_nibble(bytes[i + 2])) {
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
    /// Per-request HTTP timeout (used for HEAD/GET/PUT on binary caches).
    pub request_timeout: Duration,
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
            request_timeout: DEFAULT_REQUEST_TIMEOUT,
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
        // Direct cache-to-cache compressed blob transfers (no local unpack/re-encode!).
        (
            StoreEndpoint::FileBinaryCache { .. } | StoreEndpoint::HttpBinaryCache { .. },
            StoreEndpoint::FileBinaryCache { .. } | StoreEndpoint::HttpBinaryCache { .. },
        ) => copy_cache_to_cache(config, roots),
        (StoreEndpoint::Local { .. }, StoreEndpoint::Unix(_) | StoreEndpoint::Ssh { .. }) => {
            copy_serve(config, roots, true)
        }
        (StoreEndpoint::Unix(_) | StoreEndpoint::Ssh { .. }, StoreEndpoint::Local { .. }) => {
            copy_serve(config, roots, false)
        }
        _ => {
            // General N×N bridge (e.g. SSH -> HTTP, SSH -> SSH):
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
    let layout = endpoint
        .local_layout()
        .ok_or("--all is currently supported only when --from is a local store")?;
    let reader = layout.open_reader().map_err(|e| e.to_string())?;
    let all = reader.query_all_valid_paths().map_err(|e| e.to_string())?;
    Ok(all.into_iter().collect())
}

type PathInfos = BTreeMap<StorePath, ValidPathInfo>;
type LocalGraph = (StoreLayout, Vec<StorePath>, PathInfos);
type CacheClosure = (BTreeMap<StorePath, NarInfo>, PathInfos);
type HttpClient = Arc<Client<HttpsConnector<HttpConnector>, Full<Bytes>>>;

fn load_local_source_graph(
    endpoint: &StoreEndpoint,
    roots: &[StorePath],
    recursive: bool,
) -> Result<LocalGraph, String> {
    let layout = endpoint
        .local_layout()
        .ok_or("expected local source store")?;
    let reader = layout.open_reader().map_err(|e| e.to_string())?;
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
    Ok((layout, ordered, infos))
}

fn query_local_existing(
    layout: &StoreLayout,
    candidates: &[StorePath],
) -> Result<BTreeSet<StorePath>, String> {
    let mut existing = BTreeSet::new();
    let db_path = layout.db_path();
    if !db_path.try_exists().map_err(|e| e.to_string())? {
        return Ok(existing);
    }
    let reader = LocalStoreReader::open(StoreConfig::new(&layout.store_dir, &db_path))
        .map_err(|e| e.to_string())?;
    for sp in reader
        .query_path_infos(candidates)
        .map_err(|e| e.to_string())?
        .into_keys()
    {
        match fs::symlink_metadata(layout.physical_path(&sp)) {
            Ok(_) => {
                existing.insert(sp);
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => (),
            Err(e) => return Err(format!("checking destination '{sp}': {e}")),
        }
    }
    Ok(existing)
}

fn copy_local_to_local(config: &CopyConfig, roots: &[StorePath]) -> Result<CopyReport, String> {
    let (src_layout, ordered, infos) =
        load_local_source_graph(&config.from, roots, config.recursive)?;
    let dst_layout = config
        .to
        .local_layout()
        .ok_or("expected local destination store")?;

    let _gc_lock = dst_layout.lock_shared().map_err(|e| e.to_string())?;
    fs::create_dir_all(&dst_layout.physical_store_dir).map_err(|e| {
        format!(
            "creating destination store '{}': {e}",
            dst_layout.physical_store_dir.display()
        )
    })?;
    let existing = query_local_existing(&dst_layout, &ordered)?;

    let mut report = CopyReport::default();
    let mut newly_copied: Vec<ValidPathInfo> = Vec::new();

    for sp in ordered {
        if existing.contains(&sp) {
            report.skipped_paths.push(sp);
            continue;
        }
        let info = &infos[&sp];
        let src_path = src_layout.physical_path(&sp);
        if fs::symlink_metadata(&src_path).is_err() {
            return Err(format!(
                "source store path '{}' is missing on disk at '{}'",
                sp,
                src_path.display()
            ));
        }

        let dst_path = dst_layout.physical_path(&sp);
        let mut effective_info = info.clone();
        if fs::symlink_metadata(&dst_path).is_ok() {
            // Destination already exists on disk (unregistered): verify NAR hash before registering!
            let (actual_hash, actual_size) = verify_on_disk_nar(
                &dst_path,
                Some(info.nar_hash),
                (info.nar_size > 0).then_some(info.nar_size),
            )?;
            if effective_info.nar_size == 0 {
                effective_info.nar_size = actual_size;
            }
            effective_info.nar_hash = actual_hash;
        } else {
            let nar_info = NarInfo {
                path: sp.clone(),
                nar_hash: info.nar_hash,
                nar_size: info.nar_size,
                references: info.references.clone(),
                url: String::new(),
                compression: "none".to_owned(),
                file_hash: None,
                file_size: None,
                deriver: info.deriver.clone(),
                ca: info.ca,
                signature: info.signatures.iter().next().cloned().unwrap_or_default(),
            };
            let unpacked_size = stream_local_nar_to_unpack(
                &src_path,
                &nar_info,
                &dst_layout.physical_store_dir,
                config.deduplication,
            )?;
            if effective_info.nar_size == 0 {
                effective_info.nar_size = unpacked_size;
            }
        }

        report.bytes_transferred = report
            .bytes_transferred
            .saturating_add(effective_info.nar_size);
        report.copied_paths.push(sp.clone());
        newly_copied.push(effective_info);
    }

    if !newly_copied.is_empty() {
        let mut writer = dst_layout.open_writer().map_err(|e| e.to_string())?;
        writer
            .register_valid_paths(&newly_copied)
            .map_err(|e| e.to_string())?;
    }

    Ok(report)
}

/// Bounded in-process pipe backed by a fixed pool of `PIPE_SLOTS` × `PIPE_CHUNK`
/// recycled buffers so `nar::encode` streams straight into `unpack_nar` or
/// `nar::decode_one` with O(1) RAM (<= 512 KiB) and zero full-NAR buffering.
struct PipeWriter {
    tx: SyncSender<Vec<u8>>,
    recycle_rx: Receiver<Vec<u8>>,
    buf: Vec<u8>,
}

impl PipeWriter {
    fn new(tx: SyncSender<Vec<u8>>, recycle_rx: Receiver<Vec<u8>>) -> Self {
        Self {
            tx,
            recycle_rx,
            buf: Vec::with_capacity(PIPE_CHUNK),
        }
    }

    fn flush_chunk(&mut self) -> io::Result<()> {
        if self.buf.is_empty() {
            return Ok(());
        }
        let next = self
            .recycle_rx
            .try_recv()
            .unwrap_or_else(|_| Vec::with_capacity(PIPE_CHUNK));
        let full = std::mem::replace(&mut self.buf, next);
        self.tx
            .send(full)
            .map_err(|_| io::Error::from(io::ErrorKind::BrokenPipe))
    }
}

impl Write for PipeWriter {
    fn write(&mut self, mut data: &[u8]) -> io::Result<usize> {
        let total = data.len();
        while !data.is_empty() {
            let space = PIPE_CHUNK.saturating_sub(self.buf.len());
            if space == 0 {
                self.flush_chunk()?;
                continue;
            }
            let take = space.min(data.len());
            self.buf.extend_from_slice(&data[..take]);
            data = &data[take..];
            if self.buf.len() >= PIPE_CHUNK {
                self.flush_chunk()?;
            }
        }
        Ok(total)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.flush_chunk()
    }
}

struct PipeReader {
    rx: Receiver<Vec<u8>>,
    recycle_tx: SyncSender<Vec<u8>>,
    buf: Vec<u8>,
    pos: usize,
}

impl PipeReader {
    fn new(rx: Receiver<Vec<u8>>, recycle_tx: SyncSender<Vec<u8>>) -> Self {
        Self {
            rx,
            recycle_tx,
            buf: Vec::new(),
            pos: 0,
        }
    }
}

impl Read for PipeReader {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        while self.pos >= self.buf.len() {
            let mut old = std::mem::take(&mut self.buf);
            if old.capacity() >= PIPE_CHUNK {
                old.clear();
                let _ = self.recycle_tx.try_send(old);
            }
            match self.rx.recv() {
                Ok(chunk) => {
                    self.buf = chunk;
                    self.pos = 0;
                }
                Err(_) => return Ok(0),
            }
        }
        let avail = &self.buf[self.pos..];
        let n = avail.len().min(out.len());
        out[..n].copy_from_slice(&avail[..n]);
        self.pos += n;
        Ok(n)
    }
}

/// Stream a local store object directly from `src_path` into `dst_store_dir`
/// over a bounded recycled-buffer pipe without buffering the full NAR in RAM.
fn stream_local_nar_to_unpack(
    src_path: &Path,
    info: &NarInfo,
    dst_store_dir: &Path,
    dedup: Deduplication,
) -> Result<u64, String> {
    let dest = dst_store_dir.join(info.path.base_name());
    let (data_tx, data_rx) = sync_channel::<Vec<u8>>(PIPE_SLOTS);
    let (rec_tx, rec_rx) = sync_channel::<Vec<u8>>(PIPE_SLOTS + 2);

    if info.nar_size > 0 && info.nar_hash.algorithm() == "sha256" {
        let res = thread::scope(|scope| {
            let encoder = thread::Builder::new()
                .spawn_scoped(scope, move || -> Result<(), String> {
                    let mut pw = PipeWriter::new(data_tx, rec_rx);
                    nar::encode(src_path, &mut pw)
                        .map_err(|e| format!("encoding NAR for '{}': {e}", src_path.display()))?;
                    pw.flush()
                        .map_err(|e| format!("flushing NAR pipe for '{}': {e}", src_path.display()))
                })
                .map_err(|e| format!("spawning NAR encoder thread: {e}"))?;

            let pr = PipeReader::new(data_rx, rec_tx);
            let unpack_res = unpack_nar(pr, info, dst_store_dir, dedup);
            let enc_res = encoder
                .join()
                .map_err(|_| "NAR encoder thread panicked".to_owned())?;

            match unpack_res {
                Ok(_) => {
                    enc_res?;
                    Ok(info.nar_size)
                }
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                    // Concurrent writer published `dest`: verify its NAR hash!
                    verify_on_disk_nar(&dest, Some(info.nar_hash), Some(info.nar_size))?;
                    Ok(info.nar_size)
                }
                Err(e) => {
                    // Prefer surfacing encoder error if it failed first.
                    enc_res?;
                    Err(format!("unpacking '{}' into store: {e}", info.path))
                }
            }
        });
        return res;
    }

    // Fallback when `nar_size == 0` (minimal DB entry) or non-SHA256: stream
    // directly through `decode_nar_and_hash_with_limits` (`nar::decode_one`) over
    // the same bounded pipe and publish with `renameat_with(..., NOREPLACE)`.
    let stage = tempfile::Builder::new()
        .prefix(".nix-rs-local-")
        .tempdir_in(dst_store_dir)
        .map_err(|e| format!("creating staging dir: {e}"))?;
    let staged_root = stage.path().join("root");

    let (actual_hash, actual_size) = thread::scope(|scope| {
        let encoder = thread::Builder::new()
            .spawn_scoped(scope, move || -> Result<(), String> {
                let mut pw = PipeWriter::new(data_tx, rec_rx);
                nar::encode(src_path, &mut pw)
                    .map_err(|e| format!("encoding NAR for '{}': {e}", src_path.display()))?;
                pw.flush()
                    .map_err(|e| format!("flushing NAR pipe for '{}': {e}", src_path.display()))
            })
            .map_err(|e| format!("spawning NAR encoder thread: {e}"))?;

        let mut pr = PipeReader::new(data_rx, rec_tx);
        let dec_res =
            decode_nar_and_hash_with_limits(&mut pr, &staged_root, &ServeLimits::default());
        drop(pr);
        let enc_res = encoder
            .join()
            .map_err(|_| "NAR encoder thread panicked".to_owned())?;
        let decoded = dec_res?;
        enc_res?;
        Ok::<_, String>(decoded)
    })?;

    if info.nar_hash.algorithm() == "sha256"
        && info.nar_hash.as_bytes().iter().any(|&b| b != 0)
        && info.nar_hash != actual_hash
    {
        let _ = remove_path_force(&staged_root);
        return Err(format!("NAR hash mismatch for '{}'", info.path));
    }

    match publish_noclobber(&staged_root, &dest) {
        Ok(true) => Ok(actual_size),
        Ok(false) => {
            let _ = remove_path_force(&staged_root);
            verify_on_disk_nar(&dest, Some(actual_hash), Some(actual_size))?;
            Ok(actual_size)
        }
        Err(e) => {
            let _ = remove_path_force(&staged_root);
            Err(format!("publishing '{}': {e}", dest.display()))
        }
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
    let nar_hash = Hash::sha256(&nar_bytes);
    let nar_size = nar_bytes.len() as u64;

    if info.nar_size > 0 && info.nar_size != nar_size {
        return Err(format!(
            "NAR size mismatch for '{}': db={}, actual={nar_size}",
            info.path, info.nar_size
        ));
    }
    if info.nar_hash.algorithm() == "sha256" && info.nar_hash != nar_hash {
        return Err(format!("NAR hash mismatch for '{}'", info.path));
    }

    let compressed = compression.compress(&nar_bytes)?;
    let file_hash = Hash::sha256(&compressed);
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
        ca: info.ca,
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

fn build_http_client() -> Result<HttpClient, String> {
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
    Ok(Arc::new(http))
}

fn copy_local_to_file_cache(
    config: &CopyConfig,
    roots: &[StorePath],
) -> Result<CopyReport, String> {
    let (src_layout, ordered, infos) =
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
        let info_txt = format!(
            "StoreDir: {}\nWantMassQuery: 1\nPriority: 40\n",
            config.store_dir
        );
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
        let src_path = src_layout.physical_path(&sp);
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

fn discover_file_cache_closure(
    dir: &Path,
    roots: &[StorePath],
    recursive: bool,
    check_sigs: bool,
    trusted_keys: &[TrustedKey],
) -> Result<CacheClosure, String> {
    if check_sigs && trusted_keys.is_empty() {
        return Err(
            "no trusted public keys configured for signature verification (pass --trusted-public-keys or --no-check-sigs)"
                .into(),
        );
    }

    let mut narinfos: BTreeMap<StorePath, NarInfo> = BTreeMap::new();
    let mut graph: BTreeMap<StorePath, ValidPathInfo> = BTreeMap::new();
    if roots.len() > crate::limits::CLOSURE_PATHS {
        return Err("too many cache closure roots".into());
    }
    let mut queue: VecDeque<StorePath> = roots.iter().cloned().collect();
    let mut seen: BTreeSet<StorePath> = roots.iter().cloned().collect();

    while let Some(sp) = queue.pop_front() {
        let narinfo_path = dir.join(format!("{}.narinfo", sp.hash_part()));
        let mut text = String::new();
        fs::File::open(&narinfo_path)
            .and_then(|f| {
                f.take(crate::limits::MAX_NARINFO_BYTES as u64 + 1)
                    .read_to_string(&mut text)
            })
            .map_err(|e| {
                format!(
                    "path '{sp}' not found in binary cache '{}' ({e})",
                    dir.display()
                )
            })?;
        if text.len() > crate::limits::MAX_NARINFO_BYTES {
            return Err("oversized narinfo".into());
        }
        let ni = if check_sigs {
            NarInfo::parse_and_verify(&text, &sp, trusted_keys)
                .map_err(|e| format!("verifying '{sp}' from '{}': {e}", dir.display()))?
        } else {
            NarInfo::parse_unverified(&text, &sp)
                .map_err(|e| format!("parsing '{sp}' from '{}': {e}", dir.display()))?
        };
        // Reject unsigned `NarInfo.url` traversal / absolute / NUL attacks immediately.
        let _ = ni.validate_file_cache_url()?;

        if recursive {
            for r in &ni.references {
                if seen.insert(r.clone()) {
                    if seen.len() > crate::limits::CLOSURE_PATHS {
                        return Err("cache closure limit exceeded".into());
                    }
                    queue.push_back(r.clone());
                }
            }
        }
        graph.insert(sp.clone(), ValidPathInfo::from(&ni));
        narinfos.insert(sp, ni);
    }

    Ok((narinfos, graph))
}

fn copy_file_cache_to_local(
    config: &CopyConfig,
    roots: &[StorePath],
) -> Result<CopyReport, String> {
    let StoreEndpoint::FileBinaryCache { dir, .. } = &config.from else {
        return Err("expected file binary cache source".into());
    };
    let dst_layout = config
        .to
        .local_layout()
        .ok_or("expected local destination store")?;

    let (narinfos, graph) = discover_file_cache_closure(
        dir,
        roots,
        config.recursive,
        config.check_sigs,
        &config.trusted_keys,
    )?;

    let ordered = topo_sort_paths(&graph);
    let _gc_lock = dst_layout.lock_shared().map_err(|e| e.to_string())?;
    fs::create_dir_all(&dst_layout.physical_store_dir).map_err(|e| {
        format!(
            "creating destination store '{}': {e}",
            dst_layout.physical_store_dir.display()
        )
    })?;
    let existing = query_local_existing(&dst_layout, &ordered)?;

    let mut report = CopyReport::default();
    let mut newly_copied: Vec<ValidPathInfo> = Vec::new();

    for sp in ordered {
        if existing.contains(&sp) {
            report.skipped_paths.push(sp);
            continue;
        }
        let ni = &narinfos[&sp];
        let rel_url = ni.validate_file_cache_url()?;
        let nar_file_path = dir.join(&rel_url);
        let dst_path = dst_layout.physical_path(&sp);

        if fs::symlink_metadata(&dst_path).is_ok() {
            verify_on_disk_nar(&dst_path, Some(ni.nar_hash), Some(ni.nar_size))?;
        } else {
            let file = File::open(&nar_file_path).map_err(|e| {
                format!(
                    "opening NAR '{}' for '{sp}': {e}",
                    nar_file_path.display()
                )
            })?;
            let file_len = file.metadata().map(|m| m.len()).unwrap_or(ni.nar_size);
            match unpack_nar(
                file,
                ni,
                &dst_layout.physical_store_dir,
                config.deduplication,
            ) {
                Ok(_) => {
                    report.bytes_transferred = report.bytes_transferred.saturating_add(file_len);
                }
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                    verify_on_disk_nar(&dst_path, Some(ni.nar_hash), Some(ni.nar_size))?;
                }
                Err(e) => return Err(format!("unpacking '{sp}': {e}")),
            }
        }
        report.copied_paths.push(sp.clone());
        newly_copied.push(graph[&sp].clone());
    }

    if !newly_copied.is_empty() {
        let mut writer = dst_layout.open_writer().map_err(|e| e.to_string())?;
        writer
            .register_valid_paths(&newly_copied)
            .map_err(|e| e.to_string())?;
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
    let dst_layout = config
        .to
        .local_layout()
        .ok_or("expected local destination store")?;

    let sub_cfg = NarInfoConfig {
        substituters: vec![base_url.clone()],
        trusted_keys: config.trusted_keys.clone(),
        check_sigs: config.check_sigs,
        concurrency: config.concurrency.max(1),
        request_timeout: config.request_timeout,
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
        .map(|(sp, hit)| (sp.clone(), ValidPathInfo::from(hit.info.as_ref())))
        .collect();
    let ordered = topo_sort_paths(&graph);

    let _gc_lock = dst_layout.lock_shared().map_err(|e| e.to_string())?;
    fs::create_dir_all(&dst_layout.physical_store_dir).map_err(|e| {
        format!(
            "creating destination store '{}': {e}",
            dst_layout.physical_store_dir.display()
        )
    })?;
    let existing = query_local_existing(&dst_layout, &ordered)?;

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
        let dst_dir = dst_layout.physical_store_dir.clone();

        rt.block_on(async {
            let mut pending = to_download.iter().cloned();
            let mut active = FuturesUnordered::new();

            let spawn_dl = |sp: StorePath,
                            hit: NarInfoHit,
                            client: Arc<NarInfoClient>,
                            dir: PathBuf| async move {
                let dst_path = dir.join(sp.base_name());
                let existed_before = fs::symlink_metadata(&dst_path).is_ok();
                let res = if existed_before {
                    // Already present on disk (unregistered): verify its NAR hash!
                    let expected_hash = hit.info.nar_hash;
                    let expected_size = hit.info.nar_size;
                    tokio::task::spawn_blocking(move || {
                        verify_on_disk_nar(&dst_path, Some(expected_hash), Some(expected_size))
                            .map(|_| PathBuf::new())
                    })
                    .await
                    .map_err(|e| format!("verification task panicked: {e}"))
                    .and_then(|r| r)
                } else {
                    client.download_and_unpack(&hit, &dir, dedup).await
                };
                (sp, hit, existed_before, res)
            };

            for _ in 0..concurrency {
                let Some(sp) = pending.next() else { break };
                let hit = hits[&sp].clone();
                active.push(spawn_dl(sp, hit, Arc::clone(&client), dst_dir.clone()));
            }

            while let Some((_sp, hit, existed_before, res)) = active.next().await {
                res?;
                if !existed_before {
                    let bytes = hit.info.file_size.unwrap_or(hit.info.nar_size);
                    report.bytes_transferred = report.bytes_transferred.saturating_add(bytes);
                }
                if let Some(next_sp) = pending.next() {
                    let next_hit = hits[&next_sp].clone();
                    active.push(spawn_dl(
                        next_sp,
                        next_hit,
                        Arc::clone(&client),
                        dst_dir.clone(),
                    ));
                }
            }
            Ok::<_, String>(())
        })?;

        let newly_copied: Vec<ValidPathInfo> =
            to_download.iter().map(|sp| graph[sp].clone()).collect();
        let mut writer = dst_layout.open_writer().map_err(|e| e.to_string())?;
        writer
            .register_valid_paths(&newly_copied)
            .map_err(|e| e.to_string())?;
        report.copied_paths = to_download;
    }

    Ok(report)
}

async fn http_head_exists(
    http: &Client<HttpsConnector<HttpConnector>, Full<Bytes>>,
    uri: &Uri,
    req_timeout: Duration,
) -> Result<bool, String> {
    let head_req = Request::builder()
        .method(Method::HEAD)
        .uri(uri.clone())
        .body(Full::new(Bytes::new()))
        .map_err(|e| e.to_string())?;
    let resp = timeout(req_timeout, http.request(head_req))
        .await
        .map_err(|_| format!("HEAD '{uri}' timed out"))?
        .map_err(|e| format!("HEAD '{uri}': {e}"))?;
    let found = resp.status() == StatusCode::OK;
    let _ = timeout(req_timeout, resp.into_body().collect()).await;
    Ok(found)
}

async fn http_put_bytes(
    http: &Client<HttpsConnector<HttpConnector>, Full<Bytes>>,
    uri: &Uri,
    content_type: &'static str,
    body: Bytes,
    req_timeout: Duration,
    label: &str,
) -> Result<(), String> {
    let req = Request::builder()
        .method(Method::PUT)
        .uri(uri.clone())
        .header("content-type", content_type)
        .body(Full::new(body))
        .map_err(|e| e.to_string())?;
    let resp = timeout(req_timeout, http.request(req))
        .await
        .map_err(|_| format!("PUT {label} '{uri}' timed out"))?
        .map_err(|e| format!("PUT {label} '{uri}': {e}"))?;
    if !resp.status().is_success() {
        return Err(format!(
            "uploading {label} '{uri}' failed: HTTP {}",
            resp.status()
        ));
    }
    let _ = timeout(req_timeout, resp.into_body().collect()).await;
    Ok(())
}

async fn ensure_remote_cache_info(
    http: &Client<HttpsConnector<HttpConnector>, Full<Bytes>>,
    base_url: &str,
    store_dir: &str,
    req_timeout: Duration,
) -> Result<(), String> {
    let cache_info_uri: Uri = format!("{base_url}/nix-cache-info")
        .parse()
        .map_err(|e| format!("invalid URI: {e}"))?;
    let head_req = Request::builder()
        .method(Method::HEAD)
        .uri(cache_info_uri.clone())
        .body(Full::new(Bytes::new()))
        .map_err(|e| e.to_string())?;
    if let Ok(Ok(resp)) = timeout(req_timeout, http.request(head_req)).await {
        if resp.status() == StatusCode::NOT_FOUND {
            let body = format!("StoreDir: {store_dir}\nWantMassQuery: 1\nPriority: 40\n");
            let put_req = Request::builder()
                .method(Method::PUT)
                .uri(cache_info_uri)
                .header("content-type", "text/x-nix-cache-info")
                .body(Full::new(Bytes::from(body)))
                .map_err(|e| e.to_string())?;
            let _ = timeout(req_timeout, http.request(put_req)).await;
        }
    }
    Ok(())
}

/// Publish `.narinfo` records to an HTTP binary cache concurrently while
/// preserving topological dependency order (a path's `.narinfo` is only PUT
/// once all of its in-batch dependencies have been published).
async fn publish_narinfos_in_topo_waves(
    http: &Arc<Client<HttpsConnector<HttpConnector>, Full<Bytes>>>,
    base_url: &str,
    ordered: &[StorePath],
    narinfo_texts: &mut FxHashMap<StorePath, String>,
    deps_of: &FxHashMap<StorePath, Vec<StorePath>>,
    concurrency: usize,
    req_timeout: Duration,
) -> Result<(), String> {
    if ordered.len() > crate::limits::CLOSURE_PATHS
        || narinfo_texts.len() > crate::limits::CLOSURE_PATHS
    {
        return Err("publication closure limit exceeded".into());
    }
    let to_publish: FxHashSet<StorePath> = narinfo_texts.keys().cloned().collect();
    if to_publish.is_empty() {
        return Ok(());
    }

    let mut remaining_deps: FxHashMap<StorePath, usize> =
        FxHashMap::with_capacity_and_hasher(to_publish.len(), Default::default());
    let mut dependents: FxHashMap<StorePath, Vec<StorePath>> =
        FxHashMap::with_capacity_and_hasher(to_publish.len(), Default::default());
    let mut ready: VecDeque<StorePath> = VecDeque::new();

    for sp in ordered {
        if !to_publish.contains(sp) {
            continue;
        }
        let mut count = 0usize;
        if let Some(refs) = deps_of.get(sp) {
            for r in refs {
                if r != sp && to_publish.contains(r) {
                    count += 1;
                    dependents.entry(r.clone()).or_default().push(sp.clone());
                }
            }
        }
        remaining_deps.insert(sp.clone(), count);
        if count == 0 {
            ready.push_back(sp.clone());
        }
    }

    // Handle any mutual cycles in the batch by seeding remaining nodes if `ready` is empty.
    let mut published = 0usize;
    let total = to_publish.len();
    let mut active = FuturesUnordered::new();

    let spawn_put = |sp: StorePath,
                     text: String,
                     http: Arc<Client<HttpsConnector<HttpConnector>, Full<Bytes>>>,
                     base: String| async move {
        let uri: Uri = format!("{base}/{}.narinfo", sp.hash_part())
            .parse()
            .map_err(|e| format!("invalid narinfo URI: {e}"))?;
        http_put_bytes(
            &http,
            &uri,
            "text/x-nix-narinfo",
            Bytes::from(text),
            req_timeout,
            "narinfo",
        )
        .await?;
        Ok::<StorePath, String>(sp)
    };

    while published < total {
        if ready.is_empty() && active.is_empty() {
            // Break cycle deterministically using topological order.
            for sp in ordered {
                if let Some(text) = narinfo_texts.remove(sp) {
                    active.push(spawn_put(
                        sp.clone(),
                        text,
                        Arc::clone(http),
                        base_url.to_owned(),
                    ));
                    break;
                }
            }
        }

        while active.len() < concurrency {
            let Some(sp) = ready.pop_front() else { break };
            if let Some(text) = narinfo_texts.remove(&sp) {
                active.push(spawn_put(
                    sp,
                    text,
                    Arc::clone(http),
                    base_url.to_owned(),
                ));
            }
        }

        if let Some(res) = active.next().await {
            let done_sp = res?;
            published += 1;
            if let Some(children) = dependents.get(&done_sp) {
                for child in children {
                    if let Some(deg) = remaining_deps.get_mut(child) {
                        *deg = deg.saturating_sub(1);
                        if *deg == 0 {
                            ready.push_back(child.clone());
                        }
                    }
                }
            }
        }
    }

    Ok(())
}

fn copy_local_to_http_cache(
    config: &CopyConfig,
    roots: &[StorePath],
) -> Result<CopyReport, String> {
    let (src_layout, ordered, infos) =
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
    let req_timeout = config.request_timeout;
    let store_dir = config.store_dir.clone();

    rt.block_on(async {
        let http = build_http_client()?;
        ensure_remote_cache_info(&http, &base_url, &store_dir, req_timeout).await?;

        // Phase 1: Concurrent HEAD checks to skip paths already present on the cache.
        let mut present: FxHashSet<StorePath> = FxHashSet::default();
        {
            let mut pending = ordered.iter().cloned();
            let mut active = FuturesUnordered::new();

            let spawn_head = |sp: StorePath,
                              http: Arc<Client<HttpsConnector<HttpConnector>, Full<Bytes>>>,
                              base: String| async move {
                let uri: Uri = format!("{base}/{}.narinfo", sp.hash_part())
                    .parse()
                    .map_err(|e| format!("invalid narinfo URI: {e}"))?;
                let exists = http_head_exists(&http, &uri, req_timeout).await?;
                Ok::<(StorePath, bool), String>((sp, exists))
            };

            for _ in 0..concurrency {
                let Some(sp) = pending.next() else { break };
                active.push(spawn_head(sp, Arc::clone(&http), base_url.clone()));
            }
            while let Some(res) = active.next().await {
                let (sp, exists) = res?;
                if exists {
                    present.insert(sp);
                }
                if let Some(next_sp) = pending.next() {
                    active.push(spawn_head(next_sp, Arc::clone(&http), base_url.clone()));
                }
            }
        }

        let mut report = CopyReport::default();
        let mut missing: Vec<StorePath> = Vec::new();
        for sp in &ordered {
            if present.contains(sp) {
                report.skipped_paths.push(sp.clone());
            } else {
                missing.push(sp.clone());
            }
        }

        if missing.is_empty() {
            return Ok(report);
        }

        // Phase 2: Concurrently encode+compress+sign (on blocking pool) and PUT NAR blobs.
        let mut narinfo_texts: FxHashMap<StorePath, String> =
            FxHashMap::with_capacity_and_hasher(missing.len(), Default::default());
        {
            let mut pending = missing.iter().cloned();
            let mut active = FuturesUnordered::new();

            let spawn_blob = |sp: StorePath,
                              src_path: PathBuf,
                              info: ValidPathInfo,
                              sk: Option<Arc<SecretKey>>,
                              http: Arc<Client<HttpsConnector<HttpConnector>, Full<Bytes>>>,
                              base: String| async move {
                let (nar_rel_url, compressed, narinfo_text) = tokio::task::spawn_blocking(move || {
                    prepare_cache_nar_and_info(&src_path, &info, compression, sk.as_deref())
                })
                .await
                .map_err(|e| format!("NAR compression task panicked: {e}"))??;
                let comp_len = compressed.len() as u64;
                let nar_uri: Uri = format!("{base}/{nar_rel_url}")
                    .parse()
                    .map_err(|e| format!("invalid NAR URI: {e}"))?;
                http_put_bytes(
                    &http,
                    &nar_uri,
                    "application/octet-stream",
                    Bytes::from(compressed),
                    req_timeout,
                    "NAR",
                )
                .await?;
                Ok::<(StorePath, u64, String), String>((sp, comp_len, narinfo_text))
            };

            for _ in 0..concurrency {
                let Some(sp) = pending.next() else { break };
                let src_path = src_layout.physical_path(&sp);
                let info = infos[&sp].clone();
                active.push(spawn_blob(
                    sp,
                    src_path,
                    info,
                    signing_key.clone(),
                    Arc::clone(&http),
                    base_url.clone(),
                ));
            }
            while let Some(res) = active.next().await {
                let (sp, comp_len, text) = res?;
                report.bytes_transferred = report.bytes_transferred.saturating_add(comp_len);
                narinfo_texts.insert(sp, text);
                if let Some(next_sp) = pending.next() {
                    let src_path = src_layout.physical_path(&next_sp);
                    let info = infos[&next_sp].clone();
                    active.push(spawn_blob(
                        next_sp,
                        src_path,
                        info,
                        signing_key.clone(),
                        Arc::clone(&http),
                        base_url.clone(),
                    ));
                }
            }
        }

        // Phase 3: Concurrently PUT `.narinfo` records in topological dependency waves.
        let deps_of: FxHashMap<StorePath, Vec<StorePath>> = missing
            .iter()
            .map(|sp| (sp.clone(), infos[sp].references.iter().cloned().collect()))
            .collect();
        publish_narinfos_in_topo_waves(
            &http,
            &base_url,
            &ordered,
            &mut narinfo_texts,
            &deps_of,
            concurrency,
            req_timeout,
        )
        .await?;

        report.copied_paths = missing;
        Ok(report)
    })
}

/// Direct binary-cache-to-binary-cache compressed blob transfer across all
/// combinations of `file://` and `http(s)://` caches without unpacking to a
/// staging store or re-encoding NARs.
fn copy_cache_to_cache(config: &CopyConfig, roots: &[StorePath]) -> Result<CopyReport, String> {
    let dst_secret_key = match &config.to {
        StoreEndpoint::FileBinaryCache { secret_key, .. }
        | StoreEndpoint::HttpBinaryCache { secret_key, .. } => match secret_key {
            Some(p) => Some(Arc::new(SecretKey::from_file(p)?)),
            None => None,
        },
        _ => return Err("expected binary cache destination".into()),
    };

    // 1. Discover verified source `.narinfo` closure.
    let (src_narinfos, src_graph): (BTreeMap<StorePath, NarInfo>, BTreeMap<StorePath, ValidPathInfo>) =
        match &config.from {
            StoreEndpoint::FileBinaryCache { dir, .. } => discover_file_cache_closure(
                dir,
                roots,
                config.recursive,
                config.check_sigs,
                &config.trusted_keys,
            )?,
            StoreEndpoint::HttpBinaryCache { base_url, .. } => {
                let sub_cfg = NarInfoConfig {
                    substituters: vec![base_url.clone()],
                    trusted_keys: config.trusted_keys.clone(),
                    check_sigs: config.check_sigs,
                    concurrency: config.concurrency.max(1),
                    request_timeout: config.request_timeout,
                    ..Default::default()
                };
                let client = Arc::new(NarInfoClient::new(sub_cfg)?);
                let rt = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .map_err(|e| format!("starting async runtime for cache copy: {e}"))?;
                let hits: BTreeMap<StorePath, NarInfo> = rt.block_on(async {
                    let mut found = BTreeMap::new();
                    if config.recursive {
                        let mut stream =
                            std::pin::pin!(client.lookup_closure(roots.iter().cloned()));
                        while let Some((sp, res)) = stream.next().await {
                            match res? {
                                Some(hit) => {
                                    // Validate unsigned URL against SSRF immediately.
                                    let _ = hit.info.resolve_http_url(base_url)?;
                                    found.insert(sp, (*hit.info).clone());
                                }
                                None => {
                                    return Err(format!(
                                        "path '{sp}' not found on binary cache '{base_url}'"
                                    ));
                                }
                            }
                        }
                    } else {
                        let mut stream = std::pin::pin!(client.lookup_many(roots.iter().cloned()));
                        while let Some((sp, res)) = stream.next().await {
                            match res? {
                                Some(hit) => {
                                    let _ = hit.info.resolve_http_url(base_url)?;
                                    found.insert(sp, (*hit.info).clone());
                                }
                                None => {
                                    return Err(format!(
                                        "path '{sp}' not found on binary cache '{base_url}'"
                                    ));
                                }
                            }
                        }
                    }
                    Ok::<_, String>(found)
                })?;
                let graph = hits
                    .iter()
                    .map(|(sp, ni)| (sp.clone(), ValidPathInfo::from(ni)))
                    .collect();
                (hits, graph)
            }
            _ => return Err("expected binary cache source".into()),
        };

    let ordered = topo_sort_paths(&src_graph);

    let verify_blob_and_format_narinfo = |ni: &NarInfo, blob: &[u8]| -> Result<(String, String), String> {
        if let Some(exp_size) = ni.file_size {
            if blob.len() as u64 != exp_size {
                return Err(format!(
                    "compressed NAR size mismatch for '{}': expected {exp_size}, got {}",
                    ni.path,
                    blob.len()
                ));
            }
        }
        let actual_file_hash = if let Some(exp_hash) = ni.file_hash {
            let computed = exp_hash.algorithm_kind().hash_bytes(blob);
            if computed != exp_hash {
                return Err(format!("compressed NAR FileHash mismatch for '{}'", ni.path));
            }
            exp_hash
        } else {
            Hash::sha256(blob)
        };

        let ext = match ni.compression.as_str() {
            "zstd" | "zst" => ".nar.zst",
            "xz" => ".nar.xz",
            "bzip2" | "bz2" => ".nar.bz2",
            "gzip" | "gz" => ".nar.gz",
            "none" => ".nar",
            _ => ".nar",
        };
        let dst_rel_url = format!("nar/{}{ext}", actual_file_hash.to_base32());
        let mut out_ni = ni.clone();
        out_ni.url = dst_rel_url.clone();
        out_ni.file_hash = Some(actual_file_hash);
        out_ni.file_size = Some(blob.len() as u64);

        let mut extra_sigs = Vec::new();
        if let Some(sk) = &dst_secret_key {
            let fp = out_ni.fingerprint();
            extra_sigs.push(sk.sign_fingerprint(&fp));
        }
        let narinfo_text = out_ni.to_narinfo_string(&extra_sigs);
        Ok((dst_rel_url, narinfo_text))
    };

    // Fast path: FileBinaryCache -> FileBinaryCache (pure local synchronous blob copy).
    if let (
        StoreEndpoint::FileBinaryCache { dir: src_dir, .. },
        StoreEndpoint::FileBinaryCache { dir: dst_dir, .. },
    ) = (&config.from, &config.to)
    {
        fs::create_dir_all(dst_dir.join("nar")).map_err(|e| {
            format!(
                "creating binary cache directory '{}': {e}",
                dst_dir.display()
            )
        })?;
        let cache_info_path = dst_dir.join("nix-cache-info");
        if !cache_info_path.exists() {
            let info_txt = format!(
                "StoreDir: {}\nWantMassQuery: 1\nPriority: 40\n",
                config.store_dir
            );
            atomic_write_file(&cache_info_path, info_txt.as_bytes())?;
        }

        let mut report = CopyReport::default();
        for sp in ordered {
            let dst_ni_path = dst_dir.join(format!("{}.narinfo", sp.hash_part()));
            if dst_ni_path.exists() {
                report.skipped_paths.push(sp);
                continue;
            }
            let ni = &src_narinfos[&sp];
            let src_rel = ni.validate_file_cache_url()?;
            let blob = fs::read(src_dir.join(&src_rel)).map_err(|e| {
                format!(
                    "reading NAR blob '{}' for '{sp}': {e}",
                    src_rel.display()
                )
            })?;
            let (dst_rel_url, narinfo_text) = verify_blob_and_format_narinfo(ni, &blob)?;
            let dst_blob_path = dst_dir.join(&dst_rel_url);
            if !dst_blob_path.exists() {
                atomic_write_file(&dst_blob_path, &blob)?;
            }
            atomic_write_file(&dst_ni_path, narinfo_text.as_bytes())?;
            report.bytes_transferred = report
                .bytes_transferred
                .saturating_add(blob.len() as u64);
            report.copied_paths.push(sp);
        }
        return Ok(report);
    }

    // Async path: at least one side is HTTP(S) (`Http -> File`, `File -> Http`, `Http -> Http`).
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| format!("starting async runtime for cache-to-cache copy: {e}"))?;
    let concurrency = config.concurrency.max(1);
    let req_timeout = config.request_timeout;

    rt.block_on(async {
        let http = build_http_client()?;

        if let StoreEndpoint::FileBinaryCache { dir: dst_dir, .. } = &config.to {
            fs::create_dir_all(dst_dir.join("nar")).map_err(|e| {
                format!(
                    "creating binary cache directory '{}': {e}",
                    dst_dir.display()
                )
            })?;
            let cache_info_path = dst_dir.join("nix-cache-info");
            if !cache_info_path.exists() {
                let info_txt = format!(
                    "StoreDir: {}\nWantMassQuery: 1\nPriority: 40\n",
                    config.store_dir
                );
                atomic_write_file(&cache_info_path, info_txt.as_bytes())?;
            }
        } else if let StoreEndpoint::HttpBinaryCache { base_url, .. } = &config.to {
            ensure_remote_cache_info(&http, base_url, &config.store_dir, req_timeout).await?;
        }

        // Check presence on destination.
        let mut present: FxHashSet<StorePath> = FxHashSet::default();
        match &config.to {
            StoreEndpoint::FileBinaryCache { dir: dst_dir, .. } => {
                for sp in &ordered {
                    if dst_dir.join(format!("{}.narinfo", sp.hash_part())).exists() {
                        present.insert(sp.clone());
                    }
                }
            }
            StoreEndpoint::HttpBinaryCache { base_url, .. } => {
                let mut pending = ordered.iter().cloned();
                let mut active = FuturesUnordered::new();
                let base = base_url.trim_end_matches('/').to_owned();
                let spawn_head = |sp: StorePath,
                                  http: Arc<Client<HttpsConnector<HttpConnector>, Full<Bytes>>>,
                                  base: String| async move {
                    let uri: Uri = format!("{base}/{}.narinfo", sp.hash_part())
                        .parse()
                        .map_err(|e| format!("invalid narinfo URI: {e}"))?;
                    let exists = http_head_exists(&http, &uri, req_timeout).await?;
                    Ok::<(StorePath, bool), String>((sp, exists))
                };
                for _ in 0..concurrency {
                    let Some(sp) = pending.next() else { break };
                    active.push(spawn_head(sp, Arc::clone(&http), base.clone()));
                }
                while let Some(res) = active.next().await {
                    let (sp, exists) = res?;
                    if exists {
                        present.insert(sp);
                    }
                    if let Some(next_sp) = pending.next() {
                        active.push(spawn_head(next_sp, Arc::clone(&http), base.clone()));
                    }
                }
            }
            _ => unreachable!(),
        }

        let mut report = CopyReport::default();
        let mut missing: Vec<StorePath> = Vec::new();
        for sp in &ordered {
            if present.contains(sp) {
                report.skipped_paths.push(sp.clone());
            } else {
                missing.push(sp.clone());
            }
        }
        if missing.is_empty() {
            return Ok(report);
        }

        // Concurrently fetch/read blobs and write/PUT blobs to destination.
        let mut narinfo_texts: FxHashMap<StorePath, String> = FxHashMap::with_capacity_and_hasher(missing.len(), Default::default());
        {
            let mut pending = missing.iter().cloned();
            let mut active = FuturesUnordered::new();

            let spawn_transfer = |sp: StorePath,
                                  ni: NarInfo,
                                  from: StoreEndpoint,
                                  to: StoreEndpoint,
                                  http: Arc<Client<HttpsConnector<HttpConnector>, Full<Bytes>>>| async move {
                    // Fetch raw compressed blob from source cache.
                    let blob: Bytes = match &from {
                        StoreEndpoint::FileBinaryCache { dir, .. } => {
                            let rel = ni.validate_file_cache_url()?;
                            let path = dir.join(&rel);
                            let data = tokio::task::spawn_blocking(move || {
                                fs::read(&path).map_err(|e| {
                                    format!("reading NAR blob '{}': {e}", path.display())
                                })
                            })
                            .await
                            .map_err(|e| format!("read task panicked: {e}"))??;
                            Bytes::from(data)
                        }
                        StoreEndpoint::HttpBinaryCache { base_url, .. } => {
                            let uri = ni.resolve_http_url(base_url)?;
                            let req = Request::builder()
                                .method(Method::GET)
                                .uri(uri.clone())
                                .body(Full::new(Bytes::new()))
                                .map_err(|e| e.to_string())?;
                            let resp = timeout(req_timeout, http.request(req))
                                .await
                                .map_err(|_| format!("GET '{uri}' timed out"))?
                                .map_err(|e| format!("GET '{uri}': {e}"))?;
                            if resp.status() != StatusCode::OK {
                                return Err(format!(
                                    "fetching NAR blob '{uri}' failed: HTTP {}",
                                    resp.status()
                                ));
                            }
                            let collected = timeout(req_timeout, resp.into_body().collect())
                                .await
                                .map_err(|_| format!("reading body '{uri}' timed out"))?
                                .map_err(|e| format!("reading body '{uri}': {e}"))?;
                            collected.to_bytes()
                        }
                        _ => unreachable!(),
                    };

                    // Verify file size/hash and compute destination URL + narinfo text.
                    let blob_len = blob.len() as u64;
                    if let Some(exp_size) = ni.file_size {
                        if blob_len != exp_size {
                            return Err(format!(
                                "compressed NAR size mismatch for '{}': expected {exp_size}, got {blob_len}",
                                ni.path
                            ));
                        }
                    }
                    let actual_file_hash = if let Some(exp_hash) = ni.file_hash {
                        let computed = exp_hash.algorithm_kind().hash_bytes(&blob);
                        if computed != exp_hash {
                            return Err(format!(
                                "compressed NAR FileHash mismatch for '{}'",
                                ni.path
                            ));
                        }
                        exp_hash
                    } else {
                        Hash::sha256(&blob)
                    };
                    let ext = match ni.compression.as_str() {
                        "zstd" | "zst" => ".nar.zst",
                        "xz" => ".nar.xz",
                        "bzip2" | "bz2" => ".nar.bz2",
                        "gzip" | "gz" => ".nar.gz",
                        "none" => ".nar",
                        _ => ".nar",
                    };
                    let dst_rel_url = format!("nar/{}{ext}", actual_file_hash.to_base32());

                    // Upload/write raw blob to destination cache.
                    match &to {
                        StoreEndpoint::FileBinaryCache { dir, .. } => {
                            let dst_blob = dir.join(&dst_rel_url);
                            let blob_clone = blob.clone();
                            tokio::task::spawn_blocking(move || {
                                if !dst_blob.exists() {
                                    atomic_write_file(&dst_blob, &blob_clone)?;
                                }
                                Ok::<(), String>(())
                            })
                            .await
                            .map_err(|e| format!("write task panicked: {e}"))??;
                        }
                        StoreEndpoint::HttpBinaryCache { base_url, .. } => {
                            let nar_uri: Uri =
                                format!("{}/{dst_rel_url}", base_url.trim_end_matches('/'))
                                    .parse()
                                    .map_err(|e| format!("invalid NAR URI: {e}"))?;
                            http_put_bytes(
                                &http,
                                &nar_uri,
                                "application/octet-stream",
                                blob,
                                req_timeout,
                                "NAR",
                            )
                            .await?;
                        }
                        _ => unreachable!(),
                    }

                    Ok::<(StorePath, u64, String, Hash), String>((
                        sp,
                        blob_len,
                        dst_rel_url,
                        actual_file_hash,
                    ))
            };

            for _ in 0..concurrency {
                let Some(sp) = pending.next() else { break };
                active.push(spawn_transfer(
                    sp.clone(),
                    src_narinfos[&sp].clone(),
                    config.from.clone(),
                    config.to.clone(),
                    Arc::clone(&http),
                ));
            }
            while let Some(res) = active.next().await {
                let (sp, blob_len, dst_rel_url, actual_file_hash) = res?;
                report.bytes_transferred = report.bytes_transferred.saturating_add(blob_len);
                let mut out_ni = src_narinfos[&sp].clone();
                out_ni.url = dst_rel_url;
                out_ni.file_hash = Some(actual_file_hash);
                out_ni.file_size = Some(blob_len);
                let mut extra_sigs = Vec::new();
                if let Some(sk) = &dst_secret_key {
                    extra_sigs.push(sk.sign_fingerprint(&out_ni.fingerprint()));
                }
                narinfo_texts.insert(sp, out_ni.to_narinfo_string(&extra_sigs));
                if let Some(next_sp) = pending.next() {
                    active.push(spawn_transfer(
                        next_sp.clone(),
                        src_narinfos[&next_sp].clone(),
                        config.from.clone(),
                        config.to.clone(),
                        Arc::clone(&http),
                    ));
                }
            }
        }

        // Publish `.narinfo` records in topological order.
        match &config.to {
            StoreEndpoint::FileBinaryCache { dir, .. } => {
                for sp in &missing {
                    if let Some(text) = narinfo_texts.get(sp) {
                        let dst_ni = dir.join(format!("{}.narinfo", sp.hash_part()));
                        atomic_write_file(&dst_ni, text.as_bytes())?;
                    }
                }
            }
            StoreEndpoint::HttpBinaryCache { base_url, .. } => {
                let deps_of: FxHashMap<StorePath, Vec<StorePath>> = missing
                    .iter()
                    .map(|sp| {
                        (
                            sp.clone(),
                            src_narinfos[sp].references.iter().cloned().collect(),
                        )
                    })
                    .collect();
                publish_narinfos_in_topo_waves(
                    &http,
                    base_url.trim_end_matches('/'),
                    &ordered,
                    &mut narinfo_texts,
                    &deps_of,
                    concurrency,
                    req_timeout,
                )
                .await?;
            }
            _ => unreachable!(),
        }

        report.copied_paths = missing;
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
    let (src_layout, ordered, infos) =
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
            let src_path = src_layout.physical_path(sp);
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
    let dst_layout = config
        .to
        .local_layout()
        .ok_or("expected local destination store")?;

    let closure_vec: Vec<StorePath> = if config.recursive {
        client
            .query_closure(&config.store_dir, roots)?
            .into_iter()
            .collect()
    } else {
        roots.to_vec()
    };
    let infos = client.query_path_infos(&config.store_dir, &closure_vec)?;
    for root in roots {
        if !infos.contains_key(root) {
            return Err(format!("path '{root}' is not valid on the remote store"));
        }
    }

    let ordered = topo_sort_paths(&infos);
    let _gc_lock = dst_layout.lock_shared().map_err(|e| e.to_string())?;
    fs::create_dir_all(&dst_layout.physical_store_dir).map_err(|e| {
        format!(
            "creating destination store '{}': {e}",
            dst_layout.physical_store_dir.display()
        )
    })?;
    let existing = query_local_existing(&dst_layout, &ordered)?;

    let mut report = CopyReport::default();
    let mut newly_copied: Vec<ValidPathInfo> = Vec::new();

    for sp in ordered {
        if existing.contains(&sp) {
            report.skipped_paths.push(sp);
            continue;
        }
        let mut info = infos[&sp].clone();
        let dest = dst_layout.physical_path(&sp);

        if fs::symlink_metadata(&dest).is_ok() {
            // Destination already exists on disk (unregistered): verify its NAR hash before registering!
            let (actual_hash, actual_size) = verify_on_disk_nar(
                &dest,
                Some(info.nar_hash),
                (info.nar_size > 0).then_some(info.nar_size),
            )?;
            info.nar_hash = actual_hash;
            info.nar_size = actual_size;
        } else {
            // Stream directly from the serve socket/pipe onto disk via `nar::decode_one`
            // in O(1) memory (eliminating 2x full-NAR RAM buffering!).
            let stage = tempfile::Builder::new()
                .prefix(".nix-rs-serve-")
                .tempdir_in(&dst_layout.physical_store_dir)
                .map_err(|e| format!("creating staging dir: {e}"))?;
            let staged_root = stage.path().join("root");

            let (actual_hash, actual_size) =
                match client.dump_store_path_into_dir(&sp, &staged_root) {
                    Ok(v) => v,
                    Err(e) => {
                        let _ = remove_path_force(&staged_root);
                        return Err(e);
                    }
                };

            if info.nar_size > 0 && info.nar_size != actual_size {
                let _ = remove_path_force(&staged_root);
                return Err(format!(
                    "Remote NAR size mismatch for '{sp}': expected {}, got {actual_size}",
                    info.nar_size
                ));
            }
            if info.nar_hash.algorithm() == "sha256"
                && info.nar_hash.as_bytes().iter().any(|&b| b != 0)
                && info.nar_hash != actual_hash
            {
                let _ = remove_path_force(&staged_root);
                return Err(format!("Remote NAR hash mismatch for '{sp}'"));
            }
            info.nar_hash = actual_hash;
            info.nar_size = actual_size;

            match publish_noclobber(&staged_root, &dest) {
                Ok(true) => {}
                Ok(false) => {
                    // Concurrent writer published `dest`: verify existing contents before registering!
                    let _ = remove_path_force(&staged_root);
                    verify_on_disk_nar(&dest, Some(actual_hash), Some(actual_size))?;
                }
                Err(e) => {
                    let _ = remove_path_force(&staged_root);
                    return Err(format!("publishing '{}': {e}", dest.display()));
                }
            }
            report.bytes_transferred = report.bytes_transferred.saturating_add(actual_size);
        }

        report.copied_paths.push(sp);
        newly_copied.push(info);
    }

    if !newly_copied.is_empty() {
        let mut writer = dst_layout.open_writer().map_err(|e| e.to_string())?;
        writer
            .register_valid_paths(&newly_copied)
            .map_err(|e| e.to_string())?;
    }

    Ok(report)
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

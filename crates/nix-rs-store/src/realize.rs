//! Realize required store paths via local store fast-path and concurrent
//! binary cache substitution (`narinfo` closure lookup + streaming NAR unpack),
//! with `gc.lock` coordination and automatic SQLite registration.

use crate::layout::StoreLayout;
use crate::util::verify_on_disk_nar;
use crate::{
    topo_sort_paths, Deduplication, NarInfo, NarInfoClient, NarInfoConfig, NarInfoHit, TrustedKey,
    ValidPathInfo, NIXOS_CACHE_KEY,
};
use futures_util::{stream::FuturesUnordered, StreamExt};
use nix_rs_core::{StorePath, DEFAULT_STORE_DIR};
use rustc_hash::FxHashMap;
use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

/// Configuration for realizing a set of store paths from local storage and/or
/// configured HTTP(S) binary caches.
#[derive(Clone, Debug)]
pub struct RealizeConfig {
    /// Primary store directory checked read-only first (typically `/nix/store`).
    pub host_store_dir: PathBuf,
    /// Writable local store directory where newly substituted paths are unpacked.
    pub writable_store_dir: PathBuf,
    /// Optional state directory (`<state_dir>/db/db.sqlite` and `<state_dir>/gc.lock`).
    /// When set, `realize_paths` acquires a shared `gc.lock` and registers
    /// newly substituted paths into SQLite automatically.
    pub state_dir: Option<PathBuf>,
    /// Logical Nix store prefix (typically `/nix/store`).
    pub store_dir: String,
    /// When `true`, skip all network substituter queries.
    pub offline: bool,
    /// Optional binary cache configuration (defaults to `nix.conf` + `cache.nixos.org`).
    pub substituter_config: Option<NarInfoConfig>,
    /// File deduplication policy when unpacking NARs.
    pub deduplication: Deduplication,
}

impl RealizeConfig {
    pub fn local_only(
        host_store_dir: impl Into<PathBuf>,
        writable_store_dir: impl Into<PathBuf>,
    ) -> Self {
        Self {
            host_store_dir: host_store_dir.into(),
            writable_store_dir: writable_store_dir.into(),
            state_dir: None,
            store_dir: DEFAULT_STORE_DIR.to_owned(),
            offline: true,
            substituter_config: None,
            deduplication: Deduplication::default(),
        }
    }
}

/// Outcome of realizing a requested set of store paths.
#[derive(Clone, Debug, Default)]
pub struct RealizeReport {
    /// Requested paths already present in the host or writable local store.
    pub already_present: BTreeSet<StorePath>,
    /// Paths newly downloaded and unpacked from binary caches (including transitive refs).
    pub substituted: BTreeSet<StorePath>,
    /// Requested paths that could not be found locally or substituted.
    pub missing: BTreeSet<StorePath>,
    /// Substituter errors encountered while querying or unpacking paths.
    pub errors: BTreeMap<StorePath, String>,
    /// Physical filesystem location of every realized store path.
    pub physical_paths: BTreeMap<StorePath, PathBuf>,
    /// Verified `NarInfo` metadata for every store path resolved via binary
    /// caches (including transitive runtime references).
    pub narinfos: BTreeMap<StorePath, NarInfo>,
}

/// Parse `substituters`, `extra-substituters`, `trusted-public-keys`, and
/// `extra-trusted-public-keys` from Nix configuration files and `NIX_CONFIG`.
pub fn narinfo_config_from_nix_conf() -> NarInfoConfig {
    let mut texts = Vec::new();
    let conf_dir = env::var_os("NIX_CONF_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/etc/nix"));
    let user_conf = env::var_os("XDG_CONFIG_HOME")
        .map(PathBuf::from)
        .or_else(|| env::var_os("HOME").map(|h| PathBuf::from(h).join(".config")))
        .map(|d| d.join("nix/nix.conf"));
    for p in [conf_dir.join("nix.conf"), conf_dir.join("nix.custom.conf")]
        .into_iter()
        .chain(user_conf)
    {
        match fs::read_to_string(&p) {
            Ok(s) => texts.push(s),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => (),
            Err(e) => {
                eprintln!(
                    "warning: disabling substitution, cannot read '{}': {e}",
                    p.display()
                );
                return NarInfoConfig {
                    substituters: Vec::new(),
                    ..Default::default()
                };
            }
        }
    }
    if let Ok(extra) = env::var("NIX_CONFIG") {
        texts.push(extra);
    }
    parse_nix_conf_substituters(&texts)
}

const DEFAULT_SUBSTITUTER_PRIORITY: i64 = 40;

#[derive(Clone, Debug)]
struct ParsedSubstituter {
    base_url: String,
    priority: i64,
}

fn parse_http_substituter(raw: &str) -> Option<ParsedSubstituter> {
    if raw.contains('#') {
        return None;
    }
    let (base_part, query_opt) = match raw.split_once('?') {
        Some((b, q)) => (b, Some(q)),
        None => (raw, None),
    };
    if !(base_part.starts_with("http://") || base_part.starts_with("https://")) {
        return None;
    }
    if base_part.contains('@') {
        return None;
    }
    let base_url = base_part.trim_end_matches('/').to_owned();
    let uri: hyper::Uri = base_url.parse().ok()?;
    uri.host()?;

    let mut priority = DEFAULT_SUBSTITUTER_PRIORITY;
    if let Some(query) = query_opt {
        for pair in query.split('&') {
            if pair.is_empty() {
                continue;
            }
            if let Some((k, v)) = pair.split_once('=') {
                if k == "priority" {
                    if let Ok(p) = v.parse::<i64>() {
                        priority = p;
                    }
                }
            }
        }
    }

    Some(ParsedSubstituter { base_url, priority })
}

fn push_substituter(list: &mut Vec<ParsedSubstituter>, entry: ParsedSubstituter) {
    if let Some(existing) = list.iter_mut().find(|e| e.base_url == entry.base_url) {
        existing.priority = entry.priority;
    } else {
        list.push(entry);
    }
}

/// Pure parser helper for Nix substituter configuration lines.
///
/// Honors explicit empty overrides (`substituters =`, `trusted-public-keys =`)
/// and supports `?priority=N` query parameters on HTTP(S) substituter URLs,
/// stripping query parameters from the returned base URLs and sorting stably
/// by ascending priority (default 40).
pub fn parse_nix_conf_substituters(configs: &[String]) -> NarInfoConfig {
    let mut substituters = vec![ParsedSubstituter {
        base_url: "https://cache.nixos.org".to_owned(),
        priority: DEFAULT_SUBSTITUTER_PRIORITY,
    }];
    let mut trusted_keys = vec![TrustedKey::parse(NIXOS_CACHE_KEY)
        .unwrap_or_else(|_| unreachable!("invalid built-in cache key"))];

    for text in configs {
        for raw in text.lines() {
            let line = raw.split('#').next().unwrap_or("").trim();
            if line.is_empty() {
                continue;
            }
            let Some((key, val)) = line.split_once('=') else {
                continue;
            };
            let key = key.trim();
            let tokens: Vec<&str> = val.split_ascii_whitespace().collect();
            match key {
                "substituters" => {
                    substituters.clear();
                    for tok in tokens {
                        if let Some(parsed) = parse_http_substituter(tok) {
                            push_substituter(&mut substituters, parsed);
                        }
                    }
                }
                "extra-substituters" => {
                    for tok in tokens {
                        if let Some(parsed) = parse_http_substituter(tok) {
                            push_substituter(&mut substituters, parsed);
                        }
                    }
                }
                "trusted-public-keys" => {
                    trusted_keys.clear();
                    for tok in tokens {
                        if let Ok(k) = TrustedKey::parse(tok) {
                            trusted_keys.push(k);
                        }
                    }
                }
                "extra-trusted-public-keys" => {
                    for tok in tokens {
                        if let Ok(k) = TrustedKey::parse(tok) {
                            trusted_keys.push(k);
                        }
                    }
                }
                _ => {}
            }
        }
    }

    // Rust's `sort_by_key` is stable, preserving config order for equal priorities.
    substituters.sort_by_key(|s| s.priority);

    NarInfoConfig {
        substituters: substituters.into_iter().map(|s| s.base_url).collect(),
        trusted_keys,
        ..NarInfoConfig::default()
    }
}

fn find_local(config: &RealizeConfig, path: &StorePath) -> Option<PathBuf> {
    let host = config.host_store_dir.join(path.base_name());
    if fs::symlink_metadata(&host).is_ok() {
        return Some(host);
    }
    if config.writable_store_dir != config.host_store_dir {
        let local = config.writable_store_dir.join(path.base_name());
        if fs::symlink_metadata(&local).is_ok() {
            return Some(local);
        }
    }
    None
}

/// Realize `paths` synchronously. When all paths already exist locally, this
/// returns immediately without starting a Tokio runtime or touching the network.
pub fn realize_paths(
    config: &RealizeConfig,
    paths: &[StorePath],
) -> Result<RealizeReport, String> {
    let mut report = RealizeReport::default();
    let mut to_fetch = Vec::new();
    let mut seen = BTreeSet::new();

    for sp in paths {
        if !seen.insert(sp.clone()) {
            continue;
        }
        if let Some(phys) = find_local(config, sp) {
            report.already_present.insert(sp.clone());
            report.physical_paths.insert(sp.clone(), phys);
        } else {
            to_fetch.push(sp.clone());
        }
    }

    if to_fetch.is_empty() {
        return Ok(report);
    }
    if config.offline
        || config
            .substituter_config
            .as_ref()
            .is_none_or(|c| c.substituters.is_empty())
    {
        for sp in to_fetch {
            report.missing.insert(sp);
        }
        return Ok(report);
    }

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| format!("starting async runtime for substitution: {e}"))?;
    rt.block_on(substitute_missing_async(config, &to_fetch, &mut report))?;
    Ok(report)
}

/// Async entry point for realizing `paths` inside an existing Tokio runtime.
pub async fn realize_paths_async(
    config: &RealizeConfig,
    paths: &[StorePath],
) -> Result<RealizeReport, String> {
    let mut report = RealizeReport::default();
    let mut to_fetch = Vec::new();
    let mut seen = BTreeSet::new();

    for sp in paths {
        if !seen.insert(sp.clone()) {
            continue;
        }
        if let Some(phys) = find_local(config, sp) {
            report.already_present.insert(sp.clone());
            report.physical_paths.insert(sp.clone(), phys);
        } else {
            to_fetch.push(sp.clone());
        }
    }

    if to_fetch.is_empty() {
        return Ok(report);
    }
    if config.offline
        || config
            .substituter_config
            .as_ref()
            .is_none_or(|c| c.substituters.is_empty())
    {
        for sp in to_fetch {
            report.missing.insert(sp);
        }
        return Ok(report);
    }

    substitute_missing_async(config, &to_fetch, &mut report).await?;
    Ok(report)
}

async fn substitute_missing_async(
    config: &RealizeConfig,
    roots: &[StorePath],
    report: &mut RealizeReport,
) -> Result<(), String> {
    let sub_cfg = config
        .substituter_config
        .clone()
        .ok_or("missing substituter config")?;
    if sub_cfg.substituters.is_empty() {
        for sp in roots {
            report.missing.insert(sp.clone());
        }
        return Ok(());
    }
    let concurrency = sub_cfg.concurrency.max(1);
    let client = Arc::new(NarInfoClient::new(sub_cfg)?);

    // Hold a shared `gc.lock` across substitution + DB registration whenever a
    // state directory is configured, preventing concurrent GC from sweeping
    // newly unpacked objects before registration completes.
    let layout = config.state_dir.as_ref().map(|sd| {
        StoreLayout::new(
            config.store_dir.clone(),
            config.writable_store_dir.clone(),
            sd.clone(),
        )
    });
    let _gc_lock = match &layout {
        Some(l) => Some(l.lock_shared().map_err(|e| e.to_string())?),
        None => None,
    };

    let mut hits: FxHashMap<StorePath, NarInfoHit> = FxHashMap::default();
    let mut stream = std::pin::pin!(client.lookup_closure(roots.iter().cloned()));
    while let Some((sp, res)) = stream.next().await {
        match res {
            Ok(Some(hit)) => {
                hits.insert(sp, hit);
            }
            Ok(None) => {
                report.missing.insert(sp);
            }
            Err(err) => {
                report.errors.insert(sp.clone(), err);
                report.missing.insert(sp);
            }
        }
    }

    if hits.is_empty() {
        return Ok(());
    }

    fs::create_dir_all(&config.writable_store_dir).map_err(|e| {
        format!(
            "creating local store directory '{}': {e}",
            config.writable_store_dir.display()
        )
    })?;

    // Separate already-local transitive refs from paths that actually need downloading.
    let mut downloads = Vec::new();
    for (sp, hit) in &hits {
        if let Some(phys) = find_local(config, sp) {
            report.physical_paths.insert(sp.clone(), phys);
            report.narinfos.insert(sp.clone(), (*hit.info).clone());
        } else {
            downloads.push((sp.clone(), hit.clone()));
        }
    }

    let mut pending = downloads.into_iter();
    let mut active = FuturesUnordered::new();
    let target_dir = config.writable_store_dir.clone();
    let dedup = config.deduplication;

    let spawn_one = |sp: StorePath,
                     hit: NarInfoHit,
                     client: Arc<NarInfoClient>,
                     dir: PathBuf| async move {
        let existed_before = fs::symlink_metadata(dir.join(sp.base_name())).is_ok();
        let res = client.download_and_unpack(&hit, &dir, dedup).await;
        match res {
            Ok(phys) => {
                if existed_before {
                    // Verify pre-existing unregistered on-disk object matches the signed NarHash.
                    let check_phys = phys.clone();
                    let expected_hash = hit.info.nar_hash;
                    let expected_size = hit.info.nar_size;
                    let verified = tokio::task::spawn_blocking(move || {
                        verify_on_disk_nar(&check_phys, Some(expected_hash), Some(expected_size))
                    })
                    .await
                    .map_err(|e| format!("verification task panicked: {e}"))
                    .and_then(|r| r);
                    match verified {
                        Ok(_) => (sp, Ok(phys)),
                        Err(e) => (sp, Err(e)),
                    }
                } else {
                    (sp, Ok(phys))
                }
            }
            Err(e) => (sp, Err(e)),
        }
    };

    for _ in 0..concurrency {
        let Some((sp, hit)) = pending.next() else {
            break;
        };
        active.push(spawn_one(sp, hit, Arc::clone(&client), target_dir.clone()));
    }

    while let Some((sp, res)) = active.next().await {
        match res {
            Ok(phys) => {
                report.substituted.insert(sp.clone());
                report.physical_paths.insert(sp.clone(), phys);
                if let Some(hit) = hits.get(&sp) {
                    report.narinfos.insert(sp, (*hit.info).clone());
                }
            }
            Err(err) => {
                report.errors.insert(sp.clone(), err);
                report.missing.insert(sp);
            }
        }
        if let Some((next_sp, next_hit)) = pending.next() {
            active.push(spawn_one(
                next_sp,
                next_hit,
                Arc::clone(&client),
                target_dir.clone(),
            ));
        }
    }

    // Register newly substituted paths in SQLite in topological order when a
    // state directory is configured.
    if let Some(ref layout) = layout {
        if !report.substituted.is_empty() {
            let mut graph: BTreeMap<StorePath, ValidPathInfo> = BTreeMap::new();
            for sp in &report.substituted {
                if let Some(ni) = report.narinfos.get(sp) {
                    let mut signatures = BTreeSet::new();
                    if !ni.signature.is_empty() {
                        signatures.insert(ni.signature.clone());
                    }
                    graph.insert(
                        sp.clone(),
                        ValidPathInfo {
                            path: ni.path.clone(),
                            nar_hash: ni.nar_hash,
                            nar_size: ni.nar_size,
                            registration_time: 0,
                            deriver: ni.deriver.clone(),
                            references: ni.references.clone(),
                            ultimate: false,
                            signatures,
                            ca: ni.ca,
                            provenance: None,
                            has_provenance_field: false,
                        },
                    );
                }
            }
            let ordered = topo_sort_paths(&graph);
            let entries: Vec<ValidPathInfo> =
                ordered.into_iter().filter_map(|sp| graph.remove(&sp)).collect();
            if !entries.is_empty() {
                let mut writer = layout.open_writer().map_err(|e| e.to_string())?;
                writer
                    .register_valid_paths(&entries)
                    .map_err(|e| e.to_string())?;
            }
        }
    }

    // Ensure any requested root whose transitive dependency failed is also marked missing.
    for root in roots {
        if !closure_complete(root, &hits, &report.physical_paths) {
            report.missing.insert(root.clone());
        }
    }

    Ok(())
}

fn closure_complete(
    root: &StorePath,
    hits: &FxHashMap<StorePath, NarInfoHit>,
    physical: &BTreeMap<StorePath, PathBuf>,
) -> bool {
    let mut visited = BTreeSet::new();
    let mut stack = vec![root.clone()];
    while let Some(sp) = stack.pop() {
        if !visited.insert(sp.clone()) {
            continue;
        }
        if !physical.contains_key(&sp) {
            return false;
        }
        if let Some(hit) = hits.get(&sp) {
            for r in &hit.info.references {
                if !visited.contains(r) {
                    stack.push(r.clone());
                }
            }
        }
    }
    true
}

/// Helper to check whether `path` exists inside `store_dir`.
pub fn exists_in_store(store_dir: &Path, path: &StorePath) -> Option<PathBuf> {
    let candidate = store_dir.join(path.base_name());
    fs::symlink_metadata(&candidate).ok().map(|_| candidate)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{LocalStoreReader, StoreConfig};
    use base64::{engine::general_purpose::STANDARD, Engine};
    use nix_rs_core::{make_fixed_output_path, nar, FileIngestionMethod, Hash};
    use ring::signature::{Ed25519KeyPair, KeyPair};
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use tokio::net::TcpListener;

    fn make_signed_cache_entry(
        key_name: &str,
        keypair: &Ed25519KeyPair,
        name: &str,
        src_dir: &Path,
        refs: &[StorePath],
    ) -> (StorePath, String, Vec<u8>) {
        let mut nar_bytes = Vec::new();
        nar::encode(src_dir, &mut nar_bytes).unwrap();
        let nar_hash = Hash::sha256(&nar_bytes);
        let sp = make_fixed_output_path(
            DEFAULT_STORE_DIR,
            name,
            FileIngestionMethod::Recursive,
            &nar_hash,
        )
        .unwrap();
        let compressed = zstd::encode_all(nar_bytes.as_slice(), 1).unwrap();
        let file_hash = Hash::sha256(&compressed);
        let refs_sorted: BTreeSet<&str> = refs.iter().map(StorePath::base_name).collect();
        let refs_joined: Vec<&str> = refs_sorted.into_iter().collect();
        let full_refs: Vec<&str> = refs.iter().map(StorePath::as_str).collect();
        let mut full_refs_sorted = full_refs;
        full_refs_sorted.sort_unstable();
        let fingerprint = format!(
            "1;{};sha256:{};{};{}",
            sp.as_str(),
            nar_hash.to_base32(),
            nar_bytes.len(),
            full_refs_sorted.join(",")
        );
        let sig = keypair.sign(fingerprint.as_bytes());
        let sig_str = format!("{key_name}:{}", STANDARD.encode(sig.as_ref()));
        let nar_url = format!("nar/{}.nar.zst", file_hash.to_base32());
        let mut narinfo = format!(
            "StorePath: {}\nURL: {nar_url}\nCompression: zstd\nFileHash: sha256:{}\nFileSize: {}\nNarHash: sha256:{}\nNarSize: {}\n",
            sp.as_str(),
            file_hash.to_base32(),
            compressed.len(),
            nar_hash.to_base32(),
            nar_bytes.len(),
        );
        if !refs_joined.is_empty() {
            narinfo.push_str(&format!("References: {}\n", refs_joined.join(" ")));
        }
        narinfo.push_str(&format!("Sig: {sig_str}\n"));
        (sp, narinfo, compressed)
    }

    #[test]
    fn parses_nix_conf_substituters_empty_override_and_priorities() {
        let cfg = parse_nix_conf_substituters(&[
            "substituters = https://cache.nixos.org https://custom.example/cache\n\
             extra-substituters = https://extra.example\n\
             extra-trusted-public-keys = cache.nixos.org-1:6NCHdD59X431o0gWypbMrAURkbJ16ZPMQFGspcDShjY=\n"
                .to_owned(),
        ]);
        assert_eq!(
            cfg.substituters,
            vec![
                "https://cache.nixos.org",
                "https://custom.example/cache",
                "https://extra.example"
            ]
        );
        assert!(!cfg.trusted_keys.is_empty());

        // Explicit empty override must clear defaults instead of falling back to cache.nixos.org.
        let empty = parse_nix_conf_substituters(&[
            "substituters =\ntrusted-public-keys =\n".to_owned(),
        ]);
        assert!(empty.substituters.is_empty());
        assert!(empty.trusted_keys.is_empty());

        // `?priority=N` query URLs are accepted, stripped of query strings, and sorted by priority.
        let prio = parse_nix_conf_substituters(&[
            "substituters = https://slow.example?priority=50 https://default.example https://fast.example/nix/?priority=10&trusted=true\n\
             extra-substituters = https://fastest.example?priority=5\n"
                .to_owned(),
        ]);
        assert_eq!(
            prio.substituters,
            vec![
                "https://fastest.example",
                "https://fast.example/nix",
                "https://default.example",
                "https://slow.example",
            ]
        );
    }

    #[test]
    fn realize_local_fast_path_and_mock_http_substitution_with_db_registration() {
        let temp = tempfile::tempdir().unwrap();
        let host_store = temp.path().join("host-store");
        let writable_store = temp.path().join("writable-store");
        let state_dir = temp.path().join("state");
        let fixture_dep = temp.path().join("dep-src");
        let fixture_root = temp.path().join("root-src");
        fs::create_dir_all(&host_store).unwrap();
        fs::create_dir_all(&writable_store).unwrap();
        fs::create_dir_all(fixture_dep.join("bin")).unwrap();
        fs::write(fixture_dep.join("bin/tool"), "#!/bin/sh\necho hi\n").unwrap();
        fs::create_dir_all(&fixture_root).unwrap();
        fs::write(fixture_root.join("setup"), "export TOOL_READY=1\n").unwrap();

        let seed = [7u8; 32];
        let keypair = Ed25519KeyPair::from_seed_unchecked(&seed).unwrap();
        let pub_key = format!(
            "test-cache-1:{}",
            STANDARD.encode(keypair.public_key().as_ref())
        );

        let (dep_sp, dep_info, dep_nar) =
            make_signed_cache_entry("test-cache-1", &keypair, "dep-tool", &fixture_dep, &[]);
        let (root_sp, root_info, root_nar) = make_signed_cache_entry(
            "test-cache-1",
            &keypair,
            "root-env",
            &fixture_root,
            std::slice::from_ref(&dep_sp),
        );

        let mut routes: FxHashMap<String, Vec<u8>> = FxHashMap::default();
        routes.insert(
            format!("/{}.narinfo", dep_sp.hash_part()),
            dep_info.into_bytes(),
        );
        routes.insert(
            format!("/{}.narinfo", root_sp.hash_part()),
            root_info.into_bytes(),
        );
        for (info_str, nar_body) in [
            (
                std::str::from_utf8(routes.get(&format!("/{}.narinfo", dep_sp.hash_part())).unwrap())
                    .unwrap()
                    .to_owned(),
                dep_nar,
            ),
            (
                std::str::from_utf8(
                    routes
                        .get(&format!("/{}.narinfo", root_sp.hash_part()))
                        .unwrap(),
                )
                .unwrap()
                .to_owned(),
                root_nar,
            ),
        ] {
            let url = info_str
                .lines()
                .find_map(|l| l.strip_prefix("URL: "))
                .unwrap();
            routes.insert(format!("/{url}"), nar_body);
        }

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();

        rt.block_on(async {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let base = format!("http://{}", listener.local_addr().unwrap());
            let routes = Arc::new(routes);
            let server_routes = Arc::clone(&routes);
            tokio::spawn(async move {
                while let Ok((stream, _)) = listener.accept().await {
                    let routes = Arc::clone(&server_routes);
                    tokio::spawn(async move {
                        let mut reader = BufReader::new(stream);
                        let mut req_line = String::new();
                        if reader.read_line(&mut req_line).await.unwrap_or(0) == 0 {
                            return;
                        }
                        let path = req_line
                            .split_whitespace()
                            .nth(1)
                            .unwrap_or("")
                            .to_owned();
                        loop {
                            let mut hdr = String::new();
                            if reader.read_line(&mut hdr).await.unwrap_or(0) == 0 || hdr == "\r\n" {
                                break;
                            }
                        }
                        let mut stream = reader.into_inner();
                        if let Some(body) = routes.get(&path) {
                            let resp = format!(
                                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                body.len()
                            );
                            let _ = stream.write_all(resp.as_bytes()).await;
                            let _ = stream.write_all(body).await;
                        } else {
                            let _ = stream
                                .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                                .await;
                        }
                    });
                }
            });

            let cfg = RealizeConfig {
                host_store_dir: host_store.clone(),
                writable_store_dir: writable_store.clone(),
                state_dir: Some(state_dir.clone()),
                store_dir: DEFAULT_STORE_DIR.to_owned(),
                offline: false,
                substituter_config: Some(NarInfoConfig {
                    substituters: vec![base],
                    trusted_keys: vec![TrustedKey::parse(&pub_key).unwrap()],
                    ..Default::default()
                }),
                deduplication: Deduplication::None,
            };

            // Cold run: fetches root_sp AND transitive dep_sp via HTTP cache and registers in SQLite!
            let report = realize_paths_async(&cfg, std::slice::from_ref(&root_sp))
                .await
                .unwrap();
            assert!(report.missing.is_empty(), "errors: {:?}", report.errors);
            assert!(report.substituted.contains(&root_sp));
            assert!(report.substituted.contains(&dep_sp));
            assert!(report.narinfos[&root_sp].references.contains(&dep_sp));
            assert_eq!(report.narinfos[&dep_sp].path, dep_sp);
            assert_eq!(
                fs::read_to_string(report.physical_paths[&root_sp].join("setup")).unwrap(),
                "export TOOL_READY=1\n"
            );
            assert_eq!(
                fs::read_to_string(report.physical_paths[&dep_sp].join("bin/tool")).unwrap(),
                "#!/bin/sh\necho hi\n"
            );

            // Verify both substituted paths were registered in SQLite with references!
            let reader = LocalStoreReader::open(StoreConfig::new(
                DEFAULT_STORE_DIR,
                state_dir.join("db/db.sqlite"),
            ))
            .unwrap();
            let root_db = reader.query_path_info(&root_sp).unwrap().unwrap();
            assert!(root_db.references.contains(&dep_sp));
            assert!(!root_db.signatures.is_empty());
            assert!(reader.is_valid_path(&dep_sp).unwrap());

            // Warm run: offline fast path hits writable_store immediately!
            let offline_cfg = RealizeConfig::local_only(&host_store, &writable_store);
            let warm = realize_paths_async(&offline_cfg, std::slice::from_ref(&root_sp))
                .await
                .unwrap();
            assert!(warm.already_present.contains(&root_sp));
            assert!(warm.substituted.is_empty());
            assert!(warm.missing.is_empty());
        });
    }
}

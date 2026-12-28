//! Realize required store paths via local store fast-path and concurrent
//! binary cache substitution (`narinfo` closure lookup + streaming NAR unpack).

use crate::{Deduplication, NarInfo, NarInfoClient, NarInfoConfig, NarInfoHit, TrustedKey, NIXOS_CACHE_KEY};
use futures_util::{stream::FuturesUnordered, StreamExt};
use nix_rs_core::{StorePath, DEFAULT_STORE_DIR};
use std::collections::{BTreeMap, BTreeSet, HashMap};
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
    pub fn local_only(host_store_dir: impl Into<PathBuf>, writable_store_dir: impl Into<PathBuf>) -> Self {
        Self {
            host_store_dir: host_store_dir.into(),
            writable_store_dir: writable_store_dir.into(),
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
    for name in ["nix.conf", "nix.custom.conf"] {
        if let Ok(s) = fs::read_to_string(conf_dir.join(name)) {
            texts.push(s);
        }
    }
    let user_conf = env::var_os("XDG_CONFIG_HOME")
        .map(PathBuf::from)
        .or_else(|| env::var_os("HOME").map(|h| PathBuf::from(h).join(".config")))
        .map(|d| d.join("nix/nix.conf"));
    if let Some(p) = user_conf {
        if let Ok(s) = fs::read_to_string(p) {
            texts.push(s);
        }
    }
    if let Ok(extra) = env::var("NIX_CONFIG") {
        texts.push(extra);
    }
    parse_nix_conf_substituters(&texts)
}

/// Pure parser helper for Nix substituter configuration lines.
pub fn parse_nix_conf_substituters(configs: &[String]) -> NarInfoConfig {
    let mut substituters = vec!["https://cache.nixos.org".to_owned()];
    let mut trusted_keys = vec![TrustedKey::parse(NIXOS_CACHE_KEY).unwrap()];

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
                        if is_http_substituter(tok) && !substituters.iter().any(|s| s == tok) {
                            substituters.push(tok.to_owned());
                        }
                    }
                }
                "extra-substituters" => {
                    for tok in tokens {
                        if is_http_substituter(tok) && !substituters.iter().any(|s| s == tok) {
                            substituters.push(tok.to_owned());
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

    let mut cfg = NarInfoConfig::default();
    if !substituters.is_empty() {
        cfg.substituters = substituters;
    }
    if !trusted_keys.is_empty() {
        cfg.trusted_keys = trusted_keys;
    }
    cfg
}

fn is_http_substituter(url: &str) -> bool {
    (url.starts_with("http://") || url.starts_with("https://"))
        && !url.contains('@')
        && !url.contains('?')
        && !url.contains('#')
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
    if config.offline || config.substituter_config.is_none() {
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
    if config.offline || config.substituter_config.is_none() {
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
    let sub_cfg = config.substituter_config.clone().unwrap();
    let concurrency = sub_cfg.concurrency.max(1);
    let client = Arc::new(NarInfoClient::new(sub_cfg)?);

    let mut hits: HashMap<StorePath, NarInfoHit> = HashMap::new();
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
    drop(stream);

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
        let res = client.download_and_unpack(&hit, &dir, dedup).await;
        (sp, res)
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
    hits: &HashMap<StorePath, NarInfoHit>,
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
    fn parses_nix_conf_substituters_and_keys() {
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
    }

    #[test]
    fn realize_local_fast_path_and_mock_http_substitution() {
        let temp = tempfile::tempdir().unwrap();
        let host_store = temp.path().join("host-store");
        let writable_store = temp.path().join("writable-store");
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

        let mut routes: HashMap<String, Vec<u8>> = HashMap::new();
        routes.insert(format!("/{}.narinfo", dep_sp.hash_part()), dep_info.into_bytes());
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
                store_dir: DEFAULT_STORE_DIR.to_owned(),
                offline: false,
                substituter_config: Some(NarInfoConfig {
                    substituters: vec![base],
                    trusted_keys: vec![TrustedKey::parse(&pub_key).unwrap()],
                    ..Default::default()
                }),
                deduplication: Deduplication::None,
            };

            // Cold run: fetches root_sp AND transitive dep_sp via HTTP cache!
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

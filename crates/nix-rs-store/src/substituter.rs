//! Asynchronous Nix binary cache queries. Run on a Tokio runtime with
//! networking and timers enabled. Reuse one client across closures.

use rustc_hash::{FxHashMap, FxHashSet};

use crate::{unpack_nar, Deduplication, NarInfo, TrustedKey, NIXOS_CACHE_KEY};
use futures_util::{
    stream::{self, FuturesUnordered},
    Stream, StreamExt,
};
use http_body_util::{BodyExt, Empty, Limited};
use hyper::{body::Bytes, StatusCode, Uri};
use hyper_rustls::{HttpsConnector, HttpsConnectorBuilder};
use hyper_util::{
    client::legacy::{connect::HttpConnector, Client},
    rt::{TokioExecutor, TokioTimer},
};
use lru::LruCache;
use nix_rs_core::StorePath;
use std::{
    borrow::Borrow,
    collections::VecDeque,
    hash::{Hash, Hasher},
    io::{self, Read},
    num::NonZeroUsize,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::{
    sync::{mpsc, watch, Semaphore},
    time::{timeout, Instant},
};

use crate::limits::MAX_NARINFO_BYTES;

#[derive(Clone, Debug)]
pub struct NarInfoConfig {
    /// HTTP(S) base URLs in priority order, optionally with a path prefix.
    pub substituters: Vec<String>,
    /// Trusted for all configured substituters.
    pub trusted_keys: Vec<TrustedKey>,
    /// Verify Ed25519 `.narinfo` signatures against `trusted_keys` (default `true`).
    pub check_sigs: bool,
    pub connect_timeout: Duration,
    /// End-to-end deadline per substituter, including DNS, TLS and response body.
    pub request_timeout: Duration,
    /// Maximum simultaneous requests across all queries on this client.
    pub concurrency: usize,
    /// Total entries across all substituters. Zero disables caching.
    pub cache_capacity: usize,
    pub positive_ttl: Duration,
    pub negative_ttl: Duration,
}

impl Default for NarInfoConfig {
    fn default() -> Self {
        Self {
            substituters: vec!["https://cache.nixos.org".into()],
            trusted_keys: vec![TrustedKey::parse(NIXOS_CACHE_KEY)
                .unwrap_or_else(|_| unreachable!("invalid built-in cache key"))],
            check_sigs: true,
            connect_timeout: Duration::from_secs(5),
            request_timeout: Duration::from_secs(15),
            concurrency: 32,
            cache_capacity: 16_384,
            positive_ttl: Duration::from_secs(3600),
            negative_ttl: Duration::from_secs(60),
        }
    }
}

#[derive(Clone, Debug)]
pub struct NarInfoHit {
    /// Base URL of the cache that supplied this record.
    pub substituter: String,
    pub info: Arc<NarInfo>,
}

/// None means every substituter explicitly reported a miss. An error
/// means at least one query failed and no verified record was found.
pub type LookupResult = Result<Option<NarInfoHit>, String>;

struct Entry {
    inserted: Instant,
    info: Option<Arc<NarInfo>>,
}

/// Zero-allocation composite lookup trait so `LruCache::get` and `FxHashMap::get`
/// can probe `(substituter_index, path.as_str())` without cloning `StorePath`.
trait CacheKeyRef {
    fn key_parts(&self) -> (usize, &str);
}

impl PartialEq for dyn CacheKeyRef + '_ {
    fn eq(&self, other: &Self) -> bool {
        self.key_parts() == other.key_parts()
    }
}

impl Eq for dyn CacheKeyRef + '_ {}

impl Hash for dyn CacheKeyRef + '_ {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.key_parts().hash(state);
    }
}

#[derive(Clone, Eq, PartialEq, Hash)]
struct CacheKey(usize, StorePath);

impl CacheKeyRef for CacheKey {
    #[inline]
    fn key_parts(&self) -> (usize, &str) {
        (self.0, self.1.as_str())
    }
}

struct CacheKeyLookup<'a>(usize, &'a str);

impl CacheKeyRef for CacheKeyLookup<'_> {
    #[inline]
    fn key_parts(&self) -> (usize, &str) {
        (self.0, self.1)
    }
}

impl<'a> Borrow<dyn CacheKeyRef + 'a> for CacheKey {
    #[inline]
    fn borrow(&self) -> &(dyn CacheKeyRef + 'a) {
        self
    }
}

type InflightResult = Result<Option<Arc<NarInfo>>, String>;
type InflightMap = FxHashMap<CacheKey, watch::Receiver<Option<InflightResult>>>;

/// Cancellation-safe singleflight guard: removes the key from `inflight` if the
/// leader task completes or is dropped/cancelled mid-flight.
#[must_use]
struct InflightGuard<'a> {
    inflight: &'a Mutex<InflightMap>,
    key: Option<CacheKey>,
}

impl Drop for InflightGuard<'_> {
    fn drop(&mut self) {
        if let Some(key) = self.key.take() {
            self.inflight
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(&key);
        }
    }
}

pub struct NarInfoClient {
    config: NarInfoConfig,
    http: Client<HttpsConnector<HttpConnector>, Empty<Bytes>>,
    permits: Semaphore,
    cache: Mutex<LruCache<CacheKey, Entry, std::hash::BuildHasherDefault<rustc_hash::FxHasher>>>,
    inflight: Mutex<InflightMap>,
}

impl NarInfoClient {
    pub fn new(mut config: NarInfoConfig) -> Result<Self, String> {
        if config.substituters.is_empty() || (config.check_sigs && config.trusted_keys.is_empty()) {
            return Err("at least one substituter and trusted key are required".into());
        }
        if !(1..=crate::limits::INFLIGHT).contains(&config.concurrency) {
            return Err("invalid narinfo concurrency".into());
        }
        for base in &mut config.substituters {
            let uri = base.parse::<Uri>().map_err(|e| e.to_string())?;
            if !matches!(uri.scheme_str(), Some("http" | "https"))
                || uri.host().is_none()
                || uri.authority().is_some_and(|a| a.as_str().contains('@'))
                || uri.query().is_some()
                || base.contains('#')
            {
                return Err(
                    "expected HTTP(S) cache URL without credentials, query or fragment".into(),
                );
            }
            base.truncate(base.trim_end_matches('/').len());
        }
        let mut tcp = HttpConnector::new();
        tcp.enforce_http(false);
        tcp.set_connect_timeout(Some(config.connect_timeout));
        // Reuse the Ed25519 backend for TLS. The ring provider lacks
        // post-quantum key exchange but avoids a second native crypto build.
        #[allow(deprecated)]
        let provider = rustls::crypto::ring::default_provider();
        let https = HttpsConnectorBuilder::new()
            .with_provider_and_webpki_roots(provider)
            .map_err(|e| e.to_string())?
            .https_or_http()
            .enable_http1()
            .enable_http2()
            .wrap_connector(tcp);
        let http = Client::builder(TokioExecutor::new())
            .pool_timer(TokioTimer::new())
            .build(https);
        Ok(Self {
            http,
            permits: Semaphore::new(config.concurrency),
            cache: Mutex::new(LruCache::with_hasher(
                NonZeroUsize::new(config.cache_capacity.clamp(1, crate::limits::CACHE_ENTRIES))
                    .ok_or("invalid cache capacity")?,
                Default::default(),
            )),
            inflight: Mutex::new(FxHashMap::default()),
            config,
        })
    }

    /// Try each substituter in order. Never turn a failed request, parse
    /// error or failed signature into a cached negative answer.
    pub async fn lookup(&self, path: &StorePath) -> LookupResult {
        let mut errors = Vec::new();
        for (index, base) in self.config.substituters.iter().enumerate() {
            match self.query(index, path).await {
                Ok(Some(info)) => {
                    return Ok(Some(NarInfoHit {
                        substituter: base.clone(),
                        info,
                    }))
                }
                Ok(None) => (),
                Err(err) => errors.push(format!("{base}: {err}")),
            }
        }
        if errors.is_empty() {
            Ok(None)
        } else {
            Err(errors.join(", "))
        }
    }

    fn ttl(&self, hit: bool) -> Duration {
        if hit {
            self.config.positive_ttl
        } else {
            self.config.negative_ttl
        }
    }

    fn lookup_cached(&self, index: usize, path: &StorePath) -> Option<Option<Arc<NarInfo>>> {
        let lookup = CacheKeyLookup(index, path.as_str());
        let lookup_ref: &dyn CacheKeyRef = &lookup;
        let mut cache = self.cache.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(entry) = cache.get(lookup_ref) {
            if entry.inserted.elapsed() < self.ttl(entry.info.is_some()) {
                return Some(entry.info.clone());
            }
            cache.pop(lookup_ref);
        }
        None
    }

    async fn query(&self, index: usize, path: &StorePath) -> InflightResult {
        loop {
            if let Some(cached) = self.lookup_cached(index, path) {
                return Ok(cached);
            }

            // Singleflight coalescing: join an identical in-flight query if one
            // is already active, or become the leader for `(index, path)`.
            enum Role {
                Leader(watch::Sender<Option<InflightResult>>, CacheKey),
                Follower(watch::Receiver<Option<InflightResult>>),
            }

            let role = {
                let lookup = CacheKeyLookup(index, path.as_str());
                let lookup_ref: &dyn CacheKeyRef = &lookup;
                let mut inflight = self.inflight.lock().unwrap_or_else(|e| e.into_inner());
                // Double-check cache under lock ordering to avoid races after leader finish.
                if let Some(cached) = self.lookup_cached(index, path) {
                    return Ok(cached);
                }
                if let Some(rx) = inflight.get(lookup_ref) {
                    Role::Follower(rx.clone())
                } else {
                    if inflight.len() >= crate::limits::INFLIGHT {
                        return Err("too many in-flight narinfo requests".into());
                    }
                    let (tx, rx) = watch::channel(None);
                    let key = CacheKey(index, path.clone());
                    inflight.insert(key.clone(), rx);
                    Role::Leader(tx, key)
                }
            };

            match role {
                Role::Follower(mut rx) => {
                    if rx.wait_for(|v| v.is_some()).await.is_ok() {
                        if let Some(res) = rx.borrow().clone() {
                            return res;
                        }
                    }
                    // Leader was cancelled/dropped before delivering a result; retry.
                    continue;
                }
                Role::Leader(tx, key) => {
                    let _guard = InflightGuard {
                        inflight: &self.inflight,
                        key: Some(key.clone()),
                    };
                    let base = &self.config.substituters[index];
                    let res = match format!("{base}/{}.narinfo", path.hash_part()).parse::<Uri>() {
                        Err(e) => Err(e.to_string()),
                        Ok(uri) => {
                            let _permit = self
                                .permits
                                .acquire()
                                .await
                                .map_err(|_| "substituter closed")?;
                            match timeout(self.config.request_timeout, self.fetch(uri, path)).await
                            {
                                Ok(inner) => inner,
                                Err(_) => Err("narinfo request timed out".into()),
                            }
                        }
                    };
                    if let Ok(ref info) = res {
                        if self.config.cache_capacity != 0 && !self.ttl(info.is_some()).is_zero() {
                            self.cache.lock().unwrap_or_else(|e| e.into_inner()).put(
                                key,
                                Entry {
                                    inserted: Instant::now(),
                                    info: info.clone(),
                                },
                            );
                        }
                    }
                    let _ = tx.send(Some(res.clone()));
                    return res;
                }
            }
        }
    }

    async fn fetch(&self, uri: Uri, path: &StorePath) -> Result<Option<Arc<NarInfo>>, String> {
        let response = self.http.get(uri).await.map_err(|e| e.to_string())?;
        match response.status() {
            StatusCode::NOT_FOUND | StatusCode::GONE => return Ok(None),
            StatusCode::OK => (),
            status => return Err(format!("HTTP {status}")),
        }
        let bytes = Limited::new(response.into_body(), MAX_NARINFO_BYTES)
            .collect()
            .await
            .map_err(|e| e.to_string())?
            .to_bytes();
        let text = std::str::from_utf8(&bytes).map_err(|e| e.to_string())?;
        let parsed = if self.config.check_sigs {
            NarInfo::parse_and_verify(text, path, &self.config.trusted_keys)
        } else {
            NarInfo::parse_unverified(text, path)
        };
        parsed.map(|info| Some(Arc::new(info)))
    }

    /// Download a verified NAR from `hit.substituter` and stream it directly
    /// into `unpack_nar` inside `target_store_dir`, verifying transport and
    /// signed NAR hashes on the fly without intermediate temp files.
    ///
    /// Enforces same-origin URL validation against `hit.substituter` to prevent
    /// SSRF via unsigned `NarInfo.url`, and uses an async bounded Tokio channel
    /// so slow unpackers never block or starve `current_thread` Tokio runtimes.
    pub async fn download_and_unpack(
        &self,
        hit: &NarInfoHit,
        target_store_dir: &Path,
        dedup: Deduplication,
    ) -> Result<PathBuf, String> {
        self.download_and_unpack_with(hit, target_store_dir, dedup, |reader, info, dir, dedup| {
            unpack_nar(reader, info, dir, dedup)
        })
        .await
    }

    pub(crate) async fn download_and_unpack_with<F>(
        &self,
        hit: &NarInfoHit,
        target_store_dir: &Path,
        dedup: Deduplication,
        unpack_fn: F,
    ) -> Result<PathBuf, String>
    where
        F: FnOnce(Box<dyn Read + Send>, &NarInfo, &Path, Deduplication) -> io::Result<PathBuf>
            + Send
            + 'static,
    {
        let dest = target_store_dir.join(hit.info.path.base_name());
        if std::fs::symlink_metadata(&dest).is_ok() {
            return Ok(dest);
        }

        // Validate unsigned `NarInfo.url` against SSRF / cross-origin / traversal attacks.
        let uri = hit.info.resolve_http_url(&hit.substituter)?;
        let url_str = uri.to_string();

        let _permit = self
            .permits
            .acquire()
            .await
            .map_err(|_| "substituter closed")?;
        let response = timeout(self.config.request_timeout, self.http.get(uri))
            .await
            .map_err(|_| format!("timed out fetching NAR '{url_str}'"))?
            .map_err(|e| format!("fetching NAR '{url_str}': {e}"))?;
        if response.status() != StatusCode::OK {
            return Err(format!(
                "fetching NAR '{url_str}': HTTP {}",
                response.status()
            ));
        }

        // Use async `tokio::sync::mpsc::channel` (`.await` on producer,
        // `blocking_recv` in blocking unpacker) so unpack backpressure NEVER
        // blocks a single-threaded Tokio runtime.
        let (tx, rx) = mpsc::channel::<Result<Bytes, String>>(8);
        let info = Arc::clone(&hit.info);
        let store_dir = target_store_dir.to_path_buf();
        let unpack_task = tokio::task::spawn_blocking(move || {
            let reader = Box::new(ChannelReader {
                rx,
                buf: Bytes::new(),
                pos: 0,
            });
            unpack_fn(reader, &info, &store_dir, dedup)
        });

        let mut body = response.into_body();
        let mut send_err: Option<String> = None;
        loop {
            match timeout(self.config.request_timeout, body.frame()).await {
                Err(_) => {
                    let msg = format!("timed out streaming NAR '{url_str}'");
                    let _ = tx.send(Err(msg.clone())).await;
                    send_err = Some(msg);
                    break;
                }
                Ok(None) => break,
                Ok(Some(Err(e))) => {
                    let msg = format!("reading NAR stream '{url_str}': {e}");
                    let _ = tx.send(Err(msg.clone())).await;
                    send_err = Some(msg);
                    break;
                }
                Ok(Some(Ok(frame))) => {
                    if let Ok(data) = frame.into_data() {
                        if !data.is_empty() && tx.send(Ok(data)).await.is_err() {
                            break;
                        }
                    }
                }
            }
        }
        drop(tx);

        let unpack_res = unpack_task
            .await
            .map_err(|e| format!("NAR unpack task panicked: {e}"))?;
        match unpack_res {
            Ok(path) => Ok(path),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => Ok(dest),
            Err(e) => {
                if let Some(msg) = send_err {
                    Err(msg)
                } else {
                    Err(format!("unpacking NAR for '{}': {e}", hit.info.path))
                }
            }
        }
    }

    /// Stream one result per distinct requested path in completion order.
    pub fn lookup_many(
        &self,
        paths: impl IntoIterator<Item = StorePath>,
    ) -> impl Stream<Item = (StorePath, LookupResult)> + '_ {
        self.batch(paths, false)
    }

    /// Follow verified references as results arrive, without waiting for
    /// the rest of a level. Cycles, self-references and shared paths are
    /// visited once. A miss or error terminates only that branch.
    pub fn lookup_closure(
        &self,
        roots: impl IntoIterator<Item = StorePath>,
    ) -> impl Stream<Item = (StorePath, LookupResult)> + '_ {
        self.batch(roots, true)
    }

    fn batch(
        &self,
        paths: impl IntoIterator<Item = StorePath>,
        recursive: bool,
    ) -> impl Stream<Item = (StorePath, LookupResult)> + '_ {
        let mut seen = FxHashSet::default();
        let mut queue = VecDeque::new();
        let mut overflow = None;
        for (i, path) in paths.into_iter().enumerate() {
            if i >= crate::limits::CLOSURE_PATHS {
                overflow = Some(path);
                break;
            }
            if seen.insert(path.clone()) {
                queue.push_back(path);
            }
        }
        stream::unfold(
            (queue, seen, FuturesUnordered::new(), overflow),
            move |(mut queue, mut seen, mut active, mut overflow)| async move {
                if let Some(path) = overflow.take() {
                    queue.clear();
                    active.clear();
                    return Some((
                        (path, Err("substitution closure limit exceeded".into())),
                        (queue, seen, active, None),
                    ));
                }
                while active.len() < self.config.concurrency {
                    let Some(path) = queue.pop_front() else { break };
                    active.push(async move {
                        let result = self.lookup(&path).await;
                        (path, result)
                    });
                }
                let (path, result) = active.next().await?;
                if recursive {
                    if let Ok(Some(hit)) = &result {
                        for reference in &hit.info.references {
                            if seen.len() >= crate::limits::CLOSURE_PATHS
                                && !seen.contains(reference)
                            {
                                overflow = Some(reference.clone());
                                break;
                            }
                            if seen.insert(reference.clone()) {
                                queue.push_back(reference.clone());
                            }
                        }
                    }
                }
                Some(((path, result), (queue, seen, active, overflow)))
            },
        )
    }
}

#[cfg(test)]
mod tests;

struct ChannelReader {
    rx: mpsc::Receiver<Result<Bytes, String>>,
    buf: Bytes,
    pos: usize,
}

impl Read for ChannelReader {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        while self.pos >= self.buf.len() {
            match self.rx.blocking_recv() {
                Some(Ok(chunk)) => {
                    self.buf = chunk;
                    self.pos = 0;
                }
                Some(Err(msg)) => return Err(io::Error::other(msg)),
                None => return Ok(0),
            }
        }
        let avail = &self.buf[self.pos..];
        let n = avail.len().min(out.len());
        out[..n].copy_from_slice(&avail[..n]);
        self.pos += n;
        Ok(n)
    }
}

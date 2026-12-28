//! Asynchronous Nix binary cache queries. Run on a Tokio runtime with
//! networking and timers enabled. Reuse one client across closures.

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
    collections::{HashSet, VecDeque},
    io::{self, Read},
    num::NonZeroUsize,
    path::{Path, PathBuf},
    sync::{mpsc, Arc, Mutex},
    time::Duration,
};
use tokio::{
    sync::Semaphore,
    time::{timeout, Instant},
};

const MAX_NARINFO_BYTES: usize = 1024 * 1024;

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
            trusted_keys: vec![TrustedKey::parse(NIXOS_CACHE_KEY).unwrap()],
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

pub struct NarInfoClient {
    config: NarInfoConfig,
    http: Client<HttpsConnector<HttpConnector>, Empty<Bytes>>,
    permits: Semaphore,
    cache: Mutex<LruCache<(usize, StorePath), Entry>>,
}

impl NarInfoClient {
    pub fn new(mut config: NarInfoConfig) -> Result<Self, String> {
        if config.substituters.is_empty() || (config.check_sigs && config.trusted_keys.is_empty()) {
            return Err("at least one substituter and trusted key are required".into());
        }
        if !(1..=Semaphore::MAX_PERMITS).contains(&config.concurrency) {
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
            cache: Mutex::new(LruCache::new(
                NonZeroUsize::new(config.cache_capacity.max(1)).unwrap(),
            )),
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

    async fn query(&self, index: usize, path: &StorePath) -> Result<Option<Arc<NarInfo>>, String> {
        let key = (index, path.clone());
        {
            let mut cache = self.cache.lock().unwrap();
            if let Some(entry) = cache.get(&key) {
                if entry.inserted.elapsed() < self.ttl(entry.info.is_some()) {
                    return Ok(entry.info.clone());
                }
                cache.pop(&key);
            }
        }
        let base = &self.config.substituters[index];
        let uri = format!("{base}/{}.narinfo", path.hash_part())
            .parse::<Uri>()
            .map_err(|e| e.to_string())?;
        let _permit = self
            .permits
            .acquire()
            .await
            .expect("client never closes permits");
        let info = timeout(self.config.request_timeout, self.fetch(uri, path))
            .await
            .map_err(|_| "narinfo request timed out")??;
        if self.config.cache_capacity != 0 && !self.ttl(info.is_some()).is_zero() {
            self.cache.lock().unwrap().put(
                key,
                Entry {
                    inserted: Instant::now(),
                    info: info.clone(),
                },
            );
        }
        Ok(info)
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
    pub async fn download_and_unpack(
        &self,
        hit: &NarInfoHit,
        target_store_dir: &Path,
        dedup: Deduplication,
    ) -> Result<PathBuf, String> {
        let dest = target_store_dir.join(hit.info.path.base_name());
        if std::fs::symlink_metadata(&dest).is_ok() {
            return Ok(dest);
        }
        let url_str = if hit.info.url.starts_with("http://") || hit.info.url.starts_with("https://")
        {
            hit.info.url.clone()
        } else {
            format!(
                "{}/{}",
                hit.substituter.trim_end_matches('/'),
                hit.info.url.trim_start_matches('/')
            )
        };
        let uri = url_str
            .parse::<Uri>()
            .map_err(|e| format!("invalid NAR URL '{url_str}': {e}"))?;
        let _permit = self
            .permits
            .acquire()
            .await
            .expect("client never closes permits");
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

        let (tx, rx) = mpsc::sync_channel::<Result<Bytes, String>>(8);
        let info = Arc::clone(&hit.info);
        let store_dir = target_store_dir.to_path_buf();
        let unpack_task = tokio::task::spawn_blocking(move || {
            let reader = ChannelReader {
                rx,
                buf: Bytes::new(),
                pos: 0,
            };
            unpack_nar(reader, &info, &store_dir, dedup)
        });

        let mut body = response.into_body();
        let mut send_err: Option<String> = None;
        loop {
            match timeout(self.config.request_timeout, body.frame()).await {
                Err(_) => {
                    let msg = format!("timed out streaming NAR '{url_str}'");
                    let _ = tx.send(Err(msg.clone()));
                    send_err = Some(msg);
                    break;
                }
                Ok(None) => break,
                Ok(Some(Err(e))) => {
                    let msg = format!("reading NAR stream '{url_str}': {e}");
                    let _ = tx.send(Err(msg.clone()));
                    send_err = Some(msg);
                    break;
                }
                Ok(Some(Ok(frame))) => {
                    if let Ok(data) = frame.into_data() {
                        if !data.is_empty() && tx.send(Ok(data)).is_err() {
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
        let mut seen = HashSet::new();
        let queue: VecDeque<_> = paths
            .into_iter()
            .filter(|p| seen.insert(p.clone()))
            .collect();
        stream::unfold(
            (queue, seen, FuturesUnordered::new()),
            move |(mut queue, mut seen, mut active)| async move {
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
                        queue.extend(
                            hit.info
                                .references
                                .iter()
                                .filter(|p| seen.insert((*p).clone()))
                                .cloned(),
                        );
                    }
                }
                Some(((path, result), (queue, seen, active)))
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
            match self.rx.recv() {
                Ok(Ok(chunk)) => {
                    self.buf = chunk;
                    self.pos = 0;
                }
                Ok(Err(msg)) => return Err(io::Error::other(msg)),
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

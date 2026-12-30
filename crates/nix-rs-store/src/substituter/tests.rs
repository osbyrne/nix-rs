use super::*;
use std::future::Future;
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
    net::{TcpListener, TcpSocket, TcpStream},
    runtime::Builder,
};

const BASH: &str = include_str!("../../tests/fixtures/bash.narinfo");

fn bash() -> StorePath {
    StorePath::parse("/nix/store/2lgm4lkhnszawf9p3z1hpzzayczhv0ns-bash-5.3").unwrap()
}

fn run(test: impl Future<Output = ()>) {
    Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(async {
            // The TTL test advances virtual time by 70 seconds.
            timeout(Duration::from_secs(90), test)
                .await
                .expect("test timed out");
        });
}

async fn listener() -> (String, TcpListener) {
    let server = TcpListener::bind("127.0.0.1:0").await.unwrap();
    (
        format!("http://{}/cache", server.local_addr().unwrap()),
        server,
    )
}

async fn request(server: &TcpListener) -> (String, TcpStream) {
    let (stream, _) = server.accept().await.unwrap();
    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    reader.read_line(&mut line).await.unwrap();
    let path = line
        .strip_prefix("GET /cache/")
        .unwrap()
        .strip_suffix(".narinfo HTTP/1.1\r\n")
        .unwrap()
        .to_owned();
    loop {
        line.clear();
        assert_ne!(reader.read_line(&mut line).await.unwrap(), 0);
        if line == "\r\n" {
            break;
        }
    }
    (path, reader.into_inner())
}

async fn respond(mut stream: TcpStream, status: u16, body: &str) {
    let response = format!(
        "HTTP/1.1 {status} Test\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(response.as_bytes()).await.unwrap();
}

async fn scripted(replies: Vec<(u16, &'static str)>) -> String {
    let (base, server) = listener().await;
    tokio::spawn(async move {
        for (status, body) in replies {
            let (hash, stream) = request(&server).await;
            assert_eq!(hash, bash().hash_part());
            respond(stream, status, body).await;
        }
    });
    base
}

#[test]
fn unreachable_substituter_falls_back_to_verified_hit() {
    run(async {
        // Reserve a port without listening, so no other test can take it.
        let closed = TcpSocket::new_v4().unwrap();
        closed.bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let fallback = scripted(vec![(200, BASH)]).await;
        let client = NarInfoClient::new(NarInfoConfig {
            substituters: vec![
                format!("http://{}", closed.local_addr().unwrap()),
                fallback.clone(),
            ],
            ..Default::default()
        })
        .unwrap();
        let hit = client.lookup(&bash()).await.unwrap().unwrap();
        assert_eq!(hit.substituter, fallback);
        assert_eq!(hit.info.path, bash());
    });
}

#[test]
fn positive_and_negative_entries_expire_independently() {
    run(async {
        let base = scripted(vec![(404, ""), (200, BASH), (410, "")]).await;
        let client = NarInfoClient::new(NarInfoConfig {
            substituters: vec![format!("{base}/")],
            negative_ttl: Duration::from_secs(10),
            positive_ttl: Duration::from_secs(60),
            ..Default::default()
        })
        .unwrap();
        let advance = |secs| async move {
            tokio::time::pause();
            tokio::time::advance(Duration::from_secs(secs)).await;
            tokio::time::resume();
        };
        assert!(client.lookup(&bash()).await.unwrap().is_none());
        advance(9).await;
        assert!(client.lookup(&bash()).await.unwrap().is_none());
        advance(1).await;
        assert!(client.lookup(&bash()).await.unwrap().is_some());
        advance(59).await;
        assert!(client.lookup(&bash()).await.unwrap().is_some());
        advance(1).await;
        assert!(client.lookup(&bash()).await.unwrap().is_none());
    });
}

#[test]
fn only_explicit_misses_are_negative_cached_per_substituter() {
    run(async {
        let first = scripted(vec![(404, "")]).await;
        let second = scripted(vec![(503, ""), (200, "invalid"), (200, BASH)]).await;
        let client = NarInfoClient::new(NarInfoConfig {
            substituters: vec![first, second.clone()],
            ..Default::default()
        })
        .unwrap();
        assert!(client.lookup(&bash()).await.unwrap_err().contains("503"));
        assert!(client
            .lookup(&bash())
            .await
            .unwrap_err()
            .contains("malformed"));
        assert_eq!(
            client.lookup(&bash()).await.unwrap().unwrap().substituter,
            second
        );
    });
}

#[test]
fn flat_batch_and_cache_distinguish_full_paths_with_the_same_hash() {
    run(async {
        let base = scripted(vec![(200, BASH), (200, BASH)]).await;
        let client = NarInfoClient::new(NarInfoConfig {
            substituters: vec![base],
            ..Default::default()
        })
        .unwrap();
        let mut batch = std::pin::pin!(client.lookup_many([bash(), bash()]));
        let (path, result) = batch.next().await.unwrap();
        assert_eq!(result.unwrap().unwrap().info.path, path);
        assert!(batch.next().await.is_none());
        let alias = StorePath::parse(&format!("/nix/store/{}-other", path.hash_part())).unwrap();
        assert!(client
            .lookup(&alias)
            .await
            .unwrap_err()
            .contains("unexpected StorePath"));
    });
}

#[test]
fn invalid_signature_falls_back_and_is_retried() {
    run(async {
        let (primary, server) = listener().await;
        let task = tokio::spawn(async move {
            let (_, stream) = request(&server).await;
            respond(stream, 200, &BASH.replace("15967464", "15967465")).await;
            let (_, stream) = request(&server).await;
            respond(stream, 200, BASH).await;
        });
        let fallback = scripted(vec![(200, BASH)]).await;
        let client = NarInfoClient::new(NarInfoConfig {
            substituters: vec![primary.clone(), fallback.clone()],
            ..Default::default()
        })
        .unwrap();
        assert_eq!(
            client.lookup(&bash()).await.unwrap().unwrap().substituter,
            fallback
        );
        assert_eq!(
            client.lookup(&bash()).await.unwrap().unwrap().substituter,
            primary
        );
        task.await.unwrap();
    });
}

#[test]
fn stalled_response_body_times_out_and_falls_back() {
    run(async {
        let (slow, server) = listener().await;
        let task = tokio::spawn(async move {
            let (_, mut stream) = request(&server).await;
            stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\nx")
                .await
                .unwrap();
            stream
        });
        let fallback = scripted(vec![(200, BASH)]).await;
        let client = NarInfoClient::new(NarInfoConfig {
            substituters: vec![slow, fallback.clone()],
            request_timeout: Duration::from_millis(250),
            ..Default::default()
        })
        .unwrap();
        let hit = client.lookup(&bash()).await.unwrap().unwrap();
        assert_eq!(hit.substituter, fallback);
        drop(task.await.unwrap());
    });
}

#[test]
fn closure_progresses_while_first_root_is_stalled() {
    run(async {
        let (base, server) = listener().await;
        let slow = StorePath::parse("/nix/store/00000000000000000000000000000000-slow").unwrap();
        let client = NarInfoClient::new(NarInfoConfig {
            substituters: vec![base],
            concurrency: 2,
            ..Default::default()
        })
        .unwrap();
        let task = tokio::spawn(async move {
            let (a, first) = request(&server).await;
            let (_, second) = request(&server).await;
            let (slow, fast) = if a == bash().hash_part() {
                (second, first)
            } else {
                (first, second)
            };
            respond(fast, 200, BASH).await;
            // Keep the first root pending until both dependencies finish.
            for _ in 0..2 {
                let (_, stream) = request(&server).await;
                respond(stream, 404, "").await;
            }
            slow
        });
        let mut results = std::pin::pin!(client.lookup_closure([slow.clone(), bash(), bash()]));
        let (root, hit) = results.next().await.unwrap();
        assert_eq!(root, bash());
        let mut refs = hit.unwrap().unwrap().info.references.clone();
        refs.remove(&root);
        for expected in refs {
            let (path, result) = results.next().await.unwrap();
            assert_eq!(path, expected);
            assert!(result.unwrap().is_none());
        }
        respond(task.await.unwrap(), 404, "").await;
        let (path, result) = results.next().await.unwrap();
        assert_eq!(path, slow);
        assert!(result.unwrap().is_none());
        assert!(results.next().await.is_none());
    });
}

#[test]
#[ignore = "requires network access to cache.nixos.org"]
fn live_nixos_http2() {
    run(async {
        let client = NarInfoClient::new(NarInfoConfig::default()).unwrap();
        let uri = format!("https://cache.nixos.org/{}.narinfo", bash().hash_part())
            .parse()
            .unwrap();
        let response = client.http.get(uri).await.unwrap();
        assert_eq!(response.version(), hyper::Version::HTTP_2);
        response.into_body().collect().await.unwrap();
        let mut results = std::pin::pin!(client.lookup_closure([bash()]));
        let mut count = 0;
        while let Some((path, result)) = results.next().await {
            let hit = result.unwrap().unwrap();
            assert_eq!(hit.info.path, path);
            count += 1;
        }
        assert!(count >= 3);
    });
}

#[test]
fn singleflight_coalesces_concurrent_lookups_into_one_http_request() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    run(async {
        let (base, server) = listener().await;
        let hits = Arc::new(AtomicUsize::new(0));
        let hits_srv = Arc::clone(&hits);
        let srv_task = tokio::spawn(async move {
            while let Ok((stream, _)) = server.accept().await {
                let hits_srv = Arc::clone(&hits_srv);
                tokio::spawn(async move {
                    let mut reader = BufReader::new(stream);
                    let mut line = String::new();
                    if reader.read_line(&mut line).await.unwrap_or(0) == 0 {
                        return;
                    }
                    loop {
                        line.clear();
                        if reader.read_line(&mut line).await.unwrap_or(0) == 0 || line == "\r\n" {
                            break;
                        }
                    }
                    hits_srv.fetch_add(1, Ordering::SeqCst);
                    tokio::time::sleep(Duration::from_millis(60)).await;
                    respond(reader.into_inner(), 200, BASH).await;
                });
            }
        });

        let client = Arc::new(
            NarInfoClient::new(NarInfoConfig {
                substituters: vec![base],
                concurrency: 16,
                ..Default::default()
            })
            .unwrap(),
        );

        let mut futs = FuturesUnordered::new();
        for _ in 0..16 {
            let c = Arc::clone(&client);
            futs.push(async move { c.lookup(&bash()).await });
        }
        let mut ok_count = 0usize;
        while let Some(res) = futs.next().await {
            let hit = res.unwrap().unwrap();
            assert_eq!(hit.info.path, bash());
            ok_count += 1;
        }
        assert_eq!(ok_count, 16);
        assert_eq!(
            hits.load(Ordering::SeqCst),
            1,
            "singleflight must coalesce 16 concurrent lookups into 1 HTTP request"
        );
        srv_task.abort();
    });
}

#[test]
fn download_and_unpack_rejects_ssrf_non_same_origin_urls() {
    run(async {
        let (base, _server) = listener().await;
        let client = NarInfoClient::new(NarInfoConfig {
            substituters: vec![base.clone()],
            ..Default::default()
        })
        .unwrap();
        let store = tempfile::tempdir().unwrap();
        let parsed = NarInfo::parse_and_verify(
            BASH,
            &bash(),
            &[TrustedKey::parse(NIXOS_CACHE_KEY).unwrap()],
        )
        .unwrap();

        for bad_url in [
            "http://169.254.169.254/latest/meta-data/",
            "https://evil.example/nar/foo.nar.zst",
            "http://127.0.0.1:1/nar/foo.nar.zst",
            "file:///etc/passwd",
            "//evil.example/nar/foo.nar.zst",
            "nar/../../etc/passwd",
            "nar/foo\0bar.nar.zst",
        ] {
            let mut tampered = parsed.clone();
            tampered.url = bad_url.to_owned();
            let hit = NarInfoHit {
                substituter: base.clone(),
                info: Arc::new(tampered),
            };
            let err = client
                .download_and_unpack(&hit, store.path(), Deduplication::None)
                .await
                .unwrap_err();
            assert!(
                err.contains("rejected") || err.contains("invalid"),
                "expected SSRF/URL rejection for {bad_url:?}, got: {err}"
            );
        }
    });
}

#[test]
fn slow_unpacker_does_not_starve_current_thread_runtime() {
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    // Explicitly run on a single-threaded `current_thread` Tokio runtime!
    Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(async {
            // Serve a chunked HTTP response of 24 × 16 KiB chunks (far larger than
            // the channel capacity of 8) so backpressure MUST engage.
            let server = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let base = format!("http://{}", server.local_addr().unwrap());

            let total_chunks = 24usize;
            let chunk_size = 16 * 1024usize;
            let total_bytes = total_chunks * chunk_size;

            tokio::spawn(async move {
                let (stream, _) = server.accept().await.unwrap();
                let mut reader = BufReader::new(stream);
                let mut line = String::new();
                reader.read_line(&mut line).await.unwrap();
                loop {
                    line.clear();
                    if reader.read_line(&mut line).await.unwrap() == 0 || line == "\r\n" {
                        break;
                    }
                }
                let mut stream = reader.into_inner();
                let header = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {total_bytes}\r\nConnection: close\r\n\r\n"
                );
                stream.write_all(header.as_bytes()).await.unwrap();
                let block = vec![b'A'; chunk_size];
                for _ in 0..total_chunks {
                    stream.write_all(&block).await.unwrap();
                    stream.flush().await.unwrap();
                }
            });

            let client = NarInfoClient::new(NarInfoConfig {
                substituters: vec![base.clone()],
                check_sigs: false,
                trusted_keys: vec![],
                request_timeout: Duration::from_secs(10),
                ..Default::default()
            })
            .unwrap();

            let mut info = NarInfo::parse_and_verify(
                BASH,
                &bash(),
                &[TrustedKey::parse(NIXOS_CACHE_KEY).unwrap()],
            )
            .unwrap();
            info.url = "nar/slow.nar".to_owned();
            let hit = NarInfoHit {
                substituter: base,
                info: Arc::new(info),
            };
            let store = tempfile::tempdir().unwrap();

            // Spawn a canary timer task on the SAME `current_thread` runtime.
            // If `download_and_unpack` used blocking `std::sync::mpsc::sync_channel`,
            // the runtime thread would block on `tx.send()` and this canary would starve!
            let done = Arc::new(AtomicBool::new(false));
            let ticks = Arc::new(AtomicUsize::new(0));
            let done_c = Arc::clone(&done);
            let ticks_c = Arc::clone(&ticks);
            let canary = tokio::spawn(async move {
                while !done_c.load(Ordering::Relaxed) {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                    ticks_c.fetch_add(1, Ordering::Relaxed);
                }
            });

            let res = timeout(
                Duration::from_secs(5),
                client.download_and_unpack_with(
                    &hit,
                    store.path(),
                    Deduplication::None,
                    move |mut reader, info, dir, _dedup| {
                        let mut buf = [0u8; 16 * 1024];
                        let mut got = 0usize;
                        loop {
                            let n = reader.read(&mut buf)?;
                            if n == 0 {
                                break;
                            }
                            got += n;
                            // Deliberately slow down the blocking unpacker to trigger backpressure.
                            std::thread::sleep(Duration::from_millis(12));
                        }
                        assert_eq!(got, total_bytes);
                        Ok(dir.join(info.path.base_name()))
                    },
                ),
            )
            .await
            .expect("download_and_unpack deadlocked on current_thread runtime")
            .unwrap();
            assert_eq!(res, store.path().join(bash().base_name()));

            done.store(true, Ordering::Relaxed);
            canary.await.unwrap();
            assert!(
                ticks.load(Ordering::Relaxed) >= 5,
                "current_thread runtime was starved (canary ticked only {} times)",
                ticks.load(Ordering::Relaxed)
            );
        });
}

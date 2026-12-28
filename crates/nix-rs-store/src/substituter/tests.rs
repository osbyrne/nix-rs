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

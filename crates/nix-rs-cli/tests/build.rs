#![forbid(unsafe_code)]
#![cfg_attr(
    test,
    allow(clippy::unwrap_used, clippy::expect_used, clippy::disallowed_types)
)]

use base64::{engine::general_purpose::STANDARD, Engine};
use nix_rs_core::{nar, Hash, StorePath};
use ring::signature::{Ed25519KeyPair, KeyPair};
use serde_json::Value;
use std::collections::{BTreeSet, HashMap};
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::net::TcpListener;
use std::path::Path;
use std::process::Command;
use std::sync::{
    atomic::{AtomicBool, AtomicUsize, Ordering},
    Arc,
};
use std::thread;

fn cli() -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_nix-rs"));
    cmd.env_remove("NIX_RS_SHADOW")
        .env_remove("NIX_RS_NATIVE")
        .env_remove("NIX_RS_TELEMETRY")
        .env_remove("NIX_RS_TELEMETRY_LOG")
        .env("NIX_RS_BOOTSTRAP_NIX", "/does/not/exist");
    cmd
}

struct MockBinaryCache {
    base_url: String,
    pub_key: String,
    narinfo_hits: Arc<AtomicUsize>,
    nar_hits: Arc<AtomicUsize>,
    stop: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<()>>,
}

impl Drop for MockBinaryCache {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        let addr = self.base_url.trim_start_matches("http://");
        let _ = std::net::TcpStream::connect(addr);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

fn sign_cache_entry(
    key_name: &str,
    keypair: &Ed25519KeyPair,
    store_path: &StorePath,
    payload_dir: &Path,
    refs: &[StorePath],
    deriver: Option<&StorePath>,
) -> (String, String, Vec<u8>) {
    let mut nar_bytes = Vec::new();
    nar::encode(payload_dir, &mut nar_bytes).unwrap();
    let nar_hash = Hash::sha256(&nar_bytes);
    let compressed = zstd::encode_all(nar_bytes.as_slice(), 1).unwrap();
    let file_hash = Hash::sha256(&compressed);

    let refs_base: Vec<&str> = refs
        .iter()
        .map(StorePath::base_name)
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let mut refs_full: Vec<&str> = refs.iter().map(StorePath::as_str).collect();
    refs_full.sort_unstable();
    refs_full.dedup();

    let fingerprint = format!(
        "1;{};sha256:{};{};{}",
        store_path.as_str(),
        nar_hash.to_base32(),
        nar_bytes.len(),
        refs_full.join(",")
    );
    let sig = keypair.sign(fingerprint.as_bytes());
    let sig_str = format!("{key_name}:{}", STANDARD.encode(sig.as_ref()));
    let nar_url = format!("nar/{}.nar.zst", file_hash.to_base32());
    let mut narinfo = format!(
        "StorePath: {}\nURL: {nar_url}\nCompression: zstd\nFileHash: sha256:{}\nFileSize: {}\nNarHash: sha256:{}\nNarSize: {}\n",
        store_path.as_str(),
        file_hash.to_base32(),
        compressed.len(),
        nar_hash.to_base32(),
        nar_bytes.len(),
    );
    if !refs_base.is_empty() {
        narinfo.push_str(&format!("References: {}\n", refs_base.join(" ")));
    }
    if let Some(drv) = deriver {
        narinfo.push_str(&format!("Deriver: {}\n", drv.base_name()));
    }
    narinfo.push_str(&format!("Sig: {sig_str}\n"));
    (narinfo, nar_url, compressed)
}

fn start_mock_binary_cache(
    key_name: &str,
    keypair: &Ed25519KeyPair,
    entries: Vec<(StorePath, &Path, Vec<StorePath>, Option<StorePath>)>,
) -> MockBinaryCache {
    let pub_key = format!(
        "{key_name}:{}",
        STANDARD.encode(keypair.public_key().as_ref())
    );
    let mut routes: HashMap<String, Vec<u8>> = HashMap::new();
    for (sp, payload, refs, drv) in entries {
        let (narinfo, nar_url, compressed) =
            sign_cache_entry(key_name, keypair, &sp, payload, &refs, drv.as_ref());
        routes.insert(format!("/{}.narinfo", sp.hash_part()), narinfo.into_bytes());
        routes.insert(format!("/{nar_url}"), compressed);
    }

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let base_url = format!("http://{}", listener.local_addr().unwrap());
    let routes = Arc::new(routes);
    let narinfo_hits = Arc::new(AtomicUsize::new(0));
    let nar_hits = Arc::new(AtomicUsize::new(0));
    let stop = Arc::new(AtomicBool::new(false));

    let s_routes = Arc::clone(&routes);
    let s_ni = Arc::clone(&narinfo_hits);
    let s_nar = Arc::clone(&nar_hits);
    let s_stop = Arc::clone(&stop);

    let handle = thread::spawn(move || {
        while !s_stop.load(Ordering::Acquire) {
            let Ok((stream, _)) = listener.accept() else {
                break;
            };
            if s_stop.load(Ordering::Acquire) {
                break;
            }
            let routes = Arc::clone(&s_routes);
            let ni = Arc::clone(&s_ni);
            let nar = Arc::clone(&s_nar);
            thread::spawn(move || {
                let mut reader = BufReader::new(stream);
                let mut req_line = String::new();
                if reader.read_line(&mut req_line).unwrap_or(0) == 0 {
                    return;
                }
                let path = req_line
                    .split_whitespace()
                    .nth(1)
                    .unwrap_or("")
                    .to_owned();
                loop {
                    let mut hdr = String::new();
                    if reader.read_line(&mut hdr).unwrap_or(0) == 0 || hdr == "\r\n" {
                        break;
                    }
                }
                let mut stream = reader.into_inner();
                if let Some(body) = routes.get(&path) {
                    if path.ends_with(".narinfo") {
                        ni.fetch_add(1, Ordering::Relaxed);
                    } else if path.starts_with("/nar/") {
                        nar.fetch_add(1, Ordering::Relaxed);
                    }
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    let _ = stream.write_all(resp.as_bytes());
                    let _ = stream.write_all(body);
                } else {
                    let _ = stream.write_all(
                        b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    );
                }
            });
        }
    });

    MockBinaryCache {
        base_url,
        pub_key,
        narinfo_hits,
        nar_hits,
        stop,
        handle: Some(handle),
    }
}

#[test]
#[cfg(target_os = "linux")]
fn native_build_cli_realizes_drv_matches_upstream_and_registers_path_info() {
    let nix_inst = Path::new("/run/current-system/sw/bin/nix-instantiate");
    let nix_bin = Path::new("/run/current-system/sw/bin/nix");
    if !nix_inst.is_file() || !nix_bin.is_file() {
        return;
    }

    let expr = r#"
derivation {
  name = "nix-rs-cli-p5-test";
  system = "x86_64-linux";
  builder = "/bin/sh";
  args = [ "-e" "-c" "printf 'built-by-nix-rs-sandbox\n' > \"$out\"" ];
}
"#;
    let inst = Command::new(nix_inst)
        .args(["--expr", expr])
        .output()
        .unwrap();
    assert!(
        inst.status.success(),
        "{}",
        String::from_utf8_lossy(&inst.stderr)
    );
    let drv_path = String::from_utf8(inst.stdout).unwrap().trim().to_owned();

    let drv_target = format!("{drv_path}^out");

    // Upstream reference build
    let upstream = Command::new(nix_bin)
        .args([
            "--extra-experimental-features",
            "nix-command",
            "build",
            "--no-link",
            "--print-out-paths",
            &drv_target,
        ])
        .output()
        .unwrap();
    assert!(
        upstream.status.success(),
        "{}",
        String::from_utf8_lossy(&upstream.stderr)
    );
    let upstream_out_path = String::from_utf8(upstream.stdout).unwrap().trim().to_owned();

    // Native nix-rs build into isolated local store root WITHOUT bootstrap nix!
    let tmp = std::env::temp_dir().join(format!("nix-rs-cli-build-{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp);
    fs::create_dir_all(&tmp).unwrap();
    let store_root = tmp.join("store-root");
    let out_link = tmp.join("my-result");

    let build = cli()
        .env("NIX_RS_NATIVE", "build")
        .args([
            "build",
            "--store",
            &format!("local?root={}", store_root.display()),
            "--rebuild",
            "--print-out-paths",
            "--out-link",
            out_link.to_str().unwrap(),
            &drv_target,
        ])
        .output()
        .unwrap();
    assert!(
        build.status.success(),
        "nix-rs build failed: {}",
        String::from_utf8_lossy(&build.stderr)
    );
    let native_out_path = String::from_utf8(build.stdout).unwrap().trim().to_owned();
    assert_eq!(native_out_path, upstream_out_path);

    // Check symlink target and bit-for-bit content equivalence.
    let link_target = fs::read_link(&out_link).unwrap();
    assert_eq!(
        fs::read(&link_target).unwrap(),
        fs::read(&upstream_out_path).unwrap()
    );

    // Check `--json` output format (re-running hits cache / skips cleanly).
    let json_build = cli()
        .env("NIX_RS_NATIVE", "build")
        .args([
            "build",
            "--store",
            &format!("local?root={}", store_root.display()),
            "--no-link",
            "--json",
            &drv_target,
        ])
        .output()
        .unwrap();
    assert!(
        json_build.status.success(),
        "{}",
        String::from_utf8_lossy(&json_build.stderr)
    );
    let parsed: Value = serde_json::from_slice(&json_build.stdout).unwrap();
    assert_eq!(parsed[0]["drvPath"], drv_path);
    assert_eq!(parsed[0]["outputs"]["out"], upstream_out_path);

    // Check native `path-info` reads our registered output from local SQLite DB!
    let pi = cli()
        .args([
            "path-info",
            "--store",
            &format!("local?root={}", store_root.display()),
            "--json",
            &native_out_path,
        ])
        .output()
        .unwrap();
    assert!(
        pi.status.success(),
        "path-info failed: {}",
        String::from_utf8_lossy(&pi.stderr)
    );
    let pi_json: Value = serde_json::from_slice(&pi.stdout).unwrap();
    let entry = pi_json
        .get(&upstream_out_path)
        .unwrap_or_else(|| panic!("expected path-info entry for {upstream_out_path}, got {pi_json}"));
    assert_eq!(entry["deriver"], drv_path);
    assert!(entry["narHash"].as_str().unwrap().starts_with("sha256-"));

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
#[cfg(target_os = "linux")]
fn native_build_end_to_end_flake_matches_upstream_and_creates_result_symlink() {
    let nix_bin = Path::new("/run/current-system/sw/bin/nix");
    if !nix_bin.is_file() {
        return;
    }

    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("flake-repo");
    let cache_dir = tmp.path().join("xdg-cache");
    fs::create_dir_all(&repo).unwrap();
    fs::create_dir_all(&cache_dir).unwrap();

    // Unique tag so nothing can accidentally hit host `/nix/store` before upstream builds it.
    let uid = format!("p606-e2e-{}", std::process::id());
    fs::write(repo.join("greeting.txt"), format!("hello-{uid}\n")).unwrap();
    // Untracked file must NOT leak into Git-filtered `self` or `./.` sources!
    fs::write(repo.join("untracked-secret.txt"), "must-not-appear\n").unwrap();
    fs::write(
        repo.join("flake.nix"),
        format!(
            r#"{{
  outputs = {{ self }}:
  let
    sys = "x86_64-linux";
    dep = derivation {{
      name = "dep-{uid}";
      system = sys;
      builder = "/bin/sh";
      args = [ "-e" "-c" ''
        while IFS= read -r line; do
          printf 'dep:%s\n' "$line" > "$out"
        done < "$msg"
      '' ];
      msg = ./greeting.txt;
    }};
    note = builtins.toFile "note-{uid}.txt" "from-to-file-{uid}";
  in {{
    packages.${{sys}} = {{
      default = derivation {{
        name = "app-{uid}";
        system = sys;
        builder = "/bin/sh";
        args = [ "-e" "-c" ''
          if [ -e "$src/untracked-secret.txt" ] || [ -e "$src/.git" ]; then
            echo "UNTRACKED_OR_GIT_LEAKED" >&2
            exit 77
          fi
          while IFS= read -r d || [ -n "$d" ]; do dep_val="$d"; done < "$dep"
          while IFS= read -r n || [ -n "$n" ]; do note_val="$n"; done < "$note"
          printf '%s|%s|self-ok\n' "$dep_val" "$note_val" > "$out"
        '' ];
        src = self;
        inherit dep note;
      }};

      dotSrc = derivation {{
        name = "dot-{uid}";
        system = sys;
        builder = "/bin/sh";
        args = [ "-e" "-c" ''
          if [ -e "$src/untracked-secret.txt" ] || [ -e "$src/.git" ]; then
            echo "DOT_UNTRACKED_LEAKED" >&2
            exit 78
          fi
          while IFS= read -r g; do printf 'dot:%s\n' "$g" > "$out"; done < "$src/greeting.txt"
        '' ];
        src = ./.;
      }};

      multi = derivation {{
        name = "multi-{uid}";
        system = sys;
        outputs = [ "out" "dev" ];
        builder = "/bin/sh";
        args = [ "-e" "-c" ''
          printf 'main-out\n' > "$out"
          printf 'dev-header-ref:%s\n' "$out" > "$dev"
        '' ];
      }};
    }};
  }};
}}
"#
        ),
    )
    .unwrap();

    // Initialize a Git repo tracking only flake.nix + greeting.txt (not untracked-secret.txt).
    let git_init = Command::new("git")
        .current_dir(&repo)
        .args(["init", "-q"])
        .status()
        .unwrap();
    assert!(git_init.success());
    let git_add = Command::new("git")
        .current_dir(&repo)
        .args(["add", "flake.nix", "greeting.txt"])
        .status()
        .unwrap();
    assert!(git_add.success());

    // 1. Run `NIX_RS_NATIVE=eval,fetcher,store,build nix-rs build` with NO positional args
    //    and NO `--store` flag (pure zero-C++ native end-to-end build!).
    let native_build = cli()
        .current_dir(&repo)
        .env("XDG_CACHE_HOME", &cache_dir)
        .env("NIX_RS_NATIVE", "eval,fetcher,store,build")
        .args(["build", "--offline", "--print-out-paths"])
        .output()
        .unwrap();
    assert!(
        native_build.status.success(),
        "native `nix-rs build` failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&native_build.stdout),
        String::from_utf8_lossy(&native_build.stderr)
    );
    let native_out_path = String::from_utf8(native_build.stdout)
        .unwrap()
        .trim()
        .to_owned();

    // Verify `result` symlink was created in cwd and points to the built output.
    let result_link = repo.join("result");
    assert!(fs::symlink_metadata(&result_link)
        .unwrap()
        .file_type()
        .is_symlink());
    let native_contents = fs::read_to_string(&result_link).unwrap();
    assert_eq!(
        native_contents,
        format!("dep:hello-{uid}|from-to-file-{uid}|self-ok\n")
    );

    // 2. Compare `default` AND `dotSrc` output store paths & contents bit-for-bit against upstream `nix build`!
    let upstream_default = Command::new(nix_bin)
        .current_dir(&repo)
        .args([
            "--extra-experimental-features",
            "nix-command flakes",
            "build",
            "--no-link",
            "--json",
            ".",
        ])
        .output()
        .unwrap();
    assert!(
        upstream_default.status.success(),
        "upstream nix build failed: {}",
        String::from_utf8_lossy(&upstream_default.stderr)
    );
    let up_json: Value = serde_json::from_slice(&upstream_default.stdout).unwrap();
    let up_default_out = up_json[0]["outputs"]["out"].as_str().unwrap();
    assert_eq!(
        native_out_path, up_default_out,
        "default flake package output store path must match upstream nix build bit-for-bit"
    );
    assert_eq!(
        fs::read(&result_link).unwrap(),
        fs::read(up_default_out).unwrap(),
        "built output contents must match upstream nix build bit-for-bit"
    );

    // Verify `dotSrc` (`src = ./.` inside a Git flake) matches upstream bit-for-bit too!
    let native_dot = cli()
        .current_dir(&repo)
        .env("XDG_CACHE_HOME", &cache_dir)
        .env("NIX_RS_NATIVE", "eval,fetcher,store,build")
        .args(["build", "--offline", "--no-link", "--print-out-paths", ".#dotSrc"])
        .output()
        .unwrap();
    assert!(
        native_dot.status.success(),
        "native dotSrc build failed: {}",
        String::from_utf8_lossy(&native_dot.stderr)
    );
    let native_dot_out = String::from_utf8(native_dot.stdout)
        .unwrap()
        .trim()
        .to_owned();

    let upstream_dot = Command::new(nix_bin)
        .current_dir(&repo)
        .args([
            "--extra-experimental-features",
            "nix-command flakes",
            "build",
            "--no-link",
            "--print-out-paths",
            ".#dotSrc",
        ])
        .output()
        .unwrap();
    assert!(upstream_dot.status.success());
    let up_dot_out = String::from_utf8(upstream_dot.stdout)
        .unwrap()
        .trim()
        .to_owned();
    assert_eq!(native_dot_out, up_dot_out);

    // 3. Multi-output build (`.#multi^*`) creates `result` and `result-dev` and matches upstream.
    let multi_link = tmp.path().join("multi-res");
    let native_multi = cli()
        .current_dir(&repo)
        .env("XDG_CACHE_HOME", &cache_dir)
        .env("NIX_RS_NATIVE", "eval,fetcher,store,build")
        .args([
            "build",
            "--offline",
            "--out-link",
            multi_link.to_str().unwrap(),
            "--json",
            ".#multi^*",
        ])
        .output()
        .unwrap();
    assert!(
        native_multi.status.success(),
        "multi-output build failed: {}",
        String::from_utf8_lossy(&native_multi.stderr)
    );
    let multi_json: Value = serde_json::from_slice(&native_multi.stdout).unwrap();
    let multi_out = multi_json[0]["outputs"]["out"].as_str().unwrap();
    let multi_dev = multi_json[0]["outputs"]["dev"].as_str().unwrap();
    assert_eq!(fs::read_to_string(&multi_link).unwrap(), "main-out\n");
    assert_eq!(
        fs::read_to_string(tmp.path().join("multi-res-dev")).unwrap(),
        format!("dev-header-ref:{multi_out}\n")
    );
    assert!(multi_dev.ends_with("-dev"));
}

#[test]
#[cfg(target_os = "linux")]
fn native_build_substitutes_cache_hits_before_local_sandbox_fallback() {
    let tmp = tempfile::tempdir().unwrap();
    let proj = tmp.path().join("cache-flake");
    let store_root = tmp.path().join("store-root");
    let payloads = tmp.path().join("payloads");
    fs::create_dir_all(&proj).unwrap();
    fs::create_dir_all(&payloads).unwrap();

    let uid = format!("p606-sub-{}", std::process::id());
    // Note: `leaf`, `mid`, and `cachedTop` intentionally have builders that FAIL
    // if executed locally — proving cache hits bypass local sandbox builds completely!
    fs::write(
        proj.join("flake.nix"),
        format!(
            r#"{{
  outputs = {{ self }}:
  let
    sys = "x86_64-linux";
    leaf = derivation {{
      name = "leaf-fail-{uid}";
      system = sys;
      builder = "/bin/sh";
      args = [ "-c" "echo LEAF_SHOULD_NEVER_BUILD >&2; exit 99" ];
    }};
    mid = derivation {{
      name = "mid-cached-{uid}";
      system = sys;
      builder = "/bin/sh";
      args = [ "-c" "echo MID_SHOULD_NEVER_BUILD >&2; exit 98" ];
      inherit leaf;
    }};
    cachedTop = derivation {{
      name = "top-cached-{uid}";
      system = sys;
      builder = "/bin/sh";
      args = [ "-c" "echo TOP_SHOULD_NEVER_BUILD >&2; exit 97" ];
      inherit mid;
    }};
    mixedTop = derivation {{
      name = "top-mixed-{uid}";
      system = sys;
      builder = "/bin/sh";
      args = [ "-e" "-c" ''
        while IFS= read -r lib_path; do
          while IFS= read -r lib_val; do
            printf 'built-from-substituted-mid:%s\n' "$lib_val" > "$out"
          done < "$lib_path"
        done < "$mid"
      '' ];
      inherit mid;
    }};
  in {{
    packages.${{sys}} = {{
      inherit cachedTop mixedTop mid;
    }};
  }};
}}
"#
        ),
    )
    .unwrap();

    // Evaluate exact output & drv store paths natively using `nix-rs eval`.
    let eval_raw = |attr: &str| -> StorePath {
        let out = cli()
            .current_dir(&proj)
            .env("NIX_RS_NATIVE", "eval,fetcher")
            .args(["eval", "--offline", "--raw", &format!("path:.#{attr}")])
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "eval {attr} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        StorePath::parse(String::from_utf8(out.stdout).unwrap().trim()).unwrap()
    };

    let mid_out = eval_raw("mid.outPath");
    let mid_drv = eval_raw("mid.drvPath");
    let top_cached_out = eval_raw("cachedTop.outPath");
    let top_cached_drv = eval_raw("cachedTop.drvPath");
    let top_mixed_out = eval_raw("mixedTop.outPath");

    // Prepare a transitive runtime library store path referenced by BOTH `mid` and `cachedTop`.
    let rt_lib_file = payloads.join("rt-lib.txt");
    fs::write(&rt_lib_file, format!("runtime-lib-payload-{uid}\n")).unwrap();
    let rt_lib_sp = nix_rs_core::make_text_path(
        "/nix/store",
        &format!("rt-lib-{uid}"),
        &fs::read(&rt_lib_file).unwrap(),
        &[],
    )
    .unwrap();

    // `mid` contains the store path of `rt_lib_sp` so `mixedTop` must read through
    // the transitive closure inside the Linux namespace sandbox!
    let mid_payload = payloads.join("mid-payload");
    fs::write(&mid_payload, format!("{}\n", rt_lib_sp.as_str())).unwrap();

    let top_cached_payload = payloads.join("top-cached-payload");
    fs::write(&top_cached_payload, format!("cached-top-payload-{uid}\n")).unwrap();

    let seed = [42u8; 32];
    let keypair = Ed25519KeyPair::from_seed_unchecked(&seed).unwrap();
    let cache = start_mock_binary_cache(
        "p606-cache-1",
        &keypair,
        vec![
            (rt_lib_sp.clone(), &rt_lib_file, vec![], None),
            (
                mid_out.clone(),
                &mid_payload,
                vec![rt_lib_sp.clone()],
                Some(mid_drv),
            ),
            (
                top_cached_out.clone(),
                &top_cached_payload,
                vec![rt_lib_sp.clone()],
                Some(top_cached_drv),
            ),
        ],
    );

    // 1. Top-level cache hit: substitutes `cachedTop` + `rt_lib_sp`, builds NOTHING locally!
    let cached_link = tmp.path().join("result-cached");
    let hit_build = cli()
        .current_dir(&proj)
        .env("NIX_RS_NATIVE", "eval,fetcher,store,build")
        .args([
            "build",
            "--store",
            &format!("local?root={}", store_root.display()),
            "--substituters",
            &cache.base_url,
            "--trusted-public-keys",
            &cache.pub_key,
            "--out-link",
            cached_link.to_str().unwrap(),
            "--print-out-paths",
            "path:.#cachedTop",
        ])
        .output()
        .unwrap();
    assert!(
        hit_build.status.success(),
        "cachedTop build failed:\n{}",
        String::from_utf8_lossy(&hit_build.stderr)
    );
    assert_eq!(
        String::from_utf8(hit_build.stdout).unwrap().trim(),
        top_cached_out.as_str()
    );
    assert_eq!(
        fs::read_to_string(&cached_link).unwrap(),
        format!("cached-top-payload-{uid}\n")
    );
    assert!(cache.narinfo_hits.load(Ordering::Relaxed) >= 2);
    assert!(cache.nar_hits.load(Ordering::Relaxed) >= 2);

    // Verify `path-info -r` sees both `cachedTop` and its transitive reference `rt_lib_sp` + signatures!
    let pi = cli()
        .args([
            "path-info",
            "--store",
            &format!("local?root={}", store_root.display()),
            "--json",
            "-r",
            top_cached_out.as_str(),
        ])
        .output()
        .unwrap();
    assert!(
        pi.status.success(),
        "path-info failed: {}",
        String::from_utf8_lossy(&pi.stderr)
    );
    let pi_json: Value = serde_json::from_slice(&pi.stdout).unwrap();
    assert!(pi_json.get(top_cached_out.as_str()).is_some());
    assert!(pi_json.get(rt_lib_sp.as_str()).is_some());

    // 2. Top-level cache miss + intermediate cache hit + local Linux sandbox fallback:
    //    `mixedTop` misses the cache -> substitutes `mid` (+ `rt_lib_sp` closure) ->
    //    never builds `leaf` or `mid` -> builds `mixedTop` locally inside sandbox!
    let mixed_link = tmp.path().join("result-mixed");
    let mixed_build = cli()
        .current_dir(&proj)
        .env("NIX_RS_NATIVE", "eval,fetcher,store,build")
        .args([
            "build",
            "--store",
            &format!("local?root={}", store_root.display()),
            "--substituters",
            &cache.base_url,
            "--trusted-public-keys",
            &cache.pub_key,
            "--out-link",
            mixed_link.to_str().unwrap(),
            "--print-out-paths",
            "path:.#mixedTop",
        ])
        .output()
        .unwrap();
    assert!(
        mixed_build.status.success(),
        "mixedTop build failed:\n{}",
        String::from_utf8_lossy(&mixed_build.stderr)
    );
    assert_eq!(
        String::from_utf8(mixed_build.stdout).unwrap().trim(),
        top_mixed_out.as_str()
    );
    assert_eq!(
        fs::read_to_string(&mixed_link).unwrap(),
        format!("built-from-substituted-mid:runtime-lib-payload-{uid}\n")
    );

    // 3. Offline second process run: a brand-new derivation consuming `mid` from local SQLite DB
    //    still mounts `mid`'s transitive runtime reference `rt_lib_sp` inside the sandbox!
    let consumer_link = tmp.path().join("result-consumer");
    let consumer_expr = format!(
        r#"derivation {{
  name = "consumer-{uid}";
  system = "x86_64-linux";
  builder = "/bin/sh";
  args = [ "-e" "-c" ''
    while IFS= read -r lib_path; do
      while IFS= read -r lib_val; do
        printf 'reopened:%s\n' "$lib_val" > "$out"
      done < "$lib_path"
    done < "{}"
  '' ];
  mid = builtins.storePath "{}";
}}"#,
        mid_out.as_str(),
        mid_out.as_str(),
    );
    let consumer_build = cli()
        .env("NIX_RS_NATIVE", "eval,fetcher,store,build")
        .args([
            "build",
            "--offline",
            "--impure",
            "--store",
            &format!("local?root={}", store_root.display()),
            "--out-link",
            consumer_link.to_str().unwrap(),
            "--expr",
            &consumer_expr,
        ])
        .output()
        .unwrap();
    assert!(
        consumer_build.status.success(),
        "offline reopened consumer build failed:\n{}",
        String::from_utf8_lossy(&consumer_build.stderr)
    );
    assert_eq!(
        fs::read_to_string(&consumer_link).unwrap(),
        format!("reopened:runtime-lib-payload-{uid}\n")
    );
}

#[test]
#[cfg(target_os = "linux")]
fn native_build_supports_file_expr_and_shadow_verify() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("file-proj");
    let cache = tmp.path().join("cache");
    fs::create_dir_all(&dir).unwrap();

    let uid = format!("p606-file-{}", std::process::id());
    fs::write(
        dir.join("pkg.nix"),
        format!(
            r#"{{ msg ? "default" }}:
derivation {{
  name = "file-pkg-{uid}";
  system = "x86_64-linux";
  builder = "/bin/sh";
  args = [ "-e" "-c" ''printf 'file-msg:%s\n' "$MSG" > "$out"'' ];
  MSG = msg;
}}
"#
        ),
    )
    .unwrap();

    // 1. `-f pkg.nix --argstr msg ...`
    let file_build = cli()
        .current_dir(&dir)
        .env("XDG_CACHE_HOME", &cache)
        .env("NIX_RS_NATIVE", "eval,fetcher,store,build")
        .args([
            "build",
            "--offline",
            "-f",
            "pkg.nix",
            "--argstr",
            "msg",
            "hello-from-file",
        ])
        .output()
        .unwrap();
    assert!(
        file_build.status.success(),
        "file build failed: {}",
        String::from_utf8_lossy(&file_build.stderr)
    );
    assert_eq!(
        fs::read_to_string(dir.join("result")).unwrap(),
        "file-msg:hello-from-file\n"
    );

    // 2. Shadow verification against upstream `nix build --no-link --print-out-paths`
    let nix_bin = Path::new("/run/current-system/sw/bin/nix");
    if nix_bin.is_file() {
        let flake_dir = tmp.path().join("shadow-flake");
        fs::create_dir_all(&flake_dir).unwrap();
        fs::write(
            flake_dir.join("flake.nix"),
            format!(
                r#"{{
  outputs = {{ self }}: {{
    packages.x86_64-linux.default = derivation {{
      name = "shadow-build-{uid}";
      system = "x86_64-linux";
      builder = "/bin/sh";
      args = [ "-c" "printf 'shadow-ok\n' > \"$out\"" ];
    }};
  }};
}}
"#
            ),
        )
        .unwrap();

        let shadow = Command::new(env!("CARGO_BIN_EXE_nix-rs"))
            .current_dir(&flake_dir)
            .env("XDG_CACHE_HOME", &cache)
            .env_remove("NIX_RS_NATIVE")
            .env("NIX_RS_SHADOW", "build")
            .env("NIX_RS_BOOTSTRAP_NIX", nix_bin)
            .args([
                "--extra-experimental-features",
                "nix-command flakes",
                "build",
                "--no-link",
                "--print-out-paths",
                &format!("path:{}", flake_dir.display()),
            ])
            .output()
            .unwrap();
        assert!(
            shadow.status.success(),
            "shadow build verification failed:\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&shadow.stdout),
            String::from_utf8_lossy(&shadow.stderr)
        );
        assert!(String::from_utf8(shadow.stdout)
            .unwrap()
            .trim()
            .starts_with("/nix/store/"));
    }
}

#[test]
fn build_cli_keeps_default_and_flake_installables_passthrough() {
    // Without NIX_RS_NATIVE=build, build attempts bootstrap nix.
    let out = cli()
        .args(["build", "/nix/store/0123456789abcdfghijklmnpqrsvwxyz-foo.drv"])
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("NIX_RS_BOOTSTRAP_NIX"));

    // Even with NIX_RS_NATIVE=build, registry flake installables stay passthrough.
    let out = cli()
        .env("NIX_RS_NATIVE", "build")
        .args(["build", "nixpkgs#hello"])
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("NIX_RS_BOOTSTRAP_NIX"));
}

#![forbid(unsafe_code)]
#![cfg_attr(
    test,
    allow(clippy::unwrap_used, clippy::expect_used, clippy::disallowed_types)
)]

use base64::{engine::general_purpose::STANDARD, Engine};
use ring::signature::{Ed25519KeyPair, KeyPair};
use serde_json::Value;
use std::collections::HashMap;
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc, Mutex,
};
use std::thread;

fn cli() -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_nix-rs"));
    cmd.env_remove("NIX_RS_SHADOW")
        .env_remove("NIX_RS_NATIVE")
        .env_remove("NIX_RS_TELEMETRY")
        .env_remove("NIX_RS_TELEMETRY_LOG")
        .env_remove("NIX_RS_SSH")
        .env("NIX_RS_BOOTSTRAP_NIX", "/does/not/exist");
    cmd
}

fn make_signing_key(dir: &Path) -> (PathBuf, String) {
    let seed = [99u8; 32];
    let kp = Ed25519KeyPair::from_seed_unchecked(&seed).unwrap();
    let mut raw = Vec::with_capacity(64);
    raw.extend_from_slice(&seed);
    raw.extend_from_slice(kp.public_key().as_ref());
    let sk_path = dir.join("cache-secret.key");
    fs::write(&sk_path, format!("cli-test-1:{}", STANDARD.encode(&raw))).unwrap();
    let pub_key = format!(
        "cli-test-1:{}",
        STANDARD.encode(kp.public_key().as_ref())
    );
    (sk_path, pub_key)
}

fn host_coreutils_store_path() -> Option<String> {
    let target = fs::canonicalize("/run/current-system/sw/bin/mkdir").ok()?;
    let s = target.to_str()?;
    let rest = s.strip_prefix("/nix/store/")?;
    let base = rest.split('/').next()?;
    Some(format!("/nix/store/{base}"))
}

fn coreutils_attr_and_flags() -> (String, Vec<&'static str>) {
    if let Some(cu) = host_coreutils_store_path() {
        (
            format!("PATH = \"${{builtins.storePath \"{cu}\"}}/bin\";"),
            vec!["--impure"],
        )
    } else {
        (
            "PATH = \"/usr/bin:/bin\";".to_owned(),
            vec!["--no-sandbox"],
        )
    }
}

#[test]
#[cfg(target_os = "linux")]
fn native_shell_provides_packages_propagated_bins_env_filters_and_exit_code() {
    let tmp = tempfile::tempdir().unwrap();
    let store_root = tmp.path().join("store");
    let flake_dir = tmp.path().join("flake");
    fs::create_dir_all(&flake_dir).unwrap();

    let (path_attr, extra_flags) = coreutils_attr_and_flags();
    let uid = format!("p607-shell-{}", std::process::id());
    fs::write(
        flake_dir.join("flake.nix"),
        format!(
            r#"{{
  outputs = {{ self }}:
  let
    prop = derivation {{
      name = "prop-tool-{uid}";
      system = "x86_64-linux";
      builder = "/bin/sh";
      {path_attr}
      args = [ "-e" "-c" ''
        mkdir -p "$out/bin"
        cat > "$out/bin/prop-say" <<'EOF'
#!/bin/sh
printf 'from-propagated:%s\n' "$1"
EOF
        chmod +x "$out/bin/prop-say"
      '' ];
    }};
    alpha = derivation {{
      name = "alpha-tool-{uid}";
      system = "x86_64-linux";
      builder = "/bin/sh";
      {path_attr}
      args = [ "-e" "-c" ''
        mkdir -p "$out/bin" "$out/nix-support"
        printf '%s\n' "$PROP" > "$out/nix-support/propagated-user-env-packages"
        cat > "$out/bin/alpha-hi" <<'EOF'
#!/bin/sh
printf 'alpha-ok\n'
EOF
        chmod +x "$out/bin/alpha-hi"
      '' ];
      PROP = prop;
    }};
    beta = derivation {{
      name = "beta-tool-{uid}";
      system = "x86_64-linux";
      builder = "/bin/sh";
      {path_attr}
      args = [ "-e" "-c" ''
        mkdir -p "$out/bin"
        cat > "$out/bin/beta-hi" <<'EOF'
#!/bin/sh
printf 'beta-ok\n'
EOF
        chmod +x "$out/bin/beta-hi"
      '' ];
    }};
  in {{
    packages.x86_64-linux = {{
      default = alpha;
      inherit alpha beta;
    }};
  }};
}}
"#
        ),
    )
    .unwrap();

    let store_arg = format!("local?root={}", store_root.display());
    let flake_ref = format!("path:{}", flake_dir.display());

    // 1. Multiple packages + propagated-user-env-packages + -u unset
    let out = cli()
        .env("NIX_RS_NATIVE", "build")
        .env("DROP_ME", "should-disappear")
        .env("KEEP_ME", "still-here")
        .arg("shell")
        .args(&extra_flags)
        .args([
            "--offline",
            "--store",
            &store_arg,
            "-u",
            "DROP_ME",
            &format!("{flake_ref}#alpha"),
            &format!("{flake_ref}#beta"),
            "-c",
            "sh",
            "-c",
            "alpha-hi && beta-hi && prop-say hello && printf 'KEEP=%s DROP=%s\n' \"$KEEP_ME\" \"${DROP_ME:-unset}\"",
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "nix-rs shell failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        String::from_utf8(out.stdout).unwrap(),
        "alpha-ok\nbeta-ok\nfrom-propagated:hello\nKEEP=still-here DROP=unset\n"
    );

    // 2. Direct binary lookup in newly realized `<out>/bin` with `-i` / `-k`
    let direct_cmd = cli()
        .env("NIX_RS_NATIVE", "build")
        .env("ALLOWED_VAR", "yes")
        .env("BLOCKED_VAR", "no")
        .arg("shell")
        .args(&extra_flags)
        .args([
            "--offline",
            "--store",
            &store_arg,
            "-i",
            "-k",
            "ALLOWED_VAR",
            &format!("{flake_ref}#beta"),
            "--command",
            "beta-hi",
        ])
        .output()
        .unwrap();
    assert!(
        direct_cmd.status.success(),
        "direct bin command failed: {}",
        String::from_utf8_lossy(&direct_cmd.stderr)
    );
    assert_eq!(String::from_utf8(direct_cmd.stdout).unwrap(), "beta-ok\n");

    // 3. Exact non-zero exit code propagation
    let exit_test = cli()
        .env("NIX_RS_NATIVE", "build")
        .arg("shell")
        .args(&extra_flags)
        .args([
            "--offline",
            "--store",
            &store_arg,
            &format!("{flake_ref}#beta"),
            "-c",
            "/bin/sh",
            "-c",
            "exit 42",
        ])
        .output()
        .unwrap();
    assert_eq!(exit_test.status.code(), Some(42));
}

#[test]
#[cfg(target_os = "linux")]
fn native_run_executes_flake_apps_main_program_pname_and_forwards_args() {
    let tmp = tempfile::tempdir().unwrap();
    let store_root = tmp.path().join("store");
    let flake_dir = tmp.path().join("flake");
    fs::create_dir_all(&flake_dir).unwrap();

    let (path_attr, extra_flags) = coreutils_attr_and_flags();
    let uid = format!("p607-run-{}", std::process::id());
    fs::write(
        flake_dir.join("flake.nix"),
        format!(
            r#"{{
  outputs = {{ self }}:
  let
    appPkg = derivation {{
      name = "app-pkg-{uid}";
      system = "x86_64-linux";
      builder = "/bin/sh";
      {path_attr}
      args = [ "-e" "-c" ''
        mkdir -p "$out/bin"
        cat > "$out/bin/custom-entry" <<'EOF'
#!/bin/sh
printf 'app-entry:%s|%s\n' "$1" "$2"
EOF
        chmod +x "$out/bin/custom-entry"
      '' ];
    }};
    mainProgPkg = (derivation {{
      name = "weird-pkg-1.0-{uid}";
      system = "x86_64-linux";
      builder = "/bin/sh";
      {path_attr}
      args = [ "-e" "-c" ''
        mkdir -p "$out/bin"
        cat > "$out/bin/chosen-bin" <<'EOF'
#!/bin/sh
printf 'mainProgram:%s\n' "$*"
EOF
        chmod +x "$out/bin/chosen-bin"
      '' ];
    }}) // {{ meta = {{ mainProgram = "chosen-bin"; }}; }};
    namedPkg = derivation {{
      name = "my-runner-2.3.4";
      system = "x86_64-linux";
      builder = "/bin/sh";
      {path_attr}
      args = [ "-e" "-c" ''
        mkdir -p "$out/bin"
        cat > "$out/bin/my-runner" <<'EOF'
#!/bin/sh
printf 'parsed-name:%s\n' "$1"
exit 17
EOF
        chmod +x "$out/bin/my-runner"
      '' ];
    }};
  in {{
    apps.x86_64-linux.default = {{
      type = "app";
      program = "${{appPkg}}/bin/custom-entry";
    }};
    packages.x86_64-linux = {{
      mainprog = mainProgPkg;
      named = namedPkg;
    }};
  }};
}}
"#
        ),
    )
    .unwrap();

    let store_arg = format!("local?root={}", store_root.display());
    let flake_ref = format!("path:{}", flake_dir.display());

    // 1. Default flake app (`apps.<system>.default`) with `--` forwarded flags/args
    let app_run = cli()
        .env("NIX_RS_NATIVE", "build")
        .arg("run")
        .args(&extra_flags)
        .args([
            "--offline",
            "--store",
            &store_arg,
            &flake_ref,
            "--",
            "--flag-a",
            "val-b",
        ])
        .output()
        .unwrap();
    assert!(
        app_run.status.success(),
        "nix-rs run app failed:\n{}",
        String::from_utf8_lossy(&app_run.stderr)
    );
    assert_eq!(
        String::from_utf8(app_run.stdout).unwrap(),
        "app-entry:--flag-a|val-b\n"
    );

    // 2. Package with `meta.mainProgram`
    let mp_run = cli()
        .env("NIX_RS_NATIVE", "build")
        .arg("run")
        .args(&extra_flags)
        .args([
            "--offline",
            "--store",
            &store_arg,
            &format!("{flake_ref}#mainprog"),
            "--",
            "one",
            "two",
        ])
        .output()
        .unwrap();
    assert!(
        mp_run.status.success(),
        "nix-rs run mainProgram failed:\n{}",
        String::from_utf8_lossy(&mp_run.stderr)
    );
    assert_eq!(
        String::from_utf8(mp_run.stdout).unwrap(),
        "mainProgram:one two\n"
    );

    // 3. Package falling back to `parseDrvName(name)` (`my-runner-2.3.4` -> `my-runner`) + non-zero exit
    let named_run = cli()
        .env("NIX_RS_NATIVE", "build")
        .arg("run")
        .args(&extra_flags)
        .args([
            "--offline",
            "--store",
            &store_arg,
            &format!("{flake_ref}#named"),
            "--",
            "argX",
        ])
        .output()
        .unwrap();
    assert_eq!(named_run.status.code(), Some(17));
    assert_eq!(
        String::from_utf8(named_run.stdout).unwrap(),
        "parsed-name:argX\n"
    );
}

#[test]
#[cfg(target_os = "linux")]
fn native_copy_supports_local_file_http_and_ssh_stores() {
    let tmp = tempfile::tempdir().unwrap();
    let src_store = tmp.path().join("src-store");
    let dst_local = tmp.path().join("dst-local");
    let file_cache = tmp.path().join("file-cache");
    let dst_from_file = tmp.path().join("dst-from-file");
    let dst_from_http = tmp.path().join("dst-from-http");
    let ssh_remote = tmp.path().join("ssh-remote");
    let dst_from_ssh = tmp.path().join("dst-from-ssh");
    let flake_dir = tmp.path().join("flake");
    fs::create_dir_all(&flake_dir).unwrap();

    let (path_attr, extra_flags) = coreutils_attr_and_flags();
    let uid = format!("p607-copy-{}", std::process::id());
    fs::write(
        flake_dir.join("flake.nix"),
        format!(
            r#"{{
  outputs = {{ self }}:
  let
    dep = derivation {{
      name = "copy-cli-dep-{uid}";
      system = "x86_64-linux";
      builder = "/bin/sh";
      args = [ "-e" "-c" ''printf 'dep-payload-{uid}\n' > "$out"'' ];
    }};
    app = derivation {{
      name = "copy-cli-app-{uid}";
      system = "x86_64-linux";
      builder = "/bin/sh";
      {path_attr}
      args = [ "-e" "-c" ''
        mkdir -p "$out/bin"
        printf 'ref=%s\n' "$DEP" > "$out/dep-ref"
        cat > "$out/bin/hello" <<EOF
#!/bin/sh
cat "$DEP"
EOF
        chmod +x "$out/bin/hello"
      '' ];
      DEP = dep;
    }};
  in {{
    packages.x86_64-linux.default = app;
  }};
}}
"#
        ),
    )
    .unwrap();

    let src_spec = format!("local?root={}", src_store.display());
    let flake_ref = format!("path:{}", flake_dir.display());

    // Build the 2-node closure into `src_store` natively
    let built = cli()
        .env("NIX_RS_NATIVE", "build")
        .arg("build")
        .args(&extra_flags)
        .args([
            "--offline",
            "--no-link",
            "--print-out-paths",
            "--store",
            &src_spec,
            &flake_ref,
        ])
        .output()
        .unwrap();
    assert!(
        built.status.success(),
        "build failed: {}",
        String::from_utf8_lossy(&built.stderr)
    );
    let app_sp = String::from_utf8(built.stdout).unwrap().trim().to_owned();

    // Verify closure in src_store has 2 paths (dep + app)
    let pi_src = cli()
        .args(["path-info", "--store", &src_spec, "-r", &app_sp])
        .output()
        .unwrap();
    assert!(pi_src.status.success());
    let src_closure: Vec<String> = String::from_utf8(pi_src.stdout)
        .unwrap()
        .lines()
        .map(str::to_owned)
        .collect();
    assert_eq!(src_closure.len(), 2, "expected dep + app closure");

    // 1. Copy Local -> Local (using default Native dispatch for `store` subsystem!)
    let dst_local_spec = format!("local?root={}", dst_local.display());
    let c1 = cli()
        .args(["copy", "--from", &src_spec, "--to", &dst_local_spec, &app_sp])
        .output()
        .unwrap();
    assert!(
        c1.status.success(),
        "local->local copy failed: {}",
        String::from_utf8_lossy(&c1.stderr)
    );
    let pi_dst = cli()
        .args(["path-info", "--store", &dst_local_spec, "-r", &app_sp])
        .output()
        .unwrap();
    assert!(pi_dst.status.success());
    assert_eq!(
        String::from_utf8(pi_dst.stdout).unwrap().lines().count(),
        2
    );

    // 2. Copy Local -> signed `file://` binary cache -> Local (with signature verification!)
    let (sk_path, pub_key) = make_signing_key(tmp.path());
    let file_cache_uri = format!(
        "file://{}?compression=zstd&secret-key={}",
        file_cache.display(),
        sk_path.display()
    );
    let c2_push = cli()
        .args([
            "copy",
            "--from",
            &src_spec,
            "--to",
            &file_cache_uri,
            &app_sp,
        ])
        .output()
        .unwrap();
    assert!(
        c2_push.status.success(),
        "local->file cache copy failed: {}",
        String::from_utf8_lossy(&c2_push.stderr)
    );

    let dst_file_spec = format!("local?root={}", dst_from_file.display());
    // Without matching trusted key, pull fails signature verification
    let c2_bad = cli()
        .args([
            "copy",
            "--from",
            &format!("file://{}", file_cache.display()),
            "--to",
            &dst_file_spec,
            "--trusted-public-keys",
            nix_rs_store::NIXOS_CACHE_KEY,
            &app_sp,
        ])
        .output()
        .unwrap();
    assert!(!c2_bad.status.success());

    // With matching trusted key, pull succeeds!
    let c2_pull = cli()
        .args([
            "copy",
            "--from",
            &format!("file://{}", file_cache.display()),
            "--to",
            &dst_file_spec,
            "--trusted-public-keys",
            &pub_key,
            &app_sp,
        ])
        .output()
        .unwrap();
    assert!(
        c2_pull.status.success(),
        "file cache->local copy failed: {}",
        String::from_utf8_lossy(&c2_pull.stderr)
    );
    let pi_file = cli()
        .args(["path-info", "--store", &dst_file_spec, "-r", &app_sp])
        .output()
        .unwrap();
    assert_eq!(
        String::from_utf8(pi_file.stdout).unwrap().lines().count(),
        2
    );

    // 3. Copy Local -> HTTP binary cache -> Local (PUT + GET with Ed25519 signature!)
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let http_base = format!("http://{addr}");
    let storage: Arc<Mutex<HashMap<String, Vec<u8>>>> = Arc::new(Mutex::new(HashMap::new()));
    let stop = Arc::new(AtomicBool::new(false));
    let s_storage = Arc::clone(&storage);
    let s_stop = Arc::clone(&stop);
    let server = thread::spawn(move || {
        while !s_stop.load(Ordering::Acquire) {
            let Ok((stream, _)) = listener.accept() else {
                break;
            };
            if s_stop.load(Ordering::Acquire) {
                break;
            }
            let storage = Arc::clone(&s_storage);
            thread::spawn(move || {
                let mut reader = BufReader::new(stream);
                let mut req_line = String::new();
                if reader.read_line(&mut req_line).unwrap_or(0) == 0 {
                    return;
                }
                let mut parts = req_line.split_whitespace();
                let method = parts.next().unwrap_or("").to_owned();
                let path = parts.next().unwrap_or("").to_owned();
                let mut len: usize = 0;
                loop {
                    let mut hdr = String::new();
                    if reader.read_line(&mut hdr).unwrap_or(0) == 0 || hdr == "\r\n" {
                        break;
                    }
                    if let Some((k, v)) = hdr.split_once(':') {
                        if k.trim().eq_ignore_ascii_case("content-length") {
                            len = v.trim().parse().unwrap_or(0);
                        }
                    }
                }
                let mut body = vec![0u8; len];
                if len > 0 {
                    let _ = reader.read_exact(&mut body);
                }
                let mut stream = reader.into_inner();
                match method.as_str() {
                    "PUT" => {
                        storage.lock().unwrap().insert(path, body);
                        let _ = stream.write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                        );
                    }
                    "HEAD" => {
                        if let Some(b) = storage.lock().unwrap().get(&path) {
                            let r = format!(
                                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                b.len()
                            );
                            let _ = stream.write_all(r.as_bytes());
                        } else {
                            let _ = stream.write_all(
                                b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                            );
                        }
                    }
                    "GET" => {
                        if let Some(b) = storage.lock().unwrap().get(&path).cloned() {
                            let r = format!(
                                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                b.len()
                            );
                            let _ = stream.write_all(r.as_bytes());
                            let _ = stream.write_all(&b);
                        } else {
                            let _ = stream.write_all(
                                b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                            );
                        }
                    }
                    _ => {}
                }
            });
        }
    });

    let http_push_uri = format!("{http_base}?secret-key={}", sk_path.display());
    let c3_push = cli()
        .args(["copy", "--from", &src_spec, "--to", &http_push_uri, &app_sp])
        .output()
        .unwrap();
    assert!(
        c3_push.status.success(),
        "local->http copy failed: {}",
        String::from_utf8_lossy(&c3_push.stderr)
    );

    let dst_http_spec = format!("local?root={}", dst_from_http.display());
    let c3_pull = cli()
        .args([
            "copy",
            "--from",
            &http_base,
            "--to",
            &dst_http_spec,
            "--trusted-public-keys",
            &pub_key,
            &app_sp,
        ])
        .output()
        .unwrap();
    assert!(
        c3_pull.status.success(),
        "http->local copy failed: {}",
        String::from_utf8_lossy(&c3_pull.stderr)
    );
    let pi_http = cli()
        .args(["path-info", "--store", &dst_http_spec, "-r", &app_sp])
        .output()
        .unwrap();
    assert_eq!(
        String::from_utf8(pi_http.stdout).unwrap().lines().count(),
        2
    );

    stop.store(true, Ordering::Release);
    let _ = std::net::TcpStream::connect(addr);
    let _ = server.join();

    // 4. Copy Local -> SSH (`ssh://mock-host`) -> Local via `nix-rs internal serve` (zero C++ nix!)
    let fake_ssh = tmp.path().join("fake-ssh.sh");
    let nix_rs_bin = env!("CARGO_BIN_EXE_nix-rs");
    fs::write(
        &fake_ssh,
        format!(
            r#"#!/bin/sh
# Parse ssh args: skip flags until "--", then host, then remote command
while [ "$#" -gt 0 ]; do
  if [ "$1" = "--" ]; then shift; break; fi
  case "$1" in
    -p|-i) shift 2 ;;
    *) shift ;;
  esac
done
host="$1"
shift
remote_cmd="$1"
# Rewrite `nix-store --serve ...` to `{nix_rs_bin} internal serve ...`
rest="${{remote_cmd#nix-store --serve}}"
eval "exec '{nix_rs_bin}' internal serve $rest"
"#
        ),
    )
    .unwrap();
    fs::set_permissions(&fake_ssh, fs::Permissions::from_mode(0o755)).unwrap();

    let ssh_uri = format!(
        "ssh://builder@mock-host?remote-store=local%3Froot%3D{}",
        ssh_remote.display()
    );
    let c4_push = cli()
        .env("NIX_RS_SSH", &fake_ssh)
        .args(["copy", "--from", &src_spec, "--to", &ssh_uri, &app_sp])
        .output()
        .unwrap();
    assert!(
        c4_push.status.success(),
        "local->ssh copy failed: {}",
        String::from_utf8_lossy(&c4_push.stderr)
    );

    let dst_ssh_spec = format!("local?root={}", dst_from_ssh.display());
    // Test `--stdin` pulling from SSH remote!
    let mut c4_child = cli()
        .env("NIX_RS_SSH", &fake_ssh)
        .args([
            "copy",
            "--from",
            &ssh_uri,
            "--to",
            &dst_ssh_spec,
            "--stdin",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    {
        let mut stdin = c4_child.stdin.take().unwrap();
        writeln!(stdin, "{app_sp}").unwrap();
    }
    let c4_pull = c4_child.wait_with_output().unwrap();
    assert!(
        c4_pull.status.success(),
        "ssh->local copy failed: {}",
        String::from_utf8_lossy(&c4_pull.stderr)
    );
    let pi_ssh = cli()
        .args(["path-info", "--store", &dst_ssh_spec, "-r", &app_sp])
        .output()
        .unwrap();
    assert_eq!(
        String::from_utf8(pi_ssh.stdout).unwrap().lines().count(),
        2
    );

    // 5. Unsupported scheme (`s3://`) falls back cleanly to Passthrough
    let s3_out = cli()
        .args(["copy", "--to", "s3://bucket", &app_sp])
        .output()
        .unwrap();
    assert!(!s3_out.status.success());
    assert!(String::from_utf8_lossy(&s3_out.stderr).contains("NIX_RS_BOOTSTRAP_NIX"));
}

#[test]
#[cfg(target_os = "linux")]
fn native_store_gc_cli_protects_live_roots_and_closures_and_sweeps_garbage() {
    let tmp = tempfile::tempdir().unwrap();
    let store_root = tmp.path().join("gc-store");
    let flake_dir = tmp.path().join("flake");
    fs::create_dir_all(&flake_dir).unwrap();

    let uid = format!("p607-gc-{}", std::process::id());
    fs::write(
        flake_dir.join("flake.nix"),
        format!(
            r#"{{
  outputs = {{ self }}:
  let
    shared = derivation {{
      name = "gc-shared-{uid}";
      system = "x86_64-linux";
      builder = "/bin/sh";
      args = [ "-e" "-c" ''printf 'shared-lib-{uid}\n' > "$out"'' ];
    }};
    liveApp = derivation {{
      name = "gc-live-app-{uid}";
      system = "x86_64-linux";
      builder = "/bin/sh";
      args = [ "-e" "-c" ''printf 'live-uses:%s\n' "$SHARED" > "$out"'' ];
      SHARED = shared;
    }};
    deadDep = derivation {{
      name = "gc-dead-dep-{uid}";
      system = "x86_64-linux";
      builder = "/bin/sh";
      args = [ "-e" "-c" ''printf 'dead-dep-{uid}\n' > "$out"'' ];
    }};
    deadApp = derivation {{
      name = "gc-dead-app-{uid}";
      system = "x86_64-linux";
      builder = "/bin/sh";
      args = [ "-e" "-c" ''printf 'dead-uses:%s:%s\n' "$DEAD" "$SHARED" > "$out"'' ];
      DEAD = deadDep;
      SHARED = shared;
    }};
  in {{
    packages.x86_64-linux = {{
      live = liveApp;
      dead = deadApp;
    }};
  }};
}}
"#
        ),
    )
    .unwrap();

    let store_spec = format!("local?root={}", store_root.display());
    let flake_ref = format!("path:{}", flake_dir.display());
    let live_link = tmp.path().join("result-live");

    // Build both `live` (with out-link) and `dead` (without out-link) into `store_root`
    let b_live = cli()
        .env("NIX_RS_NATIVE", "build")
        .args([
            "build",
            "--offline",
            "--store",
            &store_spec,
            "--out-link",
            live_link.to_str().unwrap(),
            "--print-out-paths",
            &format!("{flake_ref}#live"),
        ])
        .output()
        .unwrap();
    assert!(
        b_live.status.success(),
        "build live failed: {}",
        String::from_utf8_lossy(&b_live.stderr)
    );
    let live_sp = String::from_utf8(b_live.stdout).unwrap().trim().to_owned();

    let b_dead = cli()
        .env("NIX_RS_NATIVE", "build")
        .args([
            "build",
            "--offline",
            "--no-link",
            "--store",
            &store_spec,
            "--print-out-paths",
            &format!("{flake_ref}#dead"),
        ])
        .output()
        .unwrap();
    assert!(
        b_dead.status.success(),
        "build dead failed: {}",
        String::from_utf8_lossy(&b_dead.stderr)
    );
    let dead_sp = String::from_utf8(b_dead.stdout).unwrap().trim().to_owned();

    // Register `live_link` as an indirect GC root inside `store_root/nix/var/nix/gcroots/auto/`
    let auto_dir = store_root.join("nix/var/nix/gcroots/auto");
    fs::create_dir_all(&auto_dir).unwrap();
    symlink(&live_link, auto_dir.join("live-root")).unwrap();

    // Before GC: store has 4 valid paths (`shared`, `liveApp`, `deadDep`, `deadApp`)
    let before = cli()
        .args(["path-info", "--store", &store_spec, "--all"])
        .output()
        .unwrap();
    assert!(before.status.success());
    let before_paths: Vec<String> = String::from_utf8(before.stdout)
        .unwrap()
        .lines()
        .map(str::to_owned)
        .collect();
    assert_eq!(before_paths.len(), 4, "expected 4 paths before GC: {before_paths:?}");

    // Dry-run JSON check
    let dry = cli()
        .args(["store", "gc", "--store", &store_spec, "--dry-run", "--json"])
        .output()
        .unwrap();
    assert!(
        dry.status.success(),
        "gc dry-run failed: {}",
        String::from_utf8_lossy(&dry.stderr)
    );
    let dry_json: Value = serde_json::from_slice(&dry.stdout).unwrap();
    assert_eq!(dry_json["dryRun"], true);
    // Every evaluation also publishes its .drv files. GC sees these four
    // unregistered files in addition to the two unreachable build outputs.
    let dry_deleted = dry_json["deletedPaths"].as_array().unwrap();
    assert_eq!(dry_deleted.len(), 6);
    assert_eq!(dry_deleted.iter().filter(|p| p.as_str().unwrap().ends_with(".drv")).count(), 4);
    assert_eq!(dry_json["livePathCount"], 2);

    // Real GC run (default Native dispatch under `Subsystem::Store`!)
    let gc = cli()
        .args(["store", "gc", "--store", &store_spec, "--json"])
        .output()
        .unwrap();
    assert!(
        gc.status.success(),
        "store gc failed: {}",
        String::from_utf8_lossy(&gc.stderr)
    );
    let gc_json: Value = serde_json::from_slice(&gc.stdout).unwrap();
    assert_eq!(gc_json["dryRun"], false);
    let deleted: Vec<String> = gc_json["deletedPaths"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap().to_owned())
        .collect();
    assert_eq!(deleted.len(), 6);
    assert_eq!(deleted.iter().filter(|p| !p.ends_with(".drv")).count(), 2);
    assert!(dry_deleted.iter().all(|p| deleted.iter().any(|d| p == d)));
    assert!(deleted.contains(&dead_sp));
    assert!(!deleted.contains(&live_sp));

    // After GC: `liveApp` AND `shared` MUST still be valid in SQLite and present on disk!
    let after = cli()
        .args(["path-info", "--store", &store_spec, "--all"])
        .output()
        .unwrap();
    assert!(after.status.success());
    let after_paths: Vec<String> = String::from_utf8(after.stdout)
        .unwrap()
        .lines()
        .map(str::to_owned)
        .collect();
    assert_eq!(after_paths.len(), 2, "expected liveApp + shared to survive: {after_paths:?}");
    assert!(after_paths.contains(&live_sp));
    assert!(after_paths.iter().any(|p| p.contains("gc-shared-")));
    assert!(!after_paths.contains(&dead_sp));
    assert!(fs::read_to_string(&live_link).unwrap().contains("live-uses:"));

    // Delete the indirect root symlink (`result-live`) and run GC again -> all remaining 2 paths freed!
    fs::remove_file(&live_link).unwrap();
    let gc2 = cli()
        .args(["store", "gc", "--store", &store_spec])
        .output()
        .unwrap();
    assert!(
        gc2.status.success(),
        "second gc failed: {}",
        String::from_utf8_lossy(&gc2.stderr)
    );
    assert!(String::from_utf8_lossy(&gc2.stderr).contains("2 store paths deleted"));

    let empty = cli()
        .args(["path-info", "--store", &store_spec, "--all"])
        .output()
        .unwrap();
    assert!(empty.status.success());
    assert!(String::from_utf8(empty.stdout).unwrap().trim().is_empty());

    // `--max` combined with `--dry-run` must be rejected cleanly
    let bad = cli()
        .args([
            "store",
            "gc",
            "--store",
            &store_spec,
            "--dry-run",
            "--max",
            "1M",
        ])
        .output()
        .unwrap();
    assert!(!bad.status.success());
    assert!(String::from_utf8_lossy(&bad.stderr).contains("--max cannot be combined with --dry-run"));
}

#[test]
#[cfg(target_os = "linux")]
fn native_shell_and_run_support_direct_store_paths_and_copy_all() {
    let tmp = tempfile::tempdir().unwrap();
    let store_a = tmp.path().join("store-a");
    let store_b = tmp.path().join("store-b");
    let pkg_nix = tmp.path().join("pkg.nix");

    let (path_attr, extra_flags) = coreutils_attr_and_flags();
    let uid = format!("p607-direct-{}", std::process::id());
    fs::write(
        &pkg_nix,
        format!(
            r#"derivation {{
  name = "direct-tool-1.0-{uid}";
  system = "x86_64-linux";
  builder = "/bin/sh";
  {path_attr}
  args = [ "-e" "-c" ''
    mkdir -p "$out/bin"
    cat > "$out/bin/direct-tool" <<'EOF'
#!/bin/sh
printf 'direct-ok:%s\n' "$1"
EOF
    chmod +x "$out/bin/direct-tool"
  '' ];
}}
"#
        ),
    )
    .unwrap();

    let spec_a = format!("local?root={}", store_a.display());
    let spec_b = format!("local?root={}", store_b.display());

    // 1. `nix-rs run -f pkg.nix -- arg1`
    let run_file = cli()
        .env("NIX_RS_NATIVE", "build")
        .arg("run")
        .args(&extra_flags)
        .args([
            "--offline",
            "--store",
            &spec_a,
            "-f",
            pkg_nix.to_str().unwrap(),
            "--",
            "from-file",
        ])
        .output()
        .unwrap();
    assert!(
        run_file.status.success(),
        "run -f failed: {}",
        String::from_utf8_lossy(&run_file.stderr)
    );
    assert_eq!(
        String::from_utf8(run_file.stdout).unwrap(),
        "direct-ok:from-file\n"
    );

    // 2. `nix-rs copy --all --from store_a --to store_b`
    let copy_all = cli()
        .args(["copy", "--all", "--from", &spec_a, "--to", &spec_b])
        .output()
        .unwrap();
    assert!(
        copy_all.status.success(),
        "copy --all failed: {}",
        String::from_utf8_lossy(&copy_all.stderr)
    );
    let pi_b = cli()
        .args(["path-info", "--store", &spec_b, "--all"])
        .output()
        .unwrap();
    let sp = String::from_utf8(pi_b.stdout).unwrap().trim().to_owned();
    assert!(sp.contains("direct-tool-1.0-"));

    // 3. `nix-rs shell` and `nix-rs run` directly on the copied store path in `store_b`!
    let shell_direct = cli()
        .env("NIX_RS_NATIVE", "shell")
        .args([
            "shell",
            "--store",
            &spec_b,
            &sp,
            "-c",
            "direct-tool",
            "via-shell",
        ])
        .output()
        .unwrap();
    assert!(
        shell_direct.status.success(),
        "shell direct store path failed: {}",
        String::from_utf8_lossy(&shell_direct.stderr)
    );
    assert_eq!(
        String::from_utf8(shell_direct.stdout).unwrap(),
        "direct-ok:via-shell\n"
    );

    let run_direct = cli()
        .env("NIX_RS_NATIVE", "run")
        .args(["run", "--store", &spec_b, &sp, "--", "via-run"])
        .output()
        .unwrap();
    assert!(
        run_direct.status.success(),
        "run direct store path failed: {}",
        String::from_utf8_lossy(&run_direct.stderr)
    );
    assert_eq!(
        String::from_utf8(run_direct.stdout).unwrap(),
        "direct-ok:via-run\n"
    );
}


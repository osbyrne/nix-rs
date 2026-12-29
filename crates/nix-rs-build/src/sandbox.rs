//! Sandbox configuration, environment construction, NixOS `/bin/sh` discovery,
//! RAII temp-dir management, and platform dispatch.

#[cfg(target_os = "linux")]
#[path = "sandbox_linux.rs"]
mod linux;

#[cfg(any(target_os = "macos", test))]
#[forbid(unsafe_code)]
#[path = "sandbox_macos.rs"]
mod macos;

use crate::error::{BuildError, BuildResult};
use crate::store::{remove_dir_all_force, LocalBuildStore};
use nix_rs_core::{derivation::Derivation, Hash, StorePath};
use std::collections::{BTreeMap, BTreeSet};
#[cfg(target_os = "linux")]
use std::env;
use std::ffi::OsStr;
use std::fs;
#[cfg(target_os = "linux")]
use std::io::Write;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// Execution isolation mode for derivation builders.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SandboxMode {
    /// Full Linux namespace isolation (`CLONE_NEWUSER | CLONE_NEWNS | CLONE_NEWPID |
    /// CLONE_NEWNET | CLONE_NEWUTS | CLONE_NEWIPC`) with `pivot_root` and read-only
    /// bind-mounted store inputs.
    LinuxNamespaces,
    /// macOS Seatbelt policy enforced by /usr/bin/sandbox-exec.
    DarwinSeatbelt,
    /// Unsandboxed execution inside a clean private temporary build directory with
    /// scrubbed environment variables (explicit `--no-sandbox`).
    Disabled,
}

impl Default for SandboxMode {
    fn default() -> Self {
        #[cfg(target_os = "linux")]
        {
            Self::LinuxNamespaces
        }
        #[cfg(target_os = "macos")]
        {
            Self::DarwinSeatbelt
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        {
            Self::Disabled
        }
    }
}

/// An explicit host-to-sandbox path mapping (e.g. `/bin/sh=/nix/store/...-busybox`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SandboxPathMapping {
    pub target: PathBuf,
    pub source: PathBuf,
    pub read_only: bool,
}

/// Configuration for isolated derivation execution.
#[derive(Clone, Debug)]
pub struct SandboxConfig {
    pub mode: SandboxMode,
    /// Optional base directory for creating temporary chroot/build directories.
    /// Defaults to `std::env::temp_dir()`.
    pub work_dir: Option<PathBuf>,
    /// Linux working directory inside the chroot. macOS uses the private host path.
    pub sandbox_build_dir: String,
    /// Extra paths to expose. Seatbelt requires identical source and target paths.
    pub sandbox_paths: Vec<SandboxPathMapping>,
    /// Automatically discover `/bin/sh` from NixOS `sandbox-paths` or host `/bin/sh`
    /// (plus its store closure) when not explicitly mapped in `sandbox_paths`.
    pub auto_discover_sh: bool,
    /// Allow host networking for fixed-output derivations (`CLONE_NEWNET` is always
    /// enabled for non-fixed-output pure derivations).
    pub allow_network_for_fixed_output: bool,
    /// If true, keep the temporary sandbox/build directory on failure for debugging.
    /// Defaults to false so teardown is always clean.
    pub keep_failed: bool,
    /// Maximum captured build log bytes kept in memory (default: 16 MiB).
    pub max_log_bytes: usize,
}

impl Default for SandboxConfig {
    fn default() -> Self {
        Self {
            mode: SandboxMode::default(),
            work_dir: None,
            sandbox_build_dir: "/build".to_owned(),
            sandbox_paths: Vec::new(),
            auto_discover_sh: true,
            allow_network_for_fixed_output: false,
            keep_failed: false,
            max_log_bytes: 16 * 1024 * 1024,
        }
    }
}

/// Callback invoked for each captured build log line.
pub type LogLineCallback = Arc<dyn Fn(&StorePath, &str) + Send + Sync>;

/// Parameters for executing a single derivation inside the sandbox.
pub struct SandboxRequest<'a> {
    pub drv_path: &'a StorePath,
    pub drv: &'a Derivation,
    pub store: &'a LocalBuildStore,
    pub input_mounts: &'a BTreeMap<StorePath, PathBuf>,
    pub allocated_cores: usize,
    pub is_fixed_output: bool,
    pub timeout: Option<Duration>,
    pub max_silent_time: Option<Duration>,
    pub cancel: Arc<AtomicBool>,
    pub on_log_line: Option<LogLineCallback>,
}

/// RAII guard for temporary sandbox directories. Always cleans up on drop
/// (even on panic, timeout, or error) unless explicitly disarmed via `keep()`.
pub struct SandboxTempDir {
    root: PathBuf,
    keep: bool,
}

impl SandboxTempDir {
    pub fn create(base: Option<&Path>, tag: &str) -> BuildResult<Self> {
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let seq = SEQ.fetch_add(1, Ordering::Relaxed);
        let base_dir = base
            .map(PathBuf::from)
            .unwrap_or_else(std::env::temp_dir);
        fs::create_dir_all(&base_dir).map_err(|e| {
            BuildError::io(
                format!("creating sandbox base directory '{}'", base_dir.display()),
                e,
            )
        })?;
        let safe_tag: String = tag
            .chars()
            .map(|c| if c.is_ascii_alphanumeric() || c == '-' || c == '_' { c } else { '_' })
            .take(48)
            .collect();
        let dir = base_dir.join(format!(
            "nix-rs-build-{safe_tag}-{}-{seq}",
            std::process::id()
        ));
        fs::create_dir(&dir).map_err(|e| {
            BuildError::io(format!("creating sandbox directory '{}'", dir.display()), e)
        })?;
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).map_err(|e| {
            BuildError::io(
                format!("setting permissions on sandbox dir '{}'", dir.display()),
                e,
            )
        })?;
        Ok(Self {
            root: dir,
            keep: false,
        })
    }

    pub fn path(&self) -> &Path {
        &self.root
    }

    pub fn keep(&mut self) {
        self.keep = true;
    }
}

impl Drop for SandboxTempDir {
    fn drop(&mut self) {
        if !self.keep {
            let _ = remove_dir_all_force(&self.root);
        }
    }
}

/// Successful builder execution outcome holding the temporary directory guard
/// alive until the caller finishes verifying and publishing outputs.
pub struct SandboxOutcome {
    pub sandbox_store_dir: PathBuf,
    pub log: String,
    pub duration: Duration,
    pub _temp_guard: SandboxTempDir,
}

/// Execute a single derivation builder according to `config` and `req`.
pub fn run_builder(config: &SandboxConfig, req: &SandboxRequest<'_>) -> BuildResult<SandboxOutcome> {
    if req.drv.builder.starts_with(b"builtin:") {
        return Err(BuildError::UnsupportedDerivation {
            drv_path: req.drv_path.clone(),
            reason: format!(
                "builtin builder '{}' is not yet supported in local sandbox",
                String::from_utf8_lossy(&req.drv.builder)
            ),
        });
    }

    match config.mode {
        #[cfg(target_os = "linux")]
        SandboxMode::LinuxNamespaces => linux::run_in_linux_sandbox(config, req),
        #[cfg(not(target_os = "linux"))]
        SandboxMode::LinuxNamespaces => Err(BuildError::SandboxSetup {
            drv_path: req.drv_path.clone(),
            reason: "Linux namespace sandbox is only supported on Linux".into(),
        }),
        #[cfg(target_os = "macos")]
        SandboxMode::DarwinSeatbelt => run_staged(config, req, |root| {
            macos::command(config, req, root).map_err(|e| BuildError::SandboxSetup {
                drv_path: req.drv_path.clone(),
                reason: format!("preparing Seatbelt sandbox: {e}"),
            })
        }),
        #[cfg(not(target_os = "macos"))]
        SandboxMode::DarwinSeatbelt => Err(BuildError::SandboxSetup {
            drv_path: req.drv_path.clone(),
            reason: "Seatbelt sandbox is only supported on macOS".into(),
        }),
        SandboxMode::Disabled => run_staged(config, req, |_| {
            Ok(Command::new(OsStr::from_bytes(&req.drv.builder)))
        }),
    }
}

/// Build the clean, scrubbed Nix derivation environment variables, writing any
/// `passAsFile` and `__structuredAttrs` (`__json`) files into `host_build_dir`.
pub(crate) fn prepare_build_env(
    drv_path: &StorePath,
    drv: &Derivation,
    store_dir: &str,
    host_build_dir: &Path,
    sandbox_build_dir: &str,
    allocated_cores: usize,
) -> BuildResult<Vec<(Vec<u8>, Vec<u8>)>> {
    let mut env_map: BTreeMap<Vec<u8>, Vec<u8>> = BTreeMap::new();

    // Standard Nix scrubbed defaults.
    env_map.insert(b"PATH".to_vec(), b"/path-not-set".to_vec());
    env_map.insert(b"HOME".to_vec(), b"/homeless-shelter".to_vec());
    env_map.insert(b"NIX_STORE".to_vec(), store_dir.as_bytes().to_vec());
    env_map.insert(
        b"NIX_BUILD_CORES".to_vec(),
        allocated_cores.max(1).to_string().into_bytes(),
    );
    env_map.insert(
        b"NIX_BUILD_TOP".to_vec(),
        sandbox_build_dir.as_bytes().to_vec(),
    );
    env_map.insert(b"TMPDIR".to_vec(), sandbox_build_dir.as_bytes().to_vec());
    env_map.insert(b"TEMPDIR".to_vec(), sandbox_build_dir.as_bytes().to_vec());
    env_map.insert(b"TMP".to_vec(), sandbox_build_dir.as_bytes().to_vec());
    env_map.insert(b"TEMP".to_vec(), sandbox_build_dir.as_bytes().to_vec());
    env_map.insert(b"TERM".to_vec(), b"xterm-256color".to_vec());
    env_map.insert(b"NIX_LOG_FD".to_vec(), b"2".to_vec());

    // Parse passAsFile list if present.
    let mut pass_as_file: BTreeSet<Vec<u8>> = BTreeSet::new();
    if let Some(raw) = drv.env.get(&b"passAsFile"[..]) {
        if let Ok(s) = std::str::from_utf8(raw) {
            for name in s.split_ascii_whitespace() {
                pass_as_file.insert(name.as_bytes().to_vec());
            }
        }
    }

    for (k, v) in &drv.env {
        if k == b"__json" {
            // Structured attributes: write .attrs.json inside build dir.
            let json_host = host_build_dir.join(".attrs.json");
            fs::write(&json_host, v).map_err(|e| {
                BuildError::io(
                    format!("writing structured attrs '{}'", json_host.display()),
                    e,
                )
            })?;
            env_map.insert(
                b"NIX_ATTRS_JSON_FILE".to_vec(),
                format!("{sandbox_build_dir}/.attrs.json").into_bytes(),
            );
            continue;
        }

        if pass_as_file.contains(k) {
            let hash = Hash::sha256(k).to_base32();
            let file_name = format!(".attr-{hash}");
            let host_file = host_build_dir.join(&file_name);
            fs::write(&host_file, v).map_err(|e| {
                BuildError::io(
                    format!("writing passAsFile attribute '{}'", host_file.display()),
                    e,
                )
            })?;
            let mut path_key = k.clone();
            path_key.extend_from_slice(b"Path");
            env_map.insert(
                path_key,
                format!("{sandbox_build_dir}/{file_name}").into_bytes(),
            );
            continue;
        }

        env_map.insert(k.clone(), v.clone());
    }

    // Validate no embedded NUL bytes.
    for (k, v) in &env_map {
        if k.contains(&0) || v.contains(&0) {
            return Err(BuildError::SandboxSetup {
                drv_path: drv_path.clone(),
                reason: "derivation environment variable contains NUL byte".into(),
            });
        }
    }

    Ok(env_map.into_iter().collect())
}

/// Resolve extra sandbox path mappings (such as `/bin/sh`) plus any backing
/// store closure paths required to execute them inside an isolated chroot.
#[cfg(target_os = "linux")]
pub(crate) fn resolve_extra_sandbox_mounts(
    config: &SandboxConfig,
    store: &LocalBuildStore,
) -> (Vec<SandboxPathMapping>, BTreeMap<StorePath, PathBuf>) {
    let mut mappings = config.sandbox_paths.clone();
    let has_bin_sh = mappings
        .iter()
        .any(|m| m.target == Path::new("/bin/sh"));

    if config.auto_discover_sh && !has_bin_sh {
        if let Some(sh_source) = discover_sandbox_sh() {
            mappings.push(SandboxPathMapping {
                target: PathBuf::from("/bin/sh"),
                source: sh_source,
                read_only: true,
            });
        }
    }

    // Expand store closures for any sandbox path mapping that resides inside the store dir.
    let mut closure_roots = Vec::new();
    let store_prefix = format!("{}/", store.store_dir().trim_end_matches('/'));
    for m in &mappings {
        if let Some(sp) = extract_store_path_prefix(&m.source, store.store_dir(), &store_prefix) {
            closure_roots.push(sp);
        }
    }

    let extra_store_mounts = if closure_roots.is_empty() {
        BTreeMap::new()
    } else {
        store.compute_closure(closure_roots).unwrap_or_default()
    };

    (mappings, extra_store_mounts)
}

fn extract_store_path_prefix(
    path: &Path,
    store_dir: &str,
    store_prefix: &str,
) -> Option<StorePath> {
    let raw = path.to_str()?;
    let rest = raw.strip_prefix(store_prefix)?;
    let base = rest.split('/').next()?;
    StorePath::parse_in(store_dir, &format!("{store_dir}/{base}")).ok()
}

/// Discover `/bin/sh` for the Linux sandbox on NixOS:
/// 1. Check `NIX_CONFIG`, `/etc/nix/nix.conf`, and `/etc/nix/nix.custom.conf` for
///    `sandbox-paths` containing `/bin/sh=<source>`.
/// 2. Fall back to canonicalizing host `/bin/sh` (e.g. `/nix/store/...-bash/bin/bash`,
///    whose closure will be bind-mounted read-only into the sandbox).
#[cfg(target_os = "linux")]
fn discover_sandbox_sh() -> Option<PathBuf> {
    // 1. Check explicit sandbox-paths in Nix configuration.
    let mut configs = Vec::new();
    if let Ok(nix_cfg) = env::var("NIX_CONFIG") {
        configs.push(nix_cfg);
    }
    for path in ["/etc/nix/nix.conf", "/etc/nix/nix.custom.conf"] {
        if let Ok(content) = fs::read_to_string(path) {
            configs.push(content);
        }
    }
    for content in configs {
        for line in content.lines() {
            let trimmed = line.trim();
            if trimmed.starts_with('#') {
                continue;
            }
            let Some((key, val)) = trimmed.split_once('=') else {
                continue;
            };
            let key = key.trim();
            if key == "sandbox-paths" || key == "extra-sandbox-paths" {
                for entry in val.split_ascii_whitespace() {
                    let entry = entry.trim_end_matches('?');
                    if let Some(src) = entry.strip_prefix("/bin/sh=") {
                        let p = PathBuf::from(src);
                        if p.is_file() {
                            return Some(p);
                        }
                    }
                }
            }
        }
    }

    // 2. Fall back to host `/bin/sh` resolved to its real binary path.
    let host_sh = Path::new("/bin/sh");
    if let Ok(canon) = fs::canonicalize(host_sh) {
        if canon.is_file() {
            return Some(canon);
        }
    }
    if host_sh.is_file() {
        return Some(host_sh.to_path_buf());
    }
    None
}

/// Run builders that use host paths. The selected launcher must succeed
/// before spawning, so a failed Seatbelt setup cannot disable isolation.
fn run_staged(
    config: &SandboxConfig,
    req: &SandboxRequest<'_>,
    launcher: impl FnOnce(&Path) -> BuildResult<Command>,
) -> BuildResult<SandboxOutcome> {
    use std::io::Read;
    use std::os::unix::process::{CommandExt, ExitStatusExt};
    use std::process::Stdio;

    let start = Instant::now();
    let mut temp = SandboxTempDir::create(config.work_dir.as_deref(), req.drv_path.name())?;
    // Seatbelt evaluates resolved names (notably /var -> /private/var).
    let root = fs::canonicalize(temp.path())
        .map_err(|e| BuildError::io("resolving build directory", e))?;
    let build_dir = root.join("build");
    let store_staging = root.join("store");
    fs::create_dir_all(&build_dir)
        .map_err(|e| BuildError::io("creating build dir", e))?;
    fs::create_dir_all(&store_staging)
        .map_err(|e| BuildError::io("creating store staging dir", e))?;

    let build_dir_str = build_dir.to_string_lossy().into_owned();
    let mut env_pairs = prepare_build_env(
        req.drv_path,
        req.drv,
        req.store.store_dir(),
        &build_dir,
        &build_dir_str,
        req.allocated_cores,
    )?;

    // Point output env vars at our temporary staging store dir
    // so outputs don't collide with read-only `/nix/store`.
    for (out_name, out_spec) in &req.drv.outputs {
        let sp = match out_spec {
            nix_rs_core::derivation::Output::InputAddressed(p)
            | nix_rs_core::derivation::Output::Fixed { path: p, .. } => p,
            _ => continue,
        };
        let staged_out = store_staging.join(sp.base_name());
        let key = out_name.as_bytes().to_vec();
        let val = staged_out.as_os_str().as_bytes().to_vec();
        if let Some(entry) = env_pairs.iter_mut().find(|(k, _)| k == &key) {
            entry.1 = val;
        } else {
            env_pairs.push((key, val));
        }
    }

    let mut cmd = launcher(&root)?;
    for arg in &req.drv.args {
        cmd.arg(OsStr::from_bytes(arg));
    }
    cmd.env_clear();
    for (k, v) in &env_pairs {
        cmd.env(OsStr::from_bytes(k), OsStr::from_bytes(v));
    }
    cmd.current_dir(&build_dir);
    cmd.stdin(Stdio::null());
    cmd.stdout(Stdio::piped());
    cmd.stderr(Stdio::piped());
    // Put child in its own process group so timeout kills all descendants.
    cmd.process_group(0);

    let mut child = cmd.spawn().map_err(|e| BuildError::SandboxSetup {
        drv_path: req.drv_path.clone(),
        reason: format!(
            "failed to spawn builder '{}': {e}",
            String::from_utf8_lossy(&req.drv.builder)
        ),
    })?;
    let pid = child.id();

    // Drain stdout and stderr in background threads with shared log buffer.
    let shared_log = Arc::new(std::sync::Mutex::new(Vec::<u8>::new()));
    let last_activity = Arc::new(std::sync::Mutex::new(Instant::now()));
    let max_bytes = config.max_log_bytes;

    let spawn_reader = |mut pipe: Box<dyn Read + Send>,
                        log_buf: Arc<std::sync::Mutex<Vec<u8>>>,
                        activity: Arc<std::sync::Mutex<Instant>>,
                        drv_path: StorePath,
                        cb: Option<LogLineCallback>| {
        std::thread::spawn(move || {
            let mut buf = [0u8; 4096];
            let mut line_acc = Vec::new();
            while let Ok(n) = pipe.read(&mut buf) {
                if n == 0 {
                    break;
                }
                *activity.lock().unwrap_or_else(|e| e.into_inner()) = Instant::now();
                {
                    let mut g = log_buf.lock().unwrap_or_else(|e| e.into_inner());
                    let rem = max_bytes.saturating_sub(g.len());
                    if rem > 0 {
                        g.extend_from_slice(&buf[..n.min(rem)]);
                    }
                }
                if let Some(ref hook) = cb {
                    for &b in &buf[..n] {
                        if b == b'\n' {
                            hook(&drv_path, &String::from_utf8_lossy(&line_acc));
                            line_acc.clear();
                        } else {
                            line_acc.push(b);
                        }
                    }
                }
            }
            if let Some(ref hook) = cb {
                if !line_acc.is_empty() {
                    hook(&drv_path, &String::from_utf8_lossy(&line_acc));
                }
            }
        })
    };

    let t_out = child.stdout.take().map(|p| {
        spawn_reader(
            Box::new(p),
            Arc::clone(&shared_log),
            Arc::clone(&last_activity),
            req.drv_path.clone(),
            req.on_log_line.clone(),
        )
    });
    let t_err = child.stderr.take().map(|p| {
        spawn_reader(
            Box::new(p),
            Arc::clone(&shared_log),
            Arc::clone(&last_activity),
            req.drv_path.clone(),
            req.on_log_line.clone(),
        )
    });

    let status = loop {
        if req.cancel.load(Ordering::Relaxed) {
            kill_process_tree(pid);
            let _ = child.wait();
            if let Some(t) = t_out {
                let _ = t.join();
            }
            if let Some(t) = t_err {
                let _ = t.join();
            }
            return Err(BuildError::Cancelled {
                drv_path: req.drv_path.clone(),
            });
        }
        if let Some(limit) = req.timeout {
            if start.elapsed() >= limit {
                kill_process_tree(pid);
                let _ = child.wait();
                if let Some(t) = t_out {
                    let _ = t.join();
                }
                if let Some(t) = t_err {
                    let _ = t.join();
                }
                let log = String::from_utf8_lossy(
                    &shared_log.lock().unwrap_or_else(|e| e.into_inner()),
                )
                .into_owned();
                if config.keep_failed {
                    temp.keep();
                }
                return Err(BuildError::TimedOut {
                    drv_path: req.drv_path.clone(),
                    timeout: limit,
                    silent: false,
                    log,
                });
            }
        }
        if let Some(silent_limit) = req.max_silent_time {
            let idle = last_activity
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .elapsed();
            if idle >= silent_limit {
                kill_process_tree(pid);
                let _ = child.wait();
                if let Some(t) = t_out {
                    let _ = t.join();
                }
                if let Some(t) = t_err {
                    let _ = t.join();
                }
                let log = String::from_utf8_lossy(
                    &shared_log.lock().unwrap_or_else(|e| e.into_inner()),
                )
                .into_owned();
                if config.keep_failed {
                    temp.keep();
                }
                return Err(BuildError::TimedOut {
                    drv_path: req.drv_path.clone(),
                    timeout: silent_limit,
                    silent: true,
                    log,
                });
            }
        }
        match child.try_wait() {
            Ok(Some(st)) => break st,
            Ok(None) => std::thread::sleep(Duration::from_millis(20)),
            Err(e) => {
                return Err(BuildError::io("waiting for builder", e));
            }
        }
    };

    if let Some(t) = t_out {
        let _ = t.join();
    }
    if let Some(t) = t_err {
        let _ = t.join();
    }

    let log = String::from_utf8_lossy(&shared_log.lock().unwrap_or_else(|e| e.into_inner()))
        .into_owned();
    if !status.success() {
        if config.keep_failed {
            temp.keep();
        }
        return Err(BuildError::BuilderFailed {
            drv_path: req.drv_path.clone(),
            exit_code: status.code(),
            signal: status.signal(),
            log,
        });
    }

    Ok(SandboxOutcome {
        sandbox_store_dir: store_staging,
        log,
        duration: start.elapsed(),
        _temp_guard: temp,
    })
}

/// Send `SIGKILL` to the builder's process group and process via safe `rustix` wrappers.
fn kill_process_tree(raw_pid: u32) {
    if let Some(pid) = i32::try_from(raw_pid)
        .ok()
        .and_then(rustix::process::Pid::from_raw)
    {
        let _ = rustix::process::kill_process_group(pid, rustix::process::Signal::KILL);
        let _ = rustix::process::kill_process(pid, rustix::process::Signal::KILL);
    }
}

/// Write standard Nix `/etc/{passwd,group,hosts}` into `chroot_etc`.
#[cfg(target_os = "linux")]
pub(crate) fn write_sandbox_etc(chroot_etc: &Path, uid: u32, gid: u32) -> BuildResult<()> {
    fs::create_dir_all(chroot_etc)
        .map_err(|e| BuildError::io("creating sandbox /etc", e))?;
    let passwd = format!(
        "root:x:0:0:Nix build user:/build:/noshell\n\
         nixbld:x:{uid}:{gid}:Nix build user:/build:/noshell\n\
         nobody:x:65534:65534:Nobody:/:/noshell\n"
    );
    let group = format!(
        "root:x:0:\n\
         nixbld:!:{gid}:\n\
         nogroup:x:65534:\n"
    );
    let hosts = "127.0.0.1 localhost\n::1 localhost\n";

    for (name, content) in [("passwd", passwd.as_str()), ("group", group.as_str()), ("hosts", hosts)] {
        let p = chroot_etc.join(name);
        let mut f = fs::File::create(&p)
            .map_err(|e| BuildError::io(format!("creating sandbox /etc/{name}"), e))?;
        f.write_all(content.as_bytes())
            .map_err(|e| BuildError::io(format!("writing sandbox /etc/{name}"), e))?;
    }
    Ok(())
}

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
use rustix::io::Errno;
use rustix::process::{kill_process, kill_process_group, waitpid, Pid, Signal, WaitOptions};
use std::collections::{BTreeMap, BTreeSet};
#[cfg(target_os = "linux")]
use std::env;
use std::ffi::OsStr;
use std::fs;
use std::io;
#[cfg(target_os = "linux")]
use std::io::Write;
use std::os::fd::{AsFd, BorrowedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// Execution isolation mode for derivation builders.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Default)]
pub enum SandboxMode {
    /// Full Linux namespace isolation (`CLONE_NEWUSER | CLONE_NEWNS | CLONE_NEWPID |
    /// CLONE_NEWNET | CLONE_NEWUTS | CLONE_NEWIPC`) with `pivot_root` and read-only
    /// bind-mounted store inputs.
    #[cfg_attr(target_os = "linux", default)]
    LinuxNamespaces,
    /// macOS Seatbelt policy enforced by /usr/bin/sandbox-exec.
    #[cfg_attr(target_os = "macos", default)]
    DarwinSeatbelt,
    /// Unsandboxed execution inside a clean private temporary build directory with
    /// scrubbed environment variables (explicit `--no-sandbox`).
    #[cfg_attr(not(any(target_os = "linux", target_os = "macos")), default)]
    Disabled,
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
#[must_use]
pub struct SandboxTempDir {
    root: PathBuf,
    keep: bool,
}

impl SandboxTempDir {
    pub fn create(base: Option<&Path>, tag: &str) -> BuildResult<Self> {
        let base = base.map(PathBuf::from).unwrap_or_else(std::env::temp_dir);
        fs::create_dir_all(&base).map_err(|e| BuildError::io("creating sandbox base", e))?;
        let tag: String = tag
            .chars()
            .filter(char::is_ascii_alphanumeric)
            .take(48)
            .collect();
        Self::private_in(&base, &format!("nix-rs-build-{tag}-"))
    }

    pub(crate) fn private_in(base: &Path, prefix: &str) -> BuildResult<Self> {
        // Set the mode at mkdir time. Take over cleanup so sealed and mode-000
        // trees also get removed by the store's force-removal implementation.
        let root = tempfile::Builder::new()
            .prefix(prefix)
            .permissions(fs::Permissions::from_mode(0o700))
            .tempdir_in(base)
            .map_err(|e| BuildError::io("creating private build directory", e))?
            .keep();
        Ok(Self { root, keep: false })
    }

    pub fn path(&self) -> &Path {
        &self.root
    }

    pub(crate) fn close(mut self) -> io::Result<()> {
        match remove_dir_all_force(&self.root) {
            Ok(()) => (),
            Err(e) if e.kind() == io::ErrorKind::NotFound => (),
            Err(e) => return Err(e),
        }
        self.keep = true;
        match fs::symlink_metadata(&self.root) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e),
            Ok(_) => Err(io::Error::other("staging directory survived cleanup")),
        }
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
#[must_use]
pub struct SandboxOutcome {
    pub sandbox_store_dir: PathBuf,
    pub log: String,
    pub duration: Duration,
    pub _temp_guard: SandboxTempDir,
}

/// Execute a single derivation builder according to `config` and `req`.
pub fn run_builder(
    config: &SandboxConfig,
    req: &SandboxRequest<'_>,
) -> BuildResult<SandboxOutcome> {
    if req.drv.builder.starts_with(b"builtin:") {
        return Err(Box::new(BuildError::UnsupportedDerivation {
            drv_path: req.drv_path.clone(),
            reason: format!(
                "builtin builder '{}' is not yet supported in local sandbox",
                String::from_utf8_lossy(&req.drv.builder)
            ),
        }));
    }

    match config.mode {
        #[cfg(target_os = "linux")]
        SandboxMode::LinuxNamespaces => linux::run_in_linux_sandbox(config, req),
        #[cfg(not(target_os = "linux"))]
        SandboxMode::LinuxNamespaces => Err(Box::new(BuildError::SandboxSetup {
            drv_path: req.drv_path.clone(),
            reason: "Linux namespace sandbox is only supported on Linux".into(),
        })),
        #[cfg(target_os = "macos")]
        SandboxMode::DarwinSeatbelt => run_staged(config, req, |root| {
            macos::command(config, req, root).map_err(|e| {
                Box::new(BuildError::SandboxSetup {
                    drv_path: req.drv_path.clone(),
                    reason: format!("preparing Seatbelt sandbox: {e}"),
                })
            })
        }),
        #[cfg(not(target_os = "macos"))]
        SandboxMode::DarwinSeatbelt => Err(Box::new(BuildError::SandboxSetup {
            drv_path: req.drv_path.clone(),
            reason: "Seatbelt sandbox is only supported on macOS".into(),
        })),
        SandboxMode::Disabled => run_staged(config, req, |_| {
            Ok(Command::new(OsStr::from_bytes(&req.drv.builder)))
        }),
    }
}

struct BuildEnv {
    vars: BTreeMap<Vec<u8>, Vec<u8>>,
    args: Vec<Vec<u8>>,
}

/// Replace logical and placeholder output paths in arbitrary bytes. Match the
/// longest key first so a sibling name that extends another path wins.
fn rewrite(mut data: &[u8], replacements: &[(String, String)]) -> Vec<u8> {
    let mut result = Vec::with_capacity(data.len());
    while let Some(pos) = data.iter().position(|&b| b == b'/') {
        result.extend_from_slice(&data[..pos]);
        data = &data[pos..];
        if let Some((from, to)) = replacements
            .iter()
            .find(|(from, _)| data.starts_with(from.as_bytes()))
        {
            result.extend_from_slice(to.as_bytes());
            data = &data[from.len()..];
        } else {
            result.push(b'/');
            data = &data[1..];
        }
    }
    result.extend_from_slice(data);
    result
}

fn rewrite_json(value: &mut serde_json::Value, replacements: &[(String, String)]) {
    use serde_json::Value;
    match value {
        Value::String(s) => {
            *s = String::from_utf8(rewrite(s.as_bytes(), replacements))
                .unwrap_or_else(|_| unreachable!("UTF-8 path substitution"));
        }
        Value::Array(values) => values
            .iter_mut()
            .for_each(|v| rewrite_json(v, replacements)),
        Value::Object(map) => map.values_mut().for_each(|v| rewrite_json(v, replacements)),
        _ => {}
    }
}

fn prepare_build_env(
    req: &SandboxRequest<'_>,
    host_build_dir: &Path,
    sandbox_build_dir: &str,
    staging: Option<&Path>,
) -> BuildResult<BuildEnv> {
    let drv = req.drv;
    let invalid = |reason: String| BuildError::SandboxSetup {
        drv_path: req.drv_path.clone(),
        reason,
    };
    let mut outputs = BTreeMap::new();
    let mut replacements = Vec::new();
    for (name, spec) in &drv.outputs {
        let Some(sp) = spec.fixed_path() else {
            continue;
        };
        let path = match staging {
            Some(root) => root
                .join(sp.base_name())
                .into_os_string()
                .into_string()
                .map_err(|_| invalid("non-UTF-8 staged output path".into()))?,
            None => sp.as_str().to_owned(),
        };
        if path != sp.as_str() {
            replacements.push((sp.as_str().to_owned(), path.clone()));
        }
        replacements.push((nix_rs_core::placeholder(name), path.clone()));
        outputs.insert(name.clone(), path);
    }
    replacements.sort_by_key(|(from, _)| std::cmp::Reverse(from.len()));
    let mut vars = BTreeMap::new();
    let mut files = BTreeMap::new();
    let pass_as_file: BTreeSet<_> = drv
        .env
        .get(b"passAsFile".as_slice())
        .into_iter()
        .flat_map(|v| v.split(u8::is_ascii_whitespace))
        .filter(|n| !n.is_empty())
        .collect();
    for (key, raw) in &drv.env {
        if key == b"__json" {
            let mut parsed: serde_json::Value = serde_json::from_slice(raw)
                .map_err(|e| invalid(format!("invalid structured attributes: {e}")))?;
            rewrite_json(&mut parsed, &replacements);
            let obj = parsed
                .as_object_mut()
                .ok_or_else(|| invalid("expected structured attribute object".into()))?;
            if obj.contains_key("outputs") {
                obj.insert("outputs".into(), serde_json::json!(outputs));
            }
            let shell = crate::attrs::render_structured_attrs_sh(&parsed, &outputs);
            for (env, name, bytes) in [
                (
                    "NIX_ATTRS_JSON_FILE",
                    ".attrs.json",
                    parsed.to_string().into_bytes(),
                ),
                ("NIX_ATTRS_SH_FILE", ".attrs.sh", shell.into_bytes()),
            ] {
                fs::write(host_build_dir.join(name), bytes)
                    .map_err(|e| BuildError::io(format!("writing {name}"), e))?;
                files.insert(
                    env.as_bytes().to_vec(),
                    format!("{sandbox_build_dir}/{name}").into_bytes(),
                );
            }
            continue;
        }
        let value = rewrite(raw, &replacements);
        if pass_as_file.contains(key.as_slice()) {
            let name = format!(".attr-{}", Hash::sha256(key).to_base32());
            fs::write(host_build_dir.join(&name), value)
                .map_err(|e| BuildError::io("writing passAsFile", e))?;
            let mut path_key = key.clone();
            path_key.extend_from_slice(b"Path");
            files.insert(path_key, format!("{sandbox_build_dir}/{name}").into_bytes());
        } else {
            vars.insert(key.clone(), value);
        }
    }
    // Ordinary defaults may be overridden by the derivation. Generated
    // file names, output paths and builder-controlled settings take precedence.
    for (key, value) in [
        ("PATH", "/path-not-set"),
        ("HOME", "/homeless-shelter"),
        ("TERM", "xterm-256color"),
    ] {
        vars.entry(key.as_bytes().to_vec())
            .or_insert_with(|| value.as_bytes().to_vec());
    }
    vars.extend(files);
    for (name, path) in outputs {
        vars.insert(name.into_bytes(), path.into_bytes());
    }
    for key in ["NIX_BUILD_TOP", "TMPDIR", "TEMPDIR", "TMP", "TEMP"] {
        vars.insert(
            key.as_bytes().to_vec(),
            sandbox_build_dir.as_bytes().to_vec(),
        );
    }
    vars.insert(
        b"NIX_STORE".to_vec(),
        req.store.store_dir().as_bytes().to_vec(),
    );
    vars.insert(
        b"NIX_BUILD_CORES".to_vec(),
        req.allocated_cores.max(1).to_string().into_bytes(),
    );
    vars.insert(b"NIX_LOG_FD".to_vec(), b"2".to_vec());
    for (key, value) in &vars {
        if key.is_empty() || key.contains(&b'=') || key.contains(&0) || value.contains(&0) {
            return Err(Box::new(invalid(
                "invalid builder environment key or NUL in value".into(),
            )));
        }
    }
    let args = drv
        .args
        .iter()
        .map(|arg| rewrite(arg, &replacements))
        .collect();
    Ok(BuildEnv { vars, args })
}

/// Resolve extra sandbox path mappings (such as `/bin/sh`) plus any backing
/// store closure paths required to execute them inside an isolated chroot.
#[cfg(target_os = "linux")]
pub(crate) fn resolve_extra_sandbox_mounts(
    config: &SandboxConfig,
    store: &LocalBuildStore,
) -> BuildResult<(Vec<SandboxPathMapping>, BTreeMap<StorePath, PathBuf>)> {
    let mut mappings = config.sandbox_paths.clone();
    let has_bin_sh = mappings.iter().any(|m| m.target == Path::new("/bin/sh"));

    if config.auto_discover_sh && !has_bin_sh {
        if let Some(sh_source) =
            discover_sandbox_sh().map_err(|e| BuildError::io("locating sandbox shell", e))?
        {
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
        store.compute_closure(closure_roots)?
    };

    Ok((mappings, extra_store_mounts))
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
fn discover_sandbox_sh() -> io::Result<Option<PathBuf>> {
    // 1. Check explicit sandbox-paths in Nix configuration.
    let mut configs = Vec::new();
    if let Ok(nix_cfg) = env::var("NIX_CONFIG") {
        configs.push(nix_cfg);
    }
    for path in ["/etc/nix/nix.conf", "/etc/nix/nix.custom.conf"] {
        match fs::read_to_string(path) {
            Ok(content) => configs.push(content),
            Err(e) if e.kind() == io::ErrorKind::NotFound => (),
            Err(e) => return Err(e),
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
                            return Ok(Some(p));
                        }
                    }
                }
            }
        }
    }

    // 2. Fall back to host `/bin/sh` resolved to its real binary path.
    let host_sh = Path::new("/bin/sh");
    match fs::canonicalize(host_sh) {
        Ok(canon) => Ok(fs::metadata(&canon)?.is_file().then_some(canon)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

/// Run builders that use host paths. The selected launcher must succeed
/// before spawning, so a failed Seatbelt setup cannot disable isolation.
fn run_staged(
    config: &SandboxConfig,
    req: &SandboxRequest<'_>,
    launcher: impl FnOnce(&Path) -> BuildResult<Command>,
) -> BuildResult<SandboxOutcome> {
    use std::os::unix::process::CommandExt;
    use std::process::Stdio;

    let start = Instant::now();
    let mut temp = SandboxTempDir::create(config.work_dir.as_deref(), req.drv_path.name())?;
    // Seatbelt evaluates resolved names (notably /var -> /private/var).
    let root = fs::canonicalize(temp.path())
        .map_err(|e| BuildError::io("resolving build directory", e))?;
    let build_dir = root.join("build");
    let store_staging = root.join("store");
    fs::create_dir_all(&build_dir).map_err(|e| BuildError::io("creating build dir", e))?;
    fs::create_dir_all(&store_staging)
        .map_err(|e| BuildError::io("creating store staging dir", e))?;

    let build_dir_str = build_dir.to_string_lossy().into_owned();
    let env = prepare_build_env(req, &build_dir, &build_dir_str, Some(&store_staging))?;
    let mut cmd = launcher(&root)?;
    for arg in &env.args {
        cmd.arg(OsStr::from_bytes(arg));
    }
    cmd.env_clear();
    for (k, v) in &env.vars {
        cmd.env(OsStr::from_bytes(k), OsStr::from_bytes(v));
    }
    cmd.current_dir(&build_dir);
    cmd.stdin(Stdio::null());
    cmd.process_group(0);
    let (reader, pid) = {
        let _fork = FORK_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let (reader, writer) =
            io::pipe().map_err(|e| BuildError::io("creating build log pipe", e))?;
        nonblocking(&reader)?;
        cmd.stdout(
            writer
                .try_clone()
                .map_err(|e| BuildError::io("duplicating log pipe", e))?,
        );
        cmd.stderr(writer);
        let spawned = cmd.spawn();
        drop(cmd);
        let child = spawned.map_err(|e| BuildError::SandboxSetup {
            drv_path: req.drv_path.clone(),
            reason: format!(
                "failed to spawn builder '{}': {e}",
                String::from_utf8_lossy(&req.drv.builder)
            ),
        })?;
        (
            reader,
            i32::try_from(child.id())
                .ok()
                .and_then(Pid::from_raw)
                .unwrap_or_else(|| unreachable!("invalid child process ID")),
        )
    };
    let (status, log) =
        monitor(req, config, start, pid, reader.as_fd(), true).inspect_err(|_| {
            if config.keep_failed {
                temp.keep();
            }
        })?;
    if status.exit_status() != Some(0) {
        if config.keep_failed {
            temp.keep();
        }
        return Err(Box::new(BuildError::BuilderFailed {
            drv_path: req.drv_path.clone(),
            exit_code: status.exit_status(),
            signal: status.terminating_signal(),
            log,
        }));
    }

    Ok(SandboxOutcome {
        sandbox_store_dir: store_staging,
        log,
        duration: start.elapsed(),
        _temp_guard: temp,
    })
}

/// Serialize creation of pipe writers through their last close in the parent.
/// No child may touch this mutex, including dropping its guard after fork.
static FORK_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

struct LogCollector<'a> {
    req: &'a SandboxRequest<'a>,
    start: Instant,
    last_activity: AtomicU64,
    limit: usize,
    captured: Vec<u8>,
    line: Vec<u8>,
}

impl<'a> LogCollector<'a> {
    fn new(req: &'a SandboxRequest<'a>, start: Instant, limit: usize) -> Self {
        Self {
            req,
            start,
            limit,
            captured: Vec::new(),
            line: Vec::new(),
            last_activity: AtomicU64::new(start.elapsed().as_nanos() as u64),
        }
    }

    fn emit(&mut self) {
        if let Some(hook) = &self.req.on_log_line {
            hook(self.req.drv_path, &String::from_utf8_lossy(&self.line));
        }
        self.line.clear();
    }

    fn append(&mut self, data: &[u8]) {
        self.last_activity
            .store(self.start.elapsed().as_nanos() as u64, Ordering::Relaxed);
        let n = data.len().min(self.limit - self.captured.len());
        self.captured.extend_from_slice(&data[..n]);
        if self.req.on_log_line.is_some() {
            for part in data.split_inclusive(|&b| b == b'\n') {
                let body = part.strip_suffix(b"\n").unwrap_or(part);
                let n = body.len().min(self.limit - self.line.len());
                self.line.extend_from_slice(&body[..n]);
                if body.len() < part.len() {
                    self.emit();
                }
            }
        }
    }

    // Bound each drain so continuous output cannot starve cancellation or reaping.
    fn drain(&mut self, fd: BorrowedFd<'_>, batches: usize) -> io::Result<bool> {
        let mut buf = [0; 16384];
        for _ in 0..batches {
            match rustix::io::read(fd, &mut buf) {
                Ok(0) => return Ok(true),
                Ok(n) => self.append(&buf[..n]),
                Err(Errno::INTR) => continue,
                Err(Errno::WOULDBLOCK) => break,
                Err(e) => return Err(e.into()),
            }
        }
        Ok(false)
    }

    fn finish(mut self) -> String {
        if !self.line.is_empty() {
            self.emit();
        }
        String::from_utf8_lossy(&self.captured).into_owned()
    }
}

fn nonblocking(fd: impl AsFd) -> BuildResult<()> {
    use rustix::fs::{fcntl_getfl, fcntl_setfl, OFlags};
    fcntl_getfl(&fd)
        .and_then(|flags| fcntl_setfl(fd, flags | OFlags::NONBLOCK))
        .map_err(|e| Box::new(BuildError::io("setting nonblocking pipe", e.into())))
}

fn kill_and_reap(pid: Pid) {
    let _ = kill_process_group(pid, Signal::KILL);
    let _ = kill_process(pid, Signal::KILL);
    while let Err(Errno::INTR) = waitpid(Some(pid), WaitOptions::empty()) {}
}

/// A single reader owns both streams. Reap independently of EOF, since even
/// a descendant that starts a new session can retain the writer indefinitely.
fn monitor(
    req: &SandboxRequest<'_>,
    config: &SandboxConfig,
    start: Instant,
    pid: Pid,
    pipe: BorrowedFd<'_>,
    staged: bool,
) -> BuildResult<(rustix::process::WaitStatus, String)> {
    use rustix::event::{poll, PollFd, PollFlags, Timespec};
    #[cfg(target_os = "linux")]
    let pidfd = rustix::process::pidfd_open(pid, rustix::process::PidfdFlags::empty()).ok();
    #[cfg(not(target_os = "linux"))]
    let pidfd: Option<std::os::fd::OwnedFd> = None;
    let mut log = LogCollector::new(req, start, config.max_log_bytes);
    let mut eof = false;
    let mut fds = Vec::with_capacity(2);
    loop {
        if !eof {
            eof = log.drain(pipe, 16).map_err(|e| {
                kill_and_reap(pid);
                BuildError::io("reading build log", e)
            })?;
        }
        match waitpid(Some(pid), WaitOptions::NOHANG) {
            Ok(Some((_, status))) => {
                if staged {
                    // The leader has already been reaped. Only signal its group.
                    let _ = kill_process_group(pid, Signal::KILL);
                }
                if !eof {
                    log.drain(pipe, 256)
                        .map_err(|e| BuildError::io("draining build log", e))?;
                }
                return Ok((status, log.finish()));
            }
            Ok(None) => {}
            Err(Errno::INTR) => continue,
            Err(e) => {
                if e != Errno::CHILD {
                    kill_and_reap(pid);
                }
                return Err(Box::new(BuildError::io(
                    "waiting for sandbox process",
                    e.into(),
                )));
            }
        }
        if req.cancel.load(Ordering::Acquire) {
            kill_and_reap(pid);
            return Err(Box::new(BuildError::Cancelled {
                drv_path: req.drv_path.clone(),
            }));
        }

        // Cancellation is an atomic flag without a wakeup fd. Bound its
        // latency while always polling to the nearer actual timeout deadline.
        let mut sleep = Duration::from_millis(20);
        let elapsed = start.elapsed();
        let idle = elapsed.saturating_sub(Duration::from_nanos(
            log.last_activity.load(Ordering::Relaxed),
        ));
        for (limit, age, silent) in [
            (req.timeout, elapsed, false),
            (req.max_silent_time, idle, true),
        ] {
            if let Some(limit) = limit {
                if age >= limit {
                    kill_and_reap(pid);
                    let _ = log.drain(pipe, 256);
                    return Err(Box::new(BuildError::TimedOut {
                        drv_path: req.drv_path.clone(),
                        timeout: limit,
                        silent,
                        log: log.finish(),
                    }));
                }
                sleep = sleep.min(limit - age);
            }
        }
        fds.clear();
        if !eof {
            fds.push(PollFd::from_borrowed_fd(pipe, PollFlags::IN));
        }
        if let Some(fd) = &pidfd {
            fds.push(PollFd::new(fd, PollFlags::IN));
        }
        let timeout = Timespec {
            tv_sec: 0,
            tv_nsec: sleep.subsec_nanos().into(),
        };
        match poll(&mut fds, Some(&timeout)) {
            Ok(_) | Err(Errno::INTR) => {}
            Err(e) => {
                kill_and_reap(pid);
                return Err(Box::new(BuildError::io(
                    "polling sandbox process",
                    e.into(),
                )));
            }
        }
    }
}

/// Write standard Nix `/etc/{passwd,group,hosts}` into `chroot_etc`.
#[cfg(target_os = "linux")]
pub(crate) fn write_sandbox_etc(chroot_etc: &Path, uid: u32, gid: u32) -> BuildResult<()> {
    fs::create_dir_all(chroot_etc).map_err(|e| BuildError::io("creating sandbox /etc", e))?;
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

    for (name, content) in [
        ("passwd", passwd.as_str()),
        ("group", group.as_str()),
        ("hosts", hosts),
    ] {
        let p = chroot_etc.join(name);
        let mut f = fs::File::create(&p)
            .map_err(|e| BuildError::io(format!("creating sandbox /etc/{name}"), e))?;
        f.write_all(content.as_bytes())
            .map_err(|e| BuildError::io(format!("writing sandbox /etc/{name}"), e))?;
    }
    Ok(())
}

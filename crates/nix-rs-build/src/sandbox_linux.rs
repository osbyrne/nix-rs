//! Zero-allocation post-fork Linux namespace sandbox engine.
//!
//! Isolates every pure derivation builder inside:
//! - `CLONE_NEWUSER` (unprivileged user namespace mapping host UID/GID -> `1000:100`)
//! - `CLONE_NEWNS`   (private mount namespace with `pivot_root` + detached `.oldroot`)
//! - `CLONE_NEWPID`  (isolated PID namespace where the builder runs as PID 1 with fresh `/proc`)
//! - `CLONE_NEWNET`  (isolated network namespace with loopback `lo` UP, no external routes)
//! - `CLONE_NEWUTS`  (hostname `localhost`, domainname `(none)`)
//! - `CLONE_NEWIPC`  (isolated SysV IPC & POSIX message queues)
//!
//! All `CString` paths, mount descriptors, `statvfs` mount-flag snapshots, `argv`,
//! and `envp` pointer tables are pre-allocated in the parent BEFORE `fork()`, so
//! both the sandbox init helper and the PID-1 builder perform exclusively
//! async-signal-safe syscalls after `fork()`. This guarantees 100% safety under
//! multi-threaded parallel DAG execution.

use super::{monitor, nonblocking, FORK_LOCK};
use crate::error::{BuildError, BuildResult};
use crate::sandbox::{
    prepare_build_env, resolve_extra_sandbox_mounts, write_sandbox_etc, SandboxConfig,
    SandboxOutcome, SandboxRequest, SandboxTempDir,
};
use rustix::fs::{statvfs, StatVfsMountFlags};
use rustix::io::Errno;
use rustix::pipe::{pipe_with, PipeFlags};
use rustix::process::{getegid, geteuid, Pid};
use std::collections::BTreeSet;
use std::ffi::CString;
use std::fs::{self, File};
use std::io;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::Path;
use std::time::Instant;

/// Standard unprivileged build UID/GID inside the sandbox user namespace (matching Nix).
const SANDBOX_UID: u32 = 1000;
const SANDBOX_GID: u32 = 100;

// Failure stage tags written across `err_pipe` (8 bytes: u32 stage + i32 errno).
const STAGE_UNSHARE: u32 = 1;
const STAGE_SETGROUPS: u32 = 2;
const STAGE_UID_MAP: u32 = 3;
const STAGE_GID_MAP: u32 = 4;
const STAGE_LOOPBACK: u32 = 5;
const STAGE_HOSTNAME: u32 = 6;
const STAGE_MOUNT_PRIVATE: u32 = 7;
const STAGE_MOUNT_ROOT: u32 = 8;
const STAGE_MOUNT_DEV_SHM: u32 = 9;
const STAGE_MOUNT_ENTRY: u32 = 10;
const STAGE_FORK_PID1: u32 = 11;
const STAGE_MOUNT_PROC: u32 = 12;
const STAGE_PIVOT_ROOT: u32 = 13;
const STAGE_UMOUNT_OLDROOT: u32 = 14;
const STAGE_CHDIR_BUILD: u32 = 15;
const STAGE_STDIO: u32 = 16;
const STAGE_NO_NEW_PRIVS: u32 = 17;
const STAGE_EXECVE: u32 = 18;
const STAGE_SANITIZE: u32 = 19;
const STAGE_WAIT: u32 = 20;

struct PreparedBindMount {
    source: CString,
    target: CString,
    read_only: bool,
    /// Existing mount flags from `statvfs` preserved across `MS_REMOUNT | MS_RDONLY`.
    remount_flags: libc::c_ulong,
    optional: bool,
}

/// Movable up to fork. Offsets survive reallocation while building each table.
#[derive(Default)]
struct ExecStrings {
    bytes: Vec<u8>,
    offsets: Vec<usize>,
}

impl ExecStrings {
    fn push(&mut self, value: CString) {
        self.offsets.push(self.bytes.len());
        self.bytes.extend_from_slice(value.as_bytes_with_nul());
    }

    fn pointers(&self) -> Vec<*const libc::c_char> {
        self.offsets
            .iter()
            .map(|&i| self.bytes[i..].as_ptr().cast())
            .chain(std::iter::once(std::ptr::null()))
            .collect()
    }
}

struct PreparedSandbox {
    unshare_flags: libc::c_int,
    bring_up_loopback: bool,
    uid_map: Vec<u8>,
    gid_map: Vec<u8>,
    chroot_root: CString,
    proc_target: CString,
    dev_shm_target: CString,
    dev_pts_target: CString,
    bind_mounts: Vec<PreparedBindMount>,
    sandbox_build_dir: CString,
    builder: CString,
    argv: ExecStrings,
    envp: ExecStrings,
}

fn create_cloexec_pipe() -> io::Result<(OwnedFd, OwnedFd)> {
    let (read, write) = pipe_with(PipeFlags::CLOEXEC)?;
    // Reserve 0..=5 for stdio and the helper's three private writers. This
    // also handles callers which entered the scheduler with closed stdio.
    let lift = |fd: OwnedFd| -> io::Result<OwnedFd> {
        if fd.as_raw_fd() <= 5 {
            Ok(rustix::io::fcntl_dupfd_cloexec(fd, 6)?)
        } else {
            Ok(fd)
        }
    };
    Ok((lift(read)?, lift(write)?))
}

fn path_to_cstring(p: &Path) -> Result<CString, String> {
    CString::new(p.as_os_str().as_bytes())
        .map_err(|_| format!("path contains NUL byte: '{}'", p.display()))
}

fn query_mount_flags(path: &Path) -> Result<libc::c_ulong, String> {
    let vfs =
        statvfs(path).map_err(|e| format!("reading mount flags for '{}': {e}", path.display()))?;
    let f = vfs.f_flag;
    let mut ms: libc::c_ulong = 0;
    if f.contains(StatVfsMountFlags::RDONLY) {
        ms |= libc::MS_RDONLY;
    }
    if f.contains(StatVfsMountFlags::NOSUID) {
        ms |= libc::MS_NOSUID;
    }
    if f.contains(StatVfsMountFlags::NODEV) {
        ms |= libc::MS_NODEV;
    }
    if f.contains(StatVfsMountFlags::NOEXEC) {
        ms |= libc::MS_NOEXEC;
    }
    if f.contains(StatVfsMountFlags::SYNCHRONOUS) {
        ms |= libc::MS_SYNCHRONOUS;
    }
    if f.contains(StatVfsMountFlags::NOATIME) {
        ms |= libc::MS_NOATIME;
    }
    if f.contains(StatVfsMountFlags::NODIRATIME) {
        ms |= libc::MS_NODIRATIME;
    }
    if f.contains(StatVfsMountFlags::RELATIME) {
        ms |= libc::MS_RELATIME;
    }
    Ok(ms)
}

fn prepare_bind_mount(
    source: &Path,
    target: &Path,
    read_only: bool,
    optional: bool,
) -> Result<PreparedBindMount, String> {
    let source_c = path_to_cstring(source)?;
    let target_c = path_to_cstring(target)?;
    let remount_flags = if read_only {
        query_mount_flags(source)?
    } else {
        0
    };
    Ok(PreparedBindMount {
        source: source_c,
        target: target_c,
        read_only,
        remount_flags,
        optional,
    })
}

pub(super) fn run_in_linux_sandbox(
    config: &SandboxConfig,
    req: &SandboxRequest<'_>,
) -> BuildResult<SandboxOutcome> {
    let start = Instant::now();
    for path in [
        Path::new(&config.sandbox_build_dir),
        Path::new(req.store.store_dir()),
    ]
    .into_iter()
    .chain(config.sandbox_paths.iter().map(|m| m.target.as_path()))
    {
        if !path.is_absolute()
            || path.parent().is_none()
            || path
                .components()
                .any(|c| c == std::path::Component::ParentDir)
        {
            return Err(Box::new(BuildError::SandboxSetup {
                drv_path: req.drv_path.clone(),
                reason: format!(
                    "expected absolute sandbox path without '..': '{}'",
                    path.display()
                ),
            }));
        }
    }
    let mut temp = SandboxTempDir::create(config.work_dir.as_deref(), req.drv_path.name())?;

    let chroot_root = temp.path().join("root");
    let host_build_dir = temp.path().join("build");
    fs::create_dir_all(&chroot_root).map_err(|e| BuildError::io("creating sandbox root", e))?;
    fs::create_dir_all(&host_build_dir)
        .map_err(|e| BuildError::io("creating sandbox build dir", e))?;

    // Set up chroot skeleton directories BEFORE fork.
    let oldroot_dir = chroot_root.join(".oldroot");
    let proc_dir = chroot_root.join("proc");
    let dev_dir = chroot_root.join("dev");
    let dev_shm_dir = dev_dir.join("shm");
    let dev_pts_dir = dev_dir.join("pts");
    let tmp_dir = chroot_root.join("tmp");
    let etc_dir = chroot_root.join("etc");

    let rel_build = config.sandbox_build_dir.trim_start_matches('/');
    let chroot_build_dir = chroot_root.join(rel_build);

    let rel_store = req.store.store_dir().trim_start_matches('/');
    let chroot_store_dir = chroot_root.join(rel_store);

    for d in [
        &oldroot_dir,
        &proc_dir,
        &dev_dir,
        &dev_shm_dir,
        &dev_pts_dir,
        &tmp_dir,
        &etc_dir,
        &chroot_build_dir,
        &chroot_store_dir,
    ] {
        fs::create_dir_all(d)
            .map_err(|e| BuildError::io(format!("creating sandbox dir '{}'", d.display()), e))?;
    }
    let _ = fs::set_permissions(&tmp_dir, fs::Permissions::from_mode(0o1777));
    write_sandbox_etc(&etc_dir, SANDBOX_UID, SANDBOX_GID)?;

    // Standard /dev symlinks.
    for (link_name, target) in [
        ("ptmx", "pts/ptmx"),
        ("fd", "/proc/self/fd"),
        ("stdin", "/proc/self/fd/0"),
        ("stdout", "/proc/self/fd/1"),
        ("stderr", "/proc/self/fd/2"),
    ] {
        symlink(target, dev_dir.join(link_name))
            .map_err(|e| BuildError::io(format!("creating /dev/{link_name} symlink"), e))?;
    }

    let mut bind_mounts: Vec<PreparedBindMount> = Vec::new();

    // 1. Bind-mount writable /build directory.
    bind_mounts.push(
        prepare_bind_mount(&host_build_dir, &chroot_build_dir, false, false).map_err(|reason| {
            BuildError::SandboxSetup {
                drv_path: req.drv_path.clone(),
                reason,
            }
        })?,
    );

    // 2. Bind-mount essential device nodes from host /dev.
    for (dev_name, optional) in [
        ("null", false),
        ("zero", false),
        ("full", false),
        ("random", false),
        ("urandom", false),
        ("tty", true),
    ] {
        let host_dev = Path::new("/dev").join(dev_name);
        if fs::symlink_metadata(&host_dev).is_err() {
            if optional {
                continue;
            }
            return Err(Box::new(BuildError::SandboxSetup {
                drv_path: req.drv_path.clone(),
                reason: format!("host device '{}' is missing", host_dev.display()),
            }));
        }
        let target_dev = dev_dir.join(dev_name);
        File::create(&target_dev)
            .map_err(|e| BuildError::io(format!("creating /dev/{dev_name} mountpoint"), e))?;
        bind_mounts.push(
            prepare_bind_mount(&host_dev, &target_dev, false, optional).map_err(|reason| {
                BuildError::SandboxSetup {
                    drv_path: req.drv_path.clone(),
                    reason,
                }
            })?,
        );
    }

    // 3. Collect extra sandbox paths (such as `/bin/sh`) and their store closure.
    let (mut extra_mappings, extra_store_mounts) = resolve_extra_sandbox_mounts(config, req.store)?;
    let isolate_net = !(req.is_fixed_output
        && !req.drv.outputs.is_empty()
        && config.allow_network_for_fixed_output);
    if !isolate_net {
        // Mount the files individually so host symlinks resolve before pivot_root.
        for path in [
            "/etc/resolv.conf",
            "/etc/ssl/certs/ca-certificates.crt",
            "/etc/ssl/certs/ca-bundle.crt",
            "/etc/ssl/cert.pem",
            "/etc/pki/tls/certs/ca-bundle.crt",
        ] {
            let path = Path::new(path);
            if path.is_file() && !extra_mappings.iter().any(|m| m.target == path) {
                extra_mappings.push(super::SandboxPathMapping {
                    source: path.to_owned(),
                    target: path.to_owned(),
                    read_only: true,
                });
            }
        }
    }

    // 4. Bind-mount every input store path (plus any sandbox-path store closure) READ-ONLY.
    let mut mounted_store_paths: BTreeSet<String> = BTreeSet::new();
    for (sp, phys) in req.input_mounts.iter().chain(extra_store_mounts.iter()) {
        if !mounted_store_paths.insert(sp.base_name().to_owned()) {
            continue;
        }
        let target = chroot_store_dir.join(sp.base_name());
        let meta = fs::symlink_metadata(phys).map_err(|e| {
            BuildError::io(
                format!("inspecting input store path '{}'", phys.display()),
                e,
            )
        })?;
        let ft = meta.file_type();
        if ft.is_symlink() {
            let link_target = fs::read_link(phys).map_err(|e| {
                BuildError::io(format!("reading input symlink '{}'", phys.display()), e)
            })?;
            symlink(&link_target, &target).map_err(|e| {
                BuildError::io(
                    format!("recreating store symlink '{}'", target.display()),
                    e,
                )
            })?;
        } else if ft.is_dir() {
            fs::create_dir(&target).map_err(|e| {
                BuildError::io(
                    format!("creating store mountpoint '{}'", target.display()),
                    e,
                )
            })?;
            bind_mounts.push(
                prepare_bind_mount(phys, &target, true, false).map_err(|reason| {
                    BuildError::SandboxSetup {
                        drv_path: req.drv_path.clone(),
                        reason,
                    }
                })?,
            );
        } else {
            File::create_new(&target).map_err(|e| {
                BuildError::io(
                    format!("creating store file mountpoint '{}'", target.display()),
                    e,
                )
            })?;
            bind_mounts.push(
                prepare_bind_mount(phys, &target, true, false).map_err(|reason| {
                    BuildError::SandboxSetup {
                        drv_path: req.drv_path.clone(),
                        reason,
                    }
                })?,
            );
        }
    }

    // 5. Bind-mount explicit/discovered sandbox paths (e.g. `/bin/sh`).
    for mapping in &extra_mappings {
        let rel = mapping.target.strip_prefix("/").unwrap_or(&mapping.target);
        let mut target = chroot_root.clone();
        for part in rel.components() {
            target.push(part);
            if target.is_symlink() {
                return Err(Box::new(BuildError::SandboxSetup {
                    drv_path: req.drv_path.clone(),
                    reason: format!(
                        "sandbox mount target traverses a symlink: '{}'",
                        mapping.target.display()
                    ),
                }));
            }
        }
        if let Some(parent) = target.parent() {
            fs::create_dir_all(parent).map_err(|e| {
                BuildError::io(
                    format!(
                        "creating parent dir for sandbox path '{}'",
                        target.display()
                    ),
                    e,
                )
            })?;
        }
        let meta = fs::metadata(&mapping.source).map_err(|e| BuildError::SandboxSetup {
            drv_path: req.drv_path.clone(),
            reason: format!(
                "sandbox path source '{}' unavailable: {e}",
                mapping.source.display()
            ),
        })?;
        if meta.file_type().is_dir() {
            fs::create_dir_all(&target).map_err(|e| {
                BuildError::io(
                    format!("creating sandbox dir mountpoint '{}'", target.display()),
                    e,
                )
            })?;
        } else {
            File::create_new(&target).map_err(|e| {
                BuildError::io(
                    format!("creating sandbox file mountpoint '{}'", target.display()),
                    e,
                )
            })?;
        }
        bind_mounts.push(
            prepare_bind_mount(&mapping.source, &target, mapping.read_only, false).map_err(
                |reason| BuildError::SandboxSetup {
                    drv_path: req.drv_path.clone(),
                    reason,
                },
            )?,
        );
    }

    // 6. Prepare clean derivation environment (writing passAsFile / .attrs.json into host_build_dir).
    let env = prepare_build_env(req, &host_build_dir, &config.sandbox_build_dir, None)?;

    // 7. Pre-allocate all CStrings and pointer arrays BEFORE fork().
    let builder_c =
        CString::new(req.drv.builder.clone()).map_err(|_| BuildError::SandboxSetup {
            drv_path: req.drv_path.clone(),
            reason: "builder path contains NUL byte".into(),
        })?;
    let mut argv_storage = ExecStrings::default();
    argv_storage.push(builder_c.clone());
    for arg in env.args {
        argv_storage.push(CString::new(arg).map_err(|_| BuildError::SandboxSetup {
            drv_path: req.drv_path.clone(),
            reason: "builder argument contains NUL byte".into(),
        })?);
    }

    let mut envp_storage = ExecStrings::default();
    for (k, v) in env.vars {
        let mut entry = Vec::with_capacity(k.len() + 1 + v.len());
        entry.extend_from_slice(&k);
        entry.push(b'=');
        entry.extend_from_slice(&v);
        envp_storage.push(CString::new(entry).map_err(|_| BuildError::SandboxSetup {
            drv_path: req.drv_path.clone(),
            reason: "environment entry contains NUL byte".into(),
        })?);
    }

    // Pre-format user namespace UID/GID mappings.
    let (host_uid, host_gid) = (geteuid().as_raw(), getegid().as_raw());
    let uid_map = format!("{SANDBOX_UID} {host_uid} 1\n").into_bytes();
    let gid_map = format!("{SANDBOX_GID} {host_gid} 1\n").into_bytes();

    let mut unshare_flags = libc::CLONE_NEWUSER
        | libc::CLONE_NEWNS
        | libc::CLONE_NEWPID
        | libc::CLONE_NEWUTS
        | libc::CLONE_NEWIPC;
    if isolate_net {
        unshare_flags |= libc::CLONE_NEWNET;
    }

    if bind_mounts.len() > usize::from(u16::MAX) + 1 {
        return Err(Box::new(BuildError::SandboxSetup {
            drv_path: req.drv_path.clone(),
            reason: "too many sandbox mounts".into(),
        }));
    }
    let prepared = PreparedSandbox {
        unshare_flags,
        bring_up_loopback: isolate_net,
        uid_map,
        gid_map,
        chroot_root: path_to_cstring(&chroot_root).map_err(|reason| BuildError::SandboxSetup {
            drv_path: req.drv_path.clone(),
            reason,
        })?,
        proc_target: path_to_cstring(&proc_dir).map_err(|reason| BuildError::SandboxSetup {
            drv_path: req.drv_path.clone(),
            reason,
        })?,
        dev_shm_target: path_to_cstring(&dev_shm_dir).map_err(|reason| {
            BuildError::SandboxSetup {
                drv_path: req.drv_path.clone(),
                reason,
            }
        })?,
        dev_pts_target: path_to_cstring(&dev_pts_dir).map_err(|reason| {
            BuildError::SandboxSetup {
                drv_path: req.drv_path.clone(),
                reason,
            }
        })?,
        bind_mounts,
        sandbox_build_dir: CString::new(config.sandbox_build_dir.as_bytes()).map_err(|_| {
            BuildError::SandboxSetup {
                drv_path: req.drv_path.clone(),
                reason: "sandbox_build_dir contains NUL byte".into(),
            }
        })?,
        builder: builder_c,
        argv: argv_storage,
        envp: envp_storage,
    };

    let fork_guard = FORK_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    // 8. Create pipes: log_pipe (builder stdout+stderr), err_pipe (sandbox setup errors),
    //    and status_pipe (raw 4-byte waitpid status of PID 1 builder).
    let (log_r, log_w) =
        create_cloexec_pipe().map_err(|e| BuildError::io("creating log pipe", e))?;
    let (err_r, err_w) =
        create_cloexec_pipe().map_err(|e| BuildError::io("creating err pipe", e))?;
    let (st_r, st_w) =
        create_cloexec_pipe().map_err(|e| BuildError::io("creating status pipe", e))?;

    for pipe in [&log_r, &err_r, &st_r] {
        nonblocking(pipe)?;
    }

    let argv = prepared.argv.pointers();
    let envp = prepared.envp.pointers();
    // 9. Fork sandbox helper process (which performs ONLY async-signal-safe syscalls).
    // SAFETY: The child immediately closes parent read descriptors and enters
    // `sandbox_helper_main`, which uses zero Rust heap allocations, zero locks,
    // and terminates via `_exit` or `execve`. All C strings and pointer arrays
    // borrowing `prepared` were allocated prior to `fork()`.
    let helper_pid_raw = unsafe { libc::fork() };
    if helper_pid_raw < 0 {
        return Err(Box::new(BuildError::io(
            "forking Linux namespace sandbox helper",
            io::Error::last_os_error(),
        )));
    }
    if helper_pid_raw == 0 {
        // SAFETY: We are in the newly forked child process; closing inherited
        // pipe read ends and entering `sandbox_helper_main` uses only
        // async-signal-safe syscalls and never returns.
        unsafe {
            libc::close(log_r.as_raw_fd());
            libc::close(err_r.as_raw_fd());
            libc::close(st_r.as_raw_fd());
            sandbox_helper_main(
                &prepared,
                &argv,
                &envp,
                log_w.as_raw_fd(),
                err_w.as_raw_fd(),
                st_w.as_raw_fd(),
            );
        }
    }
    let helper_pid = Pid::from_raw(helper_pid_raw)
        .unwrap_or_else(|| unreachable!("fork returned zero in parent"));

    // Parent: close write ends so EOF is observed cleanly when builder exits.
    drop(log_w);
    drop(err_w);
    drop(st_w);

    drop(fork_guard);

    let (helper_status, log) = monitor(req, config, start, helper_pid, log_r.as_fd(), false)
        .inspect_err(|_| {
            if config.keep_failed {
                temp.keep();
            }
        })?;

    // 11. Check err_pipe for sandbox setup / execve errors.
    let mut err_payload = [0u8; 8];
    if read_exact_raw(err_r.as_fd(), &mut err_payload) == 8 {
        let stage = u32::from_ne_bytes(err_payload.as_chunks::<4>().0[0]);
        let errno = i32::from_ne_bytes(err_payload.as_chunks::<4>().0[1]);
        if config.keep_failed {
            temp.keep();
        }
        return Err(Box::new(BuildError::SandboxSetup {
            drv_path: req.drv_path.clone(),
            reason: format!(
                "{} failed: {}",
                describe_stage(stage),
                io::Error::from_raw_os_error(errno)
            ),
        }));
    }

    // A successful helper must always return an explicit builder status.
    let mut st_payload = [0u8; 4];
    if helper_status.exit_status() != Some(0) || read_exact_raw(st_r.as_fd(), &mut st_payload) != 4
    {
        if config.keep_failed {
            temp.keep();
        }
        return Err(Box::new(BuildError::SandboxSetup {
            drv_path: req.drv_path.clone(),
            reason: format!(
                "sandbox helper failed or supplied no builder status ({helper_status:?})"
            ),
        }));
    }
    let builder_wstatus = i32::from_ne_bytes(st_payload);
    if libc::WIFEXITED(builder_wstatus) {
        let code = libc::WEXITSTATUS(builder_wstatus);
        if code != 0 {
            if config.keep_failed {
                temp.keep();
            }
            return Err(Box::new(BuildError::BuilderFailed {
                drv_path: req.drv_path.clone(),
                exit_code: Some(code),
                signal: None,
                log,
            }));
        }
    } else if libc::WIFSIGNALED(builder_wstatus) {
        let sig = libc::WTERMSIG(builder_wstatus);
        if config.keep_failed {
            temp.keep();
        }
        return Err(Box::new(BuildError::BuilderFailed {
            drv_path: req.drv_path.clone(),
            exit_code: None,
            signal: Some(sig),
            log,
        }));
    } else {
        if config.keep_failed {
            temp.keep();
        }
        return Err(Box::new(BuildError::BuilderFailed {
            drv_path: req.drv_path.clone(),
            exit_code: None,
            signal: None,
            log,
        }));
    }

    Ok(SandboxOutcome {
        sandbox_store_dir: chroot_store_dir,
        log,
        duration: start.elapsed(),
        _temp_guard: temp,
    })
}

fn read_exact_raw(fd: BorrowedFd<'_>, dst: &mut [u8]) -> usize {
    let mut offset = 0;
    while offset < dst.len() {
        match rustix::io::read(fd, &mut dst[offset..]) {
            Ok(0) => break,
            Ok(n) => offset += n,
            Err(Errno::INTR) => continue,
            Err(_) => break,
        }
    }
    offset
}

fn describe_stage(stage: u32) -> &'static str {
    match stage & 0xffff {
        STAGE_UNSHARE => "unshare(CLONE_NEWUSER|NEWNS|NEWPID|NEWNET|NEWUTS|NEWIPC)",
        STAGE_SETGROUPS => "writing /proc/self/setgroups",
        STAGE_UID_MAP => "writing /proc/self/uid_map",
        STAGE_GID_MAP => "writing /proc/self/gid_map",
        STAGE_LOOPBACK => "bringing up loopback interface 'lo'",
        STAGE_HOSTNAME => "setting sandbox hostname/domainname",
        STAGE_MOUNT_PRIVATE => "making root mount propagation private",
        STAGE_MOUNT_ROOT => "bind-mounting sandbox chroot root",
        STAGE_MOUNT_DEV_SHM => "mounting tmpfs on /dev/shm",
        STAGE_MOUNT_ENTRY => "bind-mounting sandbox input or device",
        STAGE_FORK_PID1 => "forking PID 1 builder process",
        STAGE_MOUNT_PROC => "mounting /proc inside PID namespace",
        STAGE_PIVOT_ROOT => "pivot_root into sandbox root",
        STAGE_UMOUNT_OLDROOT => "detaching old host root after pivot_root",
        STAGE_CHDIR_BUILD => "chdir into sandbox build directory",
        STAGE_STDIO => "redirecting sandbox stdin/stdout/stderr",
        STAGE_NO_NEW_PRIVS => "prctl(PR_SET_NO_NEW_PRIVS)",
        STAGE_SANITIZE => "sanitizing inherited descriptors and signals",
        STAGE_WAIT => "waiting for PID 1",
        STAGE_EXECVE => "execve builder binary",
        _ => "unknown sandbox stage",
    }
}

// ============================================================================
// Post-fork async-signal-safe zone (ZERO heap allocations, ZERO Rust locks!)
// ============================================================================

/// Write `(stage, errno)` to `err_fd` and terminate the forked child via `_exit(126)`.
///
/// # Safety
/// Must only be called in the forked sandbox child process with an open writable
/// pipe descriptor `err_fd`. Uses only async-signal-safe syscalls and never returns.
unsafe fn fail_child(err_fd: libc::c_int, stage: u32) -> ! {
    // SAFETY: `__errno_location` returns a valid thread-local pointer; `payload`
    // is a stack buffer of 8 bytes and `_exit` immediately terminates the child.
    let errno = *libc::__errno_location();
    let mut payload = [0u8; 8];
    payload[0..4].copy_from_slice(&stage.to_ne_bytes());
    payload[4..8].copy_from_slice(&errno.to_ne_bytes());
    while libc::write(err_fd, payload.as_ptr().cast(), 8) < 0
        && *libc::__errno_location() == libc::EINTR
    {}
    libc::_exit(126);
}

/// Write `data` to a `/proc/self/*` control file using only async-signal-safe syscalls.
///
/// # Safety
/// `path` must be a valid NUL-terminated C string pointer that remains alive for
/// the duration of the call.
unsafe fn write_proc_file(path: *const libc::c_char, data: &[u8]) -> libc::c_int {
    // SAFETY: Caller guarantees `path` is NUL-terminated; `data` is a valid slice.
    let fd = loop {
        let fd = libc::open(path, libc::O_WRONLY | libc::O_CLOEXEC);
        if fd >= 0 || *libc::__errno_location() != libc::EINTR {
            break fd;
        }
    };
    if fd < 0 {
        return -1;
    }
    let mut written = 0usize;
    while written < data.len() {
        let n = libc::write(
            fd,
            data[written..].as_ptr() as *const libc::c_void,
            data.len() - written,
        );
        if n <= 0 {
            let saved = if n == 0 {
                libc::EIO
            } else {
                *libc::__errno_location()
            };
            if saved == libc::EINTR {
                continue;
            }
            libc::close(fd);
            *libc::__errno_location() = saved;
            return -1;
        }
        written += n as usize;
    }
    libc::close(fd);
    0
}

/// Bring up the loopback (`lo`) interface inside the newly unshared network namespace.
///
/// # Safety
/// Must only be called after `unshare(CLONE_NEWNET)` in the forked sandbox helper;
/// zero-initializing `libc::ifreq` (a C POD struct) and passing it to `SIOCGIFFLAGS` /
/// `SIOCSIFFLAGS` `ioctl`s on a freshly created AF_INET socket is valid per Linux netdevice(7).
unsafe fn bring_up_lo() -> libc::c_int {
    // SAFETY: `libc::ifreq` is a C POD struct valid when zeroed; `ifr_name` is
    // NUL-terminated ("lo\0") and `sock` is closed before returning.
    let sock = libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0);
    if sock < 0 {
        return -1;
    }
    let mut ifr: libc::ifreq = std::mem::zeroed();
    ifr.ifr_name[0] = b'l' as libc::c_char;
    ifr.ifr_name[1] = b'o' as libc::c_char;
    ifr.ifr_name[2] = 0;

    if libc::ioctl(sock, libc::SIOCGIFFLAGS as _, &mut ifr) != 0 {
        let saved = *libc::__errno_location();
        libc::close(sock);
        *libc::__errno_location() = saved;
        return -1;
    }
    ifr.ifr_ifru.ifru_flags |= (libc::IFF_UP | libc::IFF_RUNNING) as libc::c_short;
    if libc::ioctl(sock, libc::SIOCSIFFLAGS as _, &mut ifr) != 0 {
        let saved = *libc::__errno_location();
        libc::close(sock);
        *libc::__errno_location() = saved;
        return -1;
    }
    libc::close(sock);
    0
}

/// Async-signal-safe entry point executed exclusively in the forked sandbox helper.
///
/// # Safety
/// Must be called immediately after `libc::fork()` in the child process only, with
/// all strings and NULL-terminated pointer arrays borrowing `prep` pre-allocated and
/// immutable, and with valid open pipe write descriptors `log_w`, `err_w`, `st_w`.
/// Performs zero heap allocations, acquires no locks, and terminates via `execve`
/// or `_exit`.
unsafe fn sandbox_helper_main(
    prep: &PreparedSandbox,
    argv: &[*const libc::c_char],
    envp: &[*const libc::c_char],
    log_w: libc::c_int,
    err_w: libc::c_int,
    st_w: libc::c_int,
) -> ! {
    // SAFETY: Every pointer passed to Linux namespace/mount/exec syscalls below
    // comes from static `CStr` literals or pre-allocated `CString`/NULL-terminated
    // pointer tables borrowing `prep` for the entire lifetime of this process.
    // SAFETY: All writers are >= 6. dup3 cannot overwrite a source, and
    // close_range acts only on this child's private descriptor table. Keep
    // CLOEXEC on 3..=5 so even the error channel disappears at exec.
    if libc::dup3(log_w, 3, libc::O_CLOEXEC) < 0
        || libc::dup3(err_w, 4, libc::O_CLOEXEC) < 0
        || libc::dup3(st_w, 5, libc::O_CLOEXEC) < 0
    {
        fail_child(err_w, STAGE_SANITIZE);
    }
    let (log_w, err_w, st_w) = (3, 4, 5);
    if libc::syscall(libc::SYS_close_range, 6u32, u32::MAX, 0u32) != 0 || libc::setpgid(0, 0) != 0 {
        fail_child(err_w, STAGE_SANITIZE);
    }

    // SAFETY: sigaction is a C POD, with an initialized empty mask and
    // SIG_DFL handler. Clear inherited blocked signals before the nested fork.
    let mut action: libc::sigaction = std::mem::zeroed();
    action.sa_sigaction = libc::SIG_DFL;
    if libc::sigemptyset(&mut action.sa_mask) != 0
        || libc::sigaction(libc::SIGPIPE, &action, std::ptr::null_mut()) != 0
        || libc::sigaction(libc::SIGCHLD, &action, std::ptr::null_mut()) != 0
        || libc::sigprocmask(libc::SIG_SETMASK, &action.sa_mask, std::ptr::null_mut()) != 0
    {
        fail_child(err_w, STAGE_SANITIZE);
    }

    // 1. Unshare user, mount, PID, network (for pure builds), UTS, and IPC namespaces.
    if libc::unshare(prep.unshare_flags) != 0 {
        fail_child(err_w, STAGE_UNSHARE);
    }

    // 2. Configure unprivileged user namespace UID/GID mappings.
    if write_proc_file(c"/proc/self/setgroups".as_ptr(), b"deny") != 0 {
        fail_child(err_w, STAGE_SETGROUPS);
    }
    if write_proc_file(c"/proc/self/uid_map".as_ptr(), &prep.uid_map) != 0 {
        fail_child(err_w, STAGE_UID_MAP);
    }
    if write_proc_file(c"/proc/self/gid_map".as_ptr(), &prep.gid_map) != 0 {
        fail_child(err_w, STAGE_GID_MAP);
    }

    // 3. Bring up loopback `lo` in isolated network namespace.
    if prep.bring_up_loopback && bring_up_lo() != 0 {
        fail_child(err_w, STAGE_LOOPBACK);
    }

    // 4. Set deterministic UTS hostname and domainname.
    let host = b"localhost";
    if libc::sethostname(host.as_ptr() as *const libc::c_char, host.len()) != 0 {
        fail_child(err_w, STAGE_HOSTNAME);
    }
    let dom = b"(none)";
    let _ = libc::setdomainname(dom.as_ptr() as *const libc::c_char, dom.len());

    // 5. Prevent mount events from propagating back to host.
    if libc::mount(
        std::ptr::null(),
        c"/".as_ptr(),
        std::ptr::null(),
        libc::MS_REC | libc::MS_PRIVATE,
        std::ptr::null(),
    ) != 0
    {
        fail_child(err_w, STAGE_MOUNT_PRIVATE);
    }

    // 6. Bind-mount chroot_root onto itself so it is a mount point for pivot_root.
    if libc::mount(
        prep.chroot_root.as_ptr(),
        prep.chroot_root.as_ptr(),
        std::ptr::null(),
        libc::MS_BIND | libc::MS_REC,
        std::ptr::null(),
    ) != 0
    {
        fail_child(err_w, STAGE_MOUNT_ROOT);
    }

    // 7. Mount tmpfs on /dev/shm and (best-effort) devpts on /dev/pts.
    if libc::mount(
        c"tmpfs".as_ptr(),
        prep.dev_shm_target.as_ptr(),
        c"tmpfs".as_ptr(),
        libc::MS_NOSUID | libc::MS_NODEV,
        c"mode=1777".as_ptr() as *const libc::c_void,
    ) != 0
    {
        fail_child(err_w, STAGE_MOUNT_DEV_SHM);
    }
    let _ = libc::mount(
        c"devpts".as_ptr(),
        prep.dev_pts_target.as_ptr(),
        c"devpts".as_ptr(),
        libc::MS_NOSUID | libc::MS_NOEXEC,
        c"newinstance,ptmxmode=0666,mode=0620".as_ptr() as *const libc::c_void,
    );

    // 8. Perform all prepared bind mounts (build dir, /dev nodes, read-only /nix/store inputs, /bin/sh).
    for (idx, m) in (0u32..).zip(&prep.bind_mounts) {
        if libc::mount(
            m.source.as_ptr(),
            m.target.as_ptr(),
            std::ptr::null(),
            libc::MS_BIND | libc::MS_REC,
            std::ptr::null(),
        ) != 0
        {
            if m.optional {
                continue;
            }
            fail_child(err_w, STAGE_MOUNT_ENTRY | (idx << 16));
        }
        if m.read_only {
            let flags = libc::MS_BIND | libc::MS_REMOUNT | libc::MS_RDONLY | m.remount_flags;
            if libc::mount(
                std::ptr::null(),
                m.target.as_ptr(),
                std::ptr::null(),
                flags,
                std::ptr::null(),
            ) != 0
            {
                if m.optional {
                    continue;
                }
                fail_child(err_w, STAGE_MOUNT_ENTRY | (idx << 16));
            }
        }
    }

    // 9. Fork PID 1 inside the new PID namespace.
    let builder_pid = libc::fork();
    if builder_pid < 0 {
        fail_child(err_w, STAGE_FORK_PID1);
    }

    if builder_pid == 0 {
        // Inside PID 1 of the new PID namespace!
        libc::close(st_w);
        // Ensure PID 1 dies immediately if the helper is ever killed.
        libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL);

        // Mount fresh /proc inside the new PID namespace.
        if libc::mount(
            c"proc".as_ptr(),
            prep.proc_target.as_ptr(),
            c"proc".as_ptr(),
            libc::MS_NOSUID | libc::MS_NOEXEC | libc::MS_NODEV,
            std::ptr::null(),
        ) != 0
        {
            fail_child(err_w, STAGE_MOUNT_PROC);
        }

        // Pivot root to chroot_root and detach the old host root completely.
        if libc::chdir(prep.chroot_root.as_ptr()) != 0 {
            fail_child(err_w, STAGE_PIVOT_ROOT);
        }
        if libc::syscall(libc::SYS_pivot_root, c".".as_ptr(), c".oldroot".as_ptr()) != 0 {
            fail_child(err_w, STAGE_PIVOT_ROOT);
        }
        if libc::chdir(c"/".as_ptr()) != 0 {
            fail_child(err_w, STAGE_PIVOT_ROOT);
        }
        if libc::umount2(c"/.oldroot".as_ptr(), libc::MNT_DETACH) != 0 {
            fail_child(err_w, STAGE_UMOUNT_OLDROOT);
        }
        let _ = libc::rmdir(c"/.oldroot".as_ptr());

        // Enter /build and apply canonical umask.
        if libc::chdir(prep.sandbox_build_dir.as_ptr()) != 0 {
            fail_child(err_w, STAGE_CHDIR_BUILD);
        }
        libc::umask(0o022);

        // Redirect stdin -> /dev/null, stdout & stderr -> log_w.
        let devnull = libc::open(c"/dev/null".as_ptr(), libc::O_RDONLY);
        if devnull < 0 {
            fail_child(err_w, STAGE_STDIO);
        }
        if libc::dup2(devnull, 0) < 0 || libc::dup2(log_w, 1) < 0 || libc::dup2(log_w, 2) < 0 {
            fail_child(err_w, STAGE_STDIO);
        }
        if devnull > 2 {
            libc::close(devnull);
        }
        if log_w > 2 {
            libc::close(log_w);
        }

        // Prevent gaining new privileges on execve.
        if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 {
            fail_child(err_w, STAGE_NO_NEW_PRIVS);
        }

        // Execute builder! `err_w` has O_CLOEXEC so it closes silently on success.
        libc::execve(prep.builder.as_ptr(), argv.as_ptr(), envp.as_ptr());
        fail_child(err_w, STAGE_EXECVE);
    }

    // Keep the setup error channel until waitpid succeeds.
    libc::close(log_w);

    let mut wstatus: libc::c_int = 0;
    loop {
        let rc = libc::waitpid(builder_pid, &mut wstatus, 0);
        if rc == builder_pid {
            break;
        }
        if rc < 0 && *libc::__errno_location() != libc::EINTR {
            fail_child(err_w, STAGE_WAIT);
        }
    }

    let bytes = wstatus.to_ne_bytes();
    loop {
        let rc = libc::write(st_w, bytes.as_ptr().cast(), 4);
        if rc == 4 {
            break;
        }
        if rc >= 0 || *libc::__errno_location() != libc::EINTR {
            fail_child(err_w, STAGE_WAIT);
        }
    }
    libc::close(st_w);
    libc::_exit(0);
}

#[cfg(test)]
mod exec_tests {
    use super::*;
    #[test]
    fn moving_exec_strings_keeps_offsets_and_null_terminator() {
        let mut strings = ExecStrings::default();
        assert_eq!(strings.pointers(), [std::ptr::null()]);
        strings.push(CString::new("builder").unwrap());
        strings.push(CString::new("x".repeat(8192)).unwrap());
        let moved = Box::new(strings);
        let pointers = moved.pointers();
        assert_eq!(
            pointers,
            [
                moved.bytes.as_ptr().cast(),
                moved.bytes[8..].as_ptr().cast(),
                std::ptr::null()
            ]
        );
        assert_eq!(moved.bytes[7], 0);
        assert_eq!(moved.bytes.last(), Some(&0));
    }
}

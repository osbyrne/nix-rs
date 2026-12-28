# ADR 0016 — Parallel Derivation DAG Build Scheduler and Linux Namespace Sandbox

## Context

Phase 5 (`P5-01`) introduces native local derivation building in `nix-rs-build`
and opt-in CLI routing in `nix-rs-cli` so pure `.drv` build graphs can be
scheduled in parallel, executed inside isolated Linux namespaces on NixOS,
verified for output integrity and references, and registered into a
Nix-compatible local store without invoking bootstrap `nix`.

## Decision

### 1. Derivation Dependency DAG Resolution (`nix_rs_build::dag`)

`BuildDag::resolve` loads root targets and recursively expands transitive
`input_drvs` through `LocalBuildStore` (supporting in-memory derivations, local
store `.drv` files, and read-only backing stores such as host `/nix/store`):

- **Cycle detection**: Explicit iterative 3-color DFS detects cycles of any depth
  and reports the exact `Vec<StorePath>` cycle chain (`BuildError::CycleDetected`).
- **Already-valid pruning**: When a node's requested outputs are already valid in
  the local or backing store (and `force_rebuild` is false), the node is marked
  `already_valid` and its build-time `input_drvs` are pruned from the build plan,
  matching upstream Nix.
- **Critical-path scoring**: Reverse-topological traversal computes each node's
  `critical_path_depth` (longest distance to any root target) so bottleneck
  derivations are prioritized first.

### 2. Parallel Work-Stealing Scheduler (`nix_rs_build::scheduler`)

`BuildScheduler` coordinates a scoped pool of `max_jobs` worker threads:

- **Work-stealing deques with critical-path priority**: Each worker maintains a
  local priority-ordered ready deque (popping from the front for cache locality
  on newly unblocked dependents) and steals from the back of the busiest sibling
  deque when idle, parking on a shared `Condvar` with zero busy-spinning.
- **Dynamic `NIX_BUILD_CORES` allocation**: When `cores_per_job == 0`, each
  started build receives `(host_cores / (active_jobs + queued_ready).clamp(1, max_jobs)).max(1)`
  so serial bottlenecks use all host cores while parallel builds avoid
  oversubscription.
- **Fail-fast vs `--keep-going`**: Under default fail-fast mode, the first
  builder error or timeout sets an atomic cancellation flag that immediately
  terminates all in-flight sandboxes. Under `keep_going = true`, transitive
  dependents of failed nodes are marked blocked while independent branches run to
  completion.

### 3. Zero-Allocation Post-Fork Linux Namespace Sandbox (`nix_rs_build::sandbox`)

Because the scheduler executes multiple derivation builds concurrently across
threads, calling Rust allocators or mutexes after `fork()` is unsafe. All
sandbox state (`PreparedSandbox`: `CString` mount paths, `statvfs` mount-flag
snapshots, UID/GID map buffers, `argv`, and `envp`) is pre-allocated in the
parent before `fork()`.

The sandbox uses a two-stage process hierarchy:

1. **Helper process** (`setpgid(0, 0)`):
   - Calls `unshare(CLONE_NEWUSER | CLONE_NEWNS | CLONE_NEWPID | CLONE_NEWNET | CLONE_NEWUTS | CLONE_NEWIPC)`
     (omitting `CLONE_NEWNET` only when explicitly enabled for fixed-output derivations).
   - Configures `/proc/self/setgroups` (`deny`), `/proc/self/uid_map` (`1000 <euid> 1`),
     and `/proc/self/gid_map` (`100 <egid> 1`).
   - Brings up loopback `lo` (`IFF_UP | IFF_RUNNING`) via `ioctl(SIOCSIFFLAGS)`.
   - Sets UTS hostname to `localhost` and domainname to `(none)`.
   - Marks `/` `MS_REC | MS_PRIVATE`, bind-mounts `chroot_root` onto itself,
     mounts `/dev/shm` (`tmpfs`), and bind-mounts `/build`, `/dev/{null,zero,full,random,urandom,tty,ptmx}`,
     every store path in the input's transitive runtime closure (remounted
     `MS_BIND | MS_REMOUNT | MS_RDONLY` while preserving host `statvfs` flags
     such as `MS_NOSUID | MS_NODEV | MS_NOATIME` required on NixOS), and `/bin/sh`
     (discovered from Nix `sandbox-paths` or canonicalized host `/bin/sh` plus its
     store closure via `LocalStoreReader::query_closure`).
2. **Builder process (PID 1 in new PID namespace)**:
   - Sets `prctl(PR_SET_PDEATHSIG, SIGKILL)`, mounts a fresh `/proc`, executes
     `pivot_root(".", ".oldroot")`, detaches and removes `/.oldroot`, enters
     `/build`, redirects stdio, sets `PR_SET_NO_NEW_PRIVS`, and calls `execve`.
   - Because `euid == 1000` (non-root), the kernel clears all effective
     capabilities on `execve` (`CapEff == 0`).

Errors before `execve` are reported over a `CLOEXEC` pipe as `(stage, errno)`.
Wall-clock timeouts (`timeout`), silence timeouts (`max_silent_time`), and
cancellation kill the entire process group (`kill(-helper_pid, SIGKILL)`) and
PID-1 namespace, killing all grandchildren cleanly. A RAII `SandboxTempDir` guard
recursively restores write permissions (`remove_dir_all_force`) before unlinking,
guaranteeing zero leaked temporary directories on success, failure, or timeout.

### 4. Output Verification, Reference Scanning & Atomic Publication (`nix_rs_build::verify`)

After PID 1 exits 0:

1. All declared outputs are verified to exist and staged into hidden temp paths
   inside the target physical store directory (all-or-nothing before publication).
2. Trees are walked without following symlinks: FIFOs, sockets, and device nodes
   are rejected (`BuildError::InvalidOutput`).
3. A streaming overlap-preserving `ReferenceScanner` scans all regular files and
   symlink targets for `<store_dir>/<32-nix32>` hashes belonging to the input
   closure or sibling outputs, enforcing `allowedReferences` and
   `disallowedReferences`.
4. Permissions are canonicalized bottom-up (`0o444` regular files, `0o555`
   executables and directories, SUID/SGID stripped) and timestamps normalized to
   Unix epoch `1`.
5. Canonical NAR SHA-256 and NAR size are computed via `nix_rs_core::nar::encode`;
   fixed-output derivations verify flat or recursive digests against the declared
   hash (`BuildError::OutputHashMismatch`).
6. Verified outputs are published atomically via `renameat2(..., RENAME_NOREPLACE)`
   and registered in `LocalBuildStore` (including Nix-compatible `ValidPaths` and
   `Refs` SQLite tables when a local store root is used).

### 5. CLI Routing (`nix-rs-cli`)

`Subsystem::Build` remains `Passthrough` by default until flake evaluation and
substituter realization are integrated into the build pipeline. Opting in with
`NIX_RS_NATIVE=build` or `NIX_RS_SHADOW=build` routes local `.drv` builds
(`DRV`, `DRV^out`, `DRV^*`) through `BuildScheduler`, leaving flake installables
and `--expr` builds in `Passthrough`.

## Consequences

- Pure `.drv` builds execute in full Linux namespace isolation on NixOS without
  root privileges or `nix-daemon`, producing bit-for-bit identical output store
  paths and NAR hashes to upstream Nix.
- Outputs built into `--store local?root=<dir>` are immediately inspectable via
  native `nix-rs path-info --store local?root=<dir>`.
- Floating content-addressed derivations, dynamic derivation outputs
  (`xp-dyn-drv`), `builtin:*` builders, and macOS Seatbelt sandboxing remain
  future Phase 5 work (`P5-02` / `P5-03`).

# `unsafe` Code Audit Inventory

This document tracks every `unsafe` block, `unsafe fn`, and `unsafe impl` in the
`nix-rs` workspace, along with compile-time `#![forbid(unsafe_code)]` enforcement
boundaries and soundness justifications.

Every `unsafe` occurrence in this repository must:
1. Have no zero-regression safe Rust or `rustix` equivalent.
2. Carry an inline `// SAFETY:` comment (and `# Safety` doc section on `unsafe fn`).
3. Be listed in this inventory.

---

## 1. Crate-Level & Module-Level Enforcement Summary

| Crate | Enforcement | `src/` `unsafe` sites (Before -> After) | Test `unsafe` sites (Before -> After) | Notes |
| --- | --- | --- | --- | --- |
| `nix-rs-core` | `#![forbid(unsafe_code)]` + `[lints.rust] unsafe_code = "forbid"` | `0 -> 0` | `0 -> 0` | 100% safe Rust across library and tests. |
| `nix-rs-fetcher` | `#![forbid(unsafe_code)]` + `[lints.rust] unsafe_code = "forbid"` | `0 -> 0` | `3 -> 0` | Replaced Linux `libc::inotify_*` / `from_raw_fd` in `lazy_tree/tests.rs` with safe `rustix::fs::inotify`. |
| `nix-rs-cli` | `#![forbid(unsafe_code)]` + `[lints.rust] unsafe_code = "forbid"` | `1 -> 0` | `0 -> 0` | Dropped `libc` dependency; shadow telemetry calls audited `nix_rs_build::rusage::self_and_children_usage()`. |
| `nix-rs-store` | `#![forbid(unsafe_code)]` in `src/lib.rs` | `2 -> 0` | `1 -> 1` (non-Linux only) | Replaced macOS `libc::clonefile` with safe `rustix::fs::fclonefileat` shared in `unpack/share.rs`; replaced Linux `getrusage` in `tests/unpack/benchmark.rs` with safe `/proc/self/status` `VmHWM` parsing. |
| `nix-rs-eval` | `#[forbid(unsafe_code)]` on all 18 pure modules (`ast`, `bytecode`, `compiler`, `diagnostic`, `lexer`, `literal`, `parser`, `validate`, `vm::{call,context,derivation,ops,output,pool,tests}`, and root test modules) | `27 -> 25` | `0 -> 0` | Eliminated `unsafe` in `vm/call.rs` and `vm/derivation.rs` via safe `ShardedArena::{push_cyclic, push_n_cyclic}`. Remaining `unsafe` is strictly isolated to lock-free VM heap primitives (`vm/heap.rs`) and stack-private set construction (`vm/mod.rs`). |
| `nix-rs-build` | `#[forbid(unsafe_code)]` on `attrs`, `dag`, `error`, `scheduler`, `store`, `verify`, `sandbox_macos` and non-Linux `sandbox` | `20 -> 7` | `0 -> 0` | Eliminated 14 `unsafe` sites (`verify.rs` `renameat2`/`utimensat`, `sandbox.rs` `kill` and `pre_exec`, and all parent-side `sandbox_linux.rs` syscalls) via safe standard library and `rustix` wrappers. Added 1 audited `rusage.rs` wrapper. |
| **Workspace Total** | **4/6 crate libraries `#![forbid(unsafe_code)]`** | **`50 -> 32`** | **`4 -> 1`** | **21 `unsafe` sites eliminated (54 -> 33 total).** |

---

## 2. Eliminated `unsafe` Sites (Audit Log)

| Previous Location | Removed `unsafe` Usage | Safe Replacement |
| --- | --- | --- |
| `crates/nix-rs-fetcher/src/lazy_tree/tests.rs` | `libc::inotify_init1`, `File::from_raw_fd`, `libc::inotify_add_watch` (3 sites) | `rustix::fs::inotify::{init, add_watch}` + `fs::File::from(OwnedFd)` |
| `crates/nix-rs-cli/src/shadow.rs` | `libc::getrusage` (1 site) | Delegated to audited `nix_rs_build::rusage::self_and_children_usage()`; removed `libc` from `nix-rs-cli` |
| `crates/nix-rs-store/src/cas/store.rs` | macOS `libc::clonefile` (1 site) | `rustix::fs::fclonefileat(input, CWD, destination, CloneFlags::NOOWNERCOPY)` |
| `crates/nix-rs-store/src/unpack/files.rs` | macOS `libc::clonefile` (1 site) | `rustix::fs::fclonefileat(input, CWD, destination, CloneFlags::NOOWNERCOPY)` |
| `crates/nix-rs-store/tests/unpack/benchmark.rs` | Linux `libc::getrusage` (replaced on Linux) | Safe `/proc/self/status` `VmHWM:` parsing on Linux |
| `crates/nix-rs-eval/src/vm/call.rs` | `SetSlot::as_mut_unshared` for self-referential `builtins` (1 site) | Safe `ShardedArena::push_cyclic` |
| `crates/nix-rs-eval/src/vm/derivation.rs` | `SetSlot::as_mut_unshared` for multi-output derivation sets (1 site) | Safe `ShardedArena::push_n_cyclic` |
| `crates/nix-rs-build/src/verify.rs` | `libc::syscall(SYS_renameat2, ...)` and `libc::utimensat` (2 sites) | `rustix::fs::renameat_with(..., RenameFlags::NOREPLACE)` and `rustix::fs::utimensat(..., AtFlags::SYMLINK_NOFOLLOW)` |
| `crates/nix-rs-build/src/sandbox.rs` | `CommandExt::pre_exec` calling `libc::setpgid` (1 site) | Safe `CommandExt::process_group(0)` for staged builders |
| `crates/nix-rs-build/src/sandbox.rs` | `libc::kill(-pid, SIGKILL)` / `libc::kill(pid, SIGKILL)` (3 sites) | Safe `kill_and_reap()` via `rustix::process::{kill_process_group, kill_process}` |
| `crates/nix-rs-build/src/sandbox_linux.rs` | Custom `OwnedFd` `libc::close`, `libc::pipe2`, `mem::zeroed()` + `libc::statvfs`, `libc::geteuid`/`getegid`, `libc::fcntl`, parent `libc::read` (x3), `libc::waitpid`, `libc::poll`, `kill_and_reap` (8 blocks) | `std::os::fd::OwnedFd`, `rustix::pipe::pipe_with`, `rustix::fs::{statvfs, fcntl_getfl, fcntl_setfl}`, `rustix::process::{geteuid, getegid, waitpid, kill_process, kill_process_group}`, `rustix::io::read`, `rustix::event::poll` |

---

## 3. Complete Inventory of Remaining `unsafe` Code

### 3.1 `nix-rs-build` (OS Process Isolation & Telemetry Boundary — 7 sites)

The parent holds a process-wide mutex across pipe creation, fork and closing
all writer ends. It moves every pipe descriptor above 5 with safe
`fcntl_dupfd_cloexec`. The child never touches the inherited mutex. In
`sandbox_helper_main`, `dup3(O_CLOEXEC)` assigns the log, error and status
writers to 3 through 5 without overwriting any source. `SYS_close_range`
closes all descriptors from 6 through `UINT_MAX` in the child's private
table. Failure aborts setup. The helper uses a zeroed C `sigaction` with
an initialized empty mask and `SIG_DFL` for `SIGPIPE` and `SIGCHLD`, then
clears the inherited signal mask before the PID namespace fork. The builder
closes the status pipe, duplicates the log onto stdout and stderr and closes
the original. Exec closes the remaining error channel. Interrupted waits
retry. Other failures use the setup error pipe, and the parent requires
both a successful helper and a complete status record. Safe Rust monitors
nonblocking logs and polls the pidfd when available.


The [macOS Seatbelt launcher](ADRs/0021-darwin-seatbelt-and-apfs.md) uses safe
`std::process::Command` with a private deny-by-default profile. It does not call
the sandbox C API or install a post-fork callback. Six Linux-only sites below
are excluded on macOS, leaving only resource telemetry. APFS cloning stays
within the store library's `forbid(unsafe_code)` boundary through the safe
`rustix` wrapper, with a borrowed source file descriptor and exclusive destination.

| Location | Construct | Category | Safety Justification |
| --- | --- | --- | --- |
| `crates/nix-rs-build/src/rusage.rs:24` | `unsafe` block (`libc::getrusage`, `MaybeUninit::assume_init`) | POSIX FFI | Neither `std` nor `rustix` exposes `getrusage(2)`. `who` is `RUSAGE_SELF` or `RUSAGE_CHILDREN`, the `MaybeUninit<libc::rusage>` buffer is properly aligned and writable, and `assume_init()` executes only when `getrusage` returns `0`. |
| `crates/nix-rs-build/src/sandbox_linux.rs:534` | `unsafe` block (`libc::fork`) | Post-fork syscall | Required to enter Linux namespaces (`CLONE_NEWUSER\|NEWNS\|NEWPID\|NEWNET\|NEWUTS\|NEWIPC`) with a PID-1 builder. All `CString` paths, mount descriptors, `argv`, and `envp` tables are pre-allocated in `PreparedSandbox` before `fork()`; the child never allocates or acquires locks and terminates via `execve` or `_exit`. |
| `crates/nix-rs-build/src/sandbox_linux.rs:545` | `unsafe` block (child entry closing read FDs & calling `sandbox_helper_main`) | Post-fork syscall | Executes only when `fork()` returns `0`; closes inherited pipe read descriptors with async-signal-safe `libc::close` and enters `sandbox_helper_main` (never returns). |
| `crates/nix-rs-build/src/sandbox_linux.rs:698` | `unsafe fn fail_child` | Post-fork syscall | Async-signal-safe error reporter in the forked child; reads `*libc::__errno_location()`, writes an 8-byte stack buffer to `err_fd` with retry on interruption, and calls `libc::_exit(126)`. |
| `crates/nix-rs-build/src/sandbox_linux.rs:716` | `unsafe fn write_proc_file` | Post-fork syscall | Writes pre-formatted `setgroups`/`uid_map`/`gid_map` bytes to a static NUL-terminated `/proc/self/*` path using only async-signal-safe `open`/`write`/`close`. Interrupted opens and writes retry, zero-length writes fail and close is never retried. |
| `crates/nix-rs-build/src/sandbox_linux.rs:759` | `unsafe fn bring_up_lo` | Post-fork syscall | Brings up loopback `lo` inside the newly unshared `CLONE_NEWNET` namespace via `socket`/`ioctl(SIOCGIFFLAGS/SIOCSIFFLAGS)`/`close` on a zero-initialized C POD `libc::ifreq`. |
| `crates/nix-rs-build/src/sandbox_linux.rs:796` | `unsafe fn sandbox_helper_main` | Post-fork syscall | Zero-allocation Linux namespace setup (`setpgid`, `unshare`, `write_proc_file`, `bring_up_lo`, `sethostname`/`setdomainname`, `mount`, nested `fork` for PID 1, `prctl`, `SYS_pivot_root`, `umount2`, `rmdir`, `chdir`, `umask`, `open`/`dup2`, `execve`, `waitpid`, `_exit`). Every pointer comes from static `CStr` literals or pre-allocated `CString`/NULL-terminated tables owned by `PreparedSandbox`. |

### 3.2 `nix-rs-eval` (Lock-Free Parallel VM Heap — 25 sites)

Why these remain: replacing `ShardedArena`, `SetSlot`, or `AtomicThunk` with `Mutex`/`RwLock` would introduce atomic RMW cache-line bouncing on every attribute lookup, thunk read, and arena dereference across worker threads, directly regressing parallel evaluator throughput (see [ADR 0014](ADRs/0014-parallel-thunk-evaluation.md)). All non-heap modules in `nix-rs-eval` enforce `#[forbid(unsafe_code)]`.

| Location | Construct | Category | Safety Justification |
| --- | --- | --- | --- |
| `crates/nix-rs-eval/src/vm/heap.rs:140` | `unsafe` block (`Shard::push`) | Lock-free arena | `offset < bucket_cap(bucket)` by `bucket_location`; `base` points to an allocated bucket of that capacity; single-writer ownership per shard guarantees exclusive write to the uninitialized slot before `self.len` is published with `Ordering::Release`. |
| `crates/nix-rs-eval/src/vm/heap.rs:159` | `unsafe` block (`Shard::push_n`) | Lock-free arena | Same bounds and single-writer-per-shard invariant as `Shard::push`, publishing `start + count` via `Ordering::Release`. |
| `crates/nix-rs-eval/src/vm/heap.rs:177` | `unsafe` block (`Shard::get`) | Lock-free arena | `index` comes from a published `ArenaId` whose transfer synchronized-with `push`/`push_n`, and `buckets[bucket]` is loaded with `Ordering::Acquire`; buckets never relocate for the lifetime of `Shard`. |
| `crates/nix-rs-eval/src/vm/heap.rs:196` | `unsafe` block (`Shard::drop`, `Box::from_raw`) | Lock-free arena | Reconstructs the exact `Box<[UnsafeCell<MaybeUninit<T>>]>` created by `Box::into_raw(vec.into_boxed_slice())` in `ensure_bucket` with length `cap` under exclusive `&mut self`. |
| `crates/nix-rs-eval/src/vm/heap.rs:200` | `unsafe` block (`Shard::drop`, `assume_init_drop`) | Lock-free arena | Drops initialized slots `0..init_count` in bucket `b` exactly once under exclusive `&mut self`. |
| `crates/nix-rs-eval/src/vm/heap.rs:217` | `unsafe impl Sync for ShardedArena<T>` | Send/Sync marker | Requires `T: Send + Sync`; single writer per shard + Release/Acquire publication guarantees concurrent readers only observe immutable initialized `T` references. |
| `crates/nix-rs-eval/src/vm/heap.rs:218` | `unsafe impl Send for ShardedArena<T>` | Send/Sync marker | Requires `T: Send`; owned heap buckets can safely move across threads and drop on another thread. |
| `crates/nix-rs-eval/src/vm/heap.rs:293` | `unsafe impl Send for SetSlot` | Send/Sync marker | Inner `Attrs` (`BTreeMap<Arc<str>, Value>`) is `Send + Sync`; all mutation finishes on the creating worker before publication. |
| `crates/nix-rs-eval/src/vm/heap.rs:296` | `unsafe impl Sync for SetSlot` | Send/Sync marker | Post-publication accesses across worker threads are strictly read-only `&Attrs`. |
| `crates/nix-rs-eval/src/vm/heap.rs:308` | `unsafe` block (`SetSlot::as_ref`) | Lock-free attrset | Read-only shared borrow; no concurrent `&mut Attrs` exists outside the creating worker's unshared construction sequence. |
| `crates/nix-rs-eval/src/vm/heap.rs:319` | `unsafe fn SetSlot::as_mut_unshared` | Lock-free attrset | Exposes `&mut Attrs` solely to callers holding exclusive unshared ownership prior to publication. |
| `crates/nix-rs-eval/src/vm/heap.rs:321` | `unsafe` block (`SetSlot::as_mut_unshared` body) | Lock-free attrset | Caller upholds exclusive single-worker ownership and no aliasing `&Attrs` borrows. |
| `crates/nix-rs-eval/src/vm/heap.rs:431` | `unsafe impl Send for AtomicThunk` | Send/Sync marker | `ThunkPayload` is synchronized by `state_owner` (`AtomicU32`) and contains only `Send + Sync` values (`ThunkExpr`, `Value`, `u32`, `Arc<str>`). |
| `crates/nix-rs-eval/src/vm/heap.rs:432` | `unsafe impl Sync for AtomicThunk` | Send/Sync marker | Strict state machine (`Unevaluated -> Pending -> Awaited -> Evaluated\|Failed`) ensures exclusive owner write before `AcqRel` publication and immutable reads thereafter. |
| `crates/nix-rs-eval/src/vm/heap.rs:475` | `unsafe` block (`AtomicThunk::try_read_finished`, `STATE_EVALUATED`) | Lock-free thunk | `Acquire` load observed `STATE_EVALUATED`, synchronizing with `finish_ok`'s `AcqRel` swap; `payload` is immutable. |
| `crates/nix-rs-eval/src/vm/heap.rs:481` | `unsafe` block (`AtomicThunk::try_read_finished`, `STATE_FAILED`) | Lock-free thunk | `Acquire` load observed `STATE_FAILED`, synchronizing with `finish_err`'s `AcqRel` swap; `payload` is immutable. |
| `crates/nix-rs-eval/src/vm/heap.rs:498` | `unsafe` block (`AtomicThunk::try_claim`, `STATE_EVALUATED`) | Lock-free thunk | `Acquire` load observed `STATE_EVALUATED`; `payload` is finalized and immutable. |
| `crates/nix-rs-eval/src/vm/heap.rs:506` | `unsafe` block (`AtomicThunk::try_claim`, `STATE_FAILED`) | Lock-free thunk | `Acquire` load observed `STATE_FAILED`; `payload` is finalized and immutable. |
| `crates/nix-rs-eval/src/vm/heap.rs:526` | `unsafe` block (`AtomicThunk::try_claim`, CAS winner) | Lock-free thunk | Unique `AcqRel` CAS winner from `STATE_UNEVALUATED -> STATE_PENDING` has exclusive access to `payload` until `finish_ok`/`finish_err`. |
| `crates/nix-rs-eval/src/vm/heap.rs:577` | `unsafe` block (`AtomicThunk::finish_ok`) | Lock-free thunk | Single owner writes `ThunkPayload::Evaluated` while state is `Pending`/`Awaited` (no other thread may read `payload`), then publishes via `AcqRel` swap. |
| `crates/nix-rs-eval/src/vm/heap.rs:593` | `unsafe` block (`AtomicThunk::finish_err`) | Lock-free thunk | Single owner writes `ThunkPayload::Failed` while state is `Pending`/`Awaited`, then publishes via `AcqRel` swap. |
| `crates/nix-rs-eval/src/vm/mod.rs:422` | `unsafe fn WorkerVm::set_attrs_mut_unshared` | Lock-free attrset | Wrapper enforcing `debug_assert_eq!(id.shard(), self.worker_id)` before delegating to `SetSlot::as_mut_unshared`. |
| `crates/nix-rs-eval/src/vm/mod.rs:425` | `unsafe` block (`WorkerVm::set_attrs_mut_unshared` body) | Lock-free attrset | Delegates to `SetSlot::as_mut_unshared` under the caller's unshared construction invariant. |
| `crates/nix-rs-eval/src/vm/mod.rs:891` | `unsafe` block (`Task::Overrides`) | Lock-free attrset | `set` was allocated by `Op::NewSet` on this worker's private stack, is never bound to any lexical cell or published to another thread until construction completes, and `extra` is cloned from `overlay` before borrowing `set` mutably. |
| `crates/nix-rs-eval/src/vm/mod.rs:1107` | `unsafe` block (`Op::Insert` / `Op::InsertDynamic`) | Lock-free attrset | `set` is under construction on the owning worker's private stack and has never been published or aliased. |

### 3.3 `nix-rs-store` Integration Benchmark Test (Non-Linux Only — 1 site)

| Location | Construct | Category | Safety Justification |
| --- | --- | --- | --- |
| `crates/nix-rs-store/tests/unpack/benchmark.rs:63` | `unsafe` block (`#[cfg(not(target_os = "linux"))]` `libc::getrusage`) | Test benchmark (non-Linux) | `#[ignore]`d release RSS benchmark fallback for macOS/BSD where `/proc/self/status` does not exist. `usage` is a properly aligned writable `MaybeUninit<libc::rusage>` initialized by `getrusage(RUSAGE_SELF, ...)` and read only after asserting return code `0`. On Linux, `peak_kib()` parses `/proc/self/status` `VmHWM` in 100% safe Rust. Note: `nix-rs-store/src/lib.rs` enforces `#![forbid(unsafe_code)]`. |

---

## 4. Maintenance Rules

- Never remove `#![forbid(unsafe_code)]` or `[lints.rust] unsafe_code = "forbid"` from `nix-rs-core`, `nix-rs-fetcher`, `nix-rs-cli`, `nix-rs-store/src/lib.rs`, or the pure modules of `nix-rs-eval` and `nix-rs-build`.
- Before introducing any new `unsafe` block in `nix-rs-build` or `nix-rs-eval`:
  1. Check whether `std` or `rustix` provides a safe wrapper.
  2. Isolate it in the smallest possible private function or dedicated module.
  3. Document all preconditions in `# Safety` / `// SAFETY:` comments.
  4. Update this table in `docs/UNSAFE_AUDIT.md`.

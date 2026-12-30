//! Native Nix derivation DAG build scheduler and Linux/macOS build sandboxes.
//!
//! Provides:
//! - [`BuildDag`] — transitive `.drv` dependency resolution, cycle detection,
//!   already-valid pruning, topological ordering, and critical-path priority scoring.
//! - [`BuildScheduler`] — parallel critical-path DAG executor with dynamic
//!   `NIX_BUILD_CORES` allocation, fail-fast cancellation, `--keep-going`,
//!   wall-clock/silence timeouts, and structured lifecycle events.
//! - [`SandboxConfig`] / [`SandboxMode`] — zero-allocation post-fork Linux
//!   `CLONE_NEWUSER | CLONE_NEWNS | CLONE_NEWPID | CLONE_NEWNET | CLONE_NEWUTS | CLONE_NEWIPC`
//!   sandbox with `pivot_root`, read-only bind-mounted store closures, loopback-only
//!   networking, or macOS Seatbelt with per-build path and network rules.
//!   Both use scrubbed environments and RAII temp-dir teardown.
//! - [`LocalBuildStore`] — local physical store with Nix-compatible SQLite
//!   registration (`ValidPaths`/`Refs`), host backing-store closure expansion, and
//!   atomic output verification + publication.

#[forbid(unsafe_code)]
mod limits;

#[forbid(unsafe_code)]
pub mod attrs;
#[forbid(unsafe_code)]
pub mod dag;
#[forbid(unsafe_code)]
pub mod error;
pub mod rusage;
#[cfg_attr(not(target_os = "linux"), forbid(unsafe_code))]
pub mod sandbox;
#[forbid(unsafe_code)]
pub mod scheduler;
#[forbid(unsafe_code)]
pub mod store;
#[forbid(unsafe_code)]
pub mod verify;

pub use dag::{BuildDag, BuildTarget, DrvNode};
pub use error::{BuildError, BuildResult};
pub use sandbox::{SandboxConfig, SandboxMode, SandboxPathMapping};
pub use scheduler::{
    BuildConfig, BuildEvent, BuildEventHook, BuildReport, BuildScheduler, BuiltDerivation,
};
pub use store::{remove_dir_all_force, BackingStore, BuiltPathInfo, LocalBuildStore, SharedBuildStore};
pub use verify::{canonicalize_tree, hash_nar_with_size, RefScanSink};

pub const STATUS: &str = "native-scheduler-sandbox";

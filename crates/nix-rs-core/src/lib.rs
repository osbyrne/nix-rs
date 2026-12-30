//! Core Nix data types and codecs (store paths, nixbase32, NAR, `.drv` ATerm).

#![forbid(unsafe_code)]

mod limits;

mod blake3;
pub mod derivation;
pub mod hash;
mod legacy_hash;
pub mod nar;
pub mod nixbase32;
pub mod store_path;

pub use hash::{Hash, HashAlgorithm, Sha256Digest};
pub use store_path::{
    make_fixed_output_path, make_store_path, make_text_path, placeholder, FileIngestionMethod,
    StorePath, StorePathError,
};

/// Standard Nix store directory prefix.
pub const DEFAULT_STORE_DIR: &str = "/nix/store";

/// Standalone operation forbids both local and remote bootstrap commands.
pub fn no_bootstrap() -> bool {
    std::env::var_os("NIX_RS_NO_BOOTSTRAP").as_deref() == Some(std::ffi::OsStr::new("1"))
}

/// Subsystems tracked by the Strangler Fig router.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Subsystem {
    Hash,
    Nar,
    Derivation,
    Fetcher,
    Store,
    Eval,
    Build,
}

impl Subsystem {
    pub const ALL: [Subsystem; 7] = [
        Subsystem::Hash,
        Subsystem::Nar,
        Subsystem::Derivation,
        Subsystem::Fetcher,
        Subsystem::Store,
        Subsystem::Eval,
        Subsystem::Build,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Subsystem::Hash => "hash",
            Subsystem::Nar => "nar",
            Subsystem::Derivation => "derivation",
            Subsystem::Fetcher => "fetcher",
            Subsystem::Store => "store",
            Subsystem::Eval => "eval",
            Subsystem::Build => "build",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "hash" => Some(Subsystem::Hash),
            "nar" => Some(Subsystem::Nar),
            "derivation" | "drv" => Some(Subsystem::Derivation),
            "fetcher" | "flake" => Some(Subsystem::Fetcher),
            "store" | "path-info" | "copy" | "gc" => Some(Subsystem::Store),
            "eval" => Some(Subsystem::Eval),
            "build" | "shell" | "run" => Some(Subsystem::Build),
            _ => None,
        }
    }
}

/// Execution mode for a subsystem in the Strangler Fig migration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DispatchMode {
    /// Forward directly to pinned upstream bootstrap `nix`.
    Passthrough,
    /// Run both native implementation and bootstrap `nix`, failing on any divergence.
    ShadowVerify,
    /// Execute native Rust implementation directly.
    Native,
}

impl DispatchMode {
    pub fn as_str(self) -> &'static str {
        match self {
            DispatchMode::Passthrough => "passthrough",
            DispatchMode::ShadowVerify => "shadow",
            DispatchMode::Native => "native",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn subsystem_roundtrip() {
        for sub in Subsystem::ALL {
            assert_eq!(Subsystem::parse(sub.as_str()), Some(sub));
        }
    }
}

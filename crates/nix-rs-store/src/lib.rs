//! Local Nix store SQLite reader (WAL-friendly, read-only), store path
//! metadata types, closure traversal, signed cache queries, verified NAR
//! imports, and content-addressed chunk store (FastCDC + BLAKE3 Merkle trees).

#![forbid(unsafe_code)]

pub mod cas;
pub mod db;
pub mod narinfo;
pub mod path_info;
pub mod realize;
pub mod substituter;
pub mod unpack;

pub use cas::{
    blake3_hash, Blake3Digest, Blake3Hasher, ChunkCompression, ChunkRef, ChunkSource, ChunkStore,
    ChunkStoreConfig, ChunkingConfig, DeltaSyncReport, DirEntry, DirEntryKind, DirectoryNode,
    FileManifest, FileRef, IngestReport, Normalization, StorageStats, StoreObjectRoot,
};
pub use db::{
    LocalStoreReader, RetryPolicy, StoreConfig, StoreError, StoreResult, DEFAULT_STATE_DIR,
};
pub use narinfo::{NarInfo, TrustedKey, NIXOS_CACHE_KEY};
pub use path_info::{
    compute_closure_sizes, follow_links_to_store_path, topo_sort_paths, ContentAddress, StoreHash,
    ValidPathInfo,
};
pub use realize::{
    exists_in_store, narinfo_config_from_nix_conf, parse_nix_conf_substituters, realize_paths,
    realize_paths_async, RealizeConfig, RealizeReport,
};
pub use substituter::{LookupResult, NarInfoClient, NarInfoConfig, NarInfoHit};
pub use unpack::{unpack_nar, Deduplication};

pub const STATUS: &str = "native-reader";

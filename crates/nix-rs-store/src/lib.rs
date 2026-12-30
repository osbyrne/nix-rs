//! Local Nix store SQLite reader (WAL-friendly, read-only), unified store
//! layout & transactional DB writer, store path metadata types, CSR dependency
//! graph, signed cache queries, verified NAR imports, copy/GC/daemon engines,
//! and content-addressed chunk store (FastCDC + BLAKE3 Merkle trees).

#![forbid(unsafe_code)]

mod limits;

pub mod cas;
pub mod copy;
pub mod daemon;
pub mod db;
pub mod gc;
pub mod graph;
pub mod layout;
pub mod narinfo;
pub mod path_info;
pub mod realize;
pub mod ssh_serve;
pub mod substituter;
pub mod unpack;
pub(crate) mod util;

pub use cas::{
    blake3_hash, Blake3Digest, Blake3Hasher, ChunkCompression, ChunkRef, ChunkSource, ChunkStore,
    ChunkStoreConfig, ChunkingConfig, DeltaSyncReport, DirEntry, DirEntryKind, DirectoryEntries,
    DirectoryNode, FileManifest, FileRef, IngestReport, Normalization, StorageStats,
    StoreObjectRoot,
};
pub use copy::{
    copy_paths, query_all_local_paths, CopyCompression, CopyConfig, CopyReport, StoreEndpoint,
};
pub use daemon::DaemonConfig;
pub use db::{
    LocalStoreReader, RetryPolicy, StoreConfig, StoreError, StoreResult, DEFAULT_STATE_DIR,
};
pub use gc::{
    collect_garbage, discover_gc_roots, parse_size, remove_path_force, GcConfig, GcReport,
};
pub use graph::{PathId, StoreGraph};
pub use layout::{LockMode, StoreDbWriter, StoreLayout, StoreLock};
pub use narinfo::{NarInfo, SecretKey, TrustedKey, NIXOS_CACHE_KEY};
pub use path_info::{
    compute_closure_sizes, follow_links_to_store_path, topo_sort_paths, ContentAddress,
    ValidPathInfo,
};
pub use realize::{
    exists_in_store, narinfo_config_from_nix_conf, parse_nix_conf_substituters, realize_paths,
    realize_paths_async, RealizeConfig, RealizeReport,
};
pub use ssh_serve::{serve_local_store, ServeClient, ServeLimits, SshOptions, SshServeSession};
pub use substituter::{LookupResult, NarInfoClient, NarInfoConfig, NarInfoHit};
pub use unpack::{unpack_nar, Deduplication};

pub const STATUS: &str = "native-reader";

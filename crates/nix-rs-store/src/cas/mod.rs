//! Content-addressed chunk store using FastCDC 2020 chunking and BLAKE3 Merkle trees.
//!
//! Deduplicates local Nix store objects at both the directory-tree and
//! sub-file chunk levels, reconstructs exact canonical NAR byte streams,
//! bridges cleanly to `/nix/store`, and enables Merkle delta synchronization
//! for binary caches.

pub mod blake3;
pub mod fastcdc;
pub mod merkle;
pub mod store;

pub use blake3::{blake3_hash, Blake3Digest, Blake3Hasher};
pub use fastcdc::{
    ChunkingConfig, Normalization, SliceChunker, StreamingChunker, ABSOLUTE_MAX_CHUNK_SIZE,
    DEFAULT_AVG_CHUNK_SIZE, DEFAULT_MAX_CHUNK_SIZE, DEFAULT_MIN_CHUNK_SIZE,
};
pub use merkle::{
    ChunkRef, DirEntry, DirEntryKind, DirectoryEntries, DirectoryNode, FileManifest, FileRef,
    StoreObjectRoot,
};
pub use store::{
    ChunkCompression, ChunkSource, ChunkStore, ChunkStoreConfig, DeltaSyncReport, IngestReport,
    StorageStats,
};

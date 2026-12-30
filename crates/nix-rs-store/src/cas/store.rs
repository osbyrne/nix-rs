//! On-disk content-addressed chunk store, NAR bridge, `/nix/store`
//! materialization, and Merkle delta synchronization.

use crate::cas::blake3::{blake3_hash, Blake3Digest, Blake3Hasher};
use crate::cas::fastcdc::{ChunkingConfig, StreamingChunker, ABSOLUTE_MAX_CHUNK_SIZE};
use crate::cas::merkle::{
    validate_entry_name, ChunkRef, DirEntryKind, DirectoryNode, DirectoryNodeBuilder, FileManifest,
    FileRef, StoreObjectRoot,
};
use crate::unpack::Deduplication;
use nix_rs_core::{nar, StorePath};
use ring::digest::{Context as Sha256Context, SHA256};
use rustc_hash::FxHashMap;
use rustc_hash::FxHashSet;
use rustix::fs::{renameat_with, RenameFlags, CWD};

use std::ffi::OsStr;
use std::fs::{self, File, Permissions};
use std::io::{self, IoSlice, Read, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{symlink, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

const NAR_ZEROES: [u8; 8] = [0; 8];
use crate::limits::MAX_TREE_DEPTH;

// Pre-framed 8-byte-aligned static NAR token clusters to minimize hash/write calls.
const NAR_FRAMED_MAGIC: &[u8] = b"\x0d\x00\x00\x00\x00\x00\x00\x00nix-archive-1\x00\x00\x00";
const NAR_FRAMED_DIR_OPEN: &[u8] = concat_nar_dir_open();
const NAR_FRAMED_ENTRY_OPEN: &[u8] = concat_nar_entry_open();
const NAR_FRAMED_NODE: &[u8] = b"\x04\x00\x00\x00\x00\x00\x00\x00node\x00\x00\x00\x00";
const NAR_FRAMED_CLOSE: &[u8] = b"\x01\x00\x00\x00\x00\x00\x00\x00)\x00\x00\x00\x00\x00\x00\x00";
const NAR_FRAMED_REGULAR_OPEN: &[u8] = concat_nar_regular_open();
const NAR_FRAMED_REGULAR_EXEC_OPEN: &[u8] = concat_nar_regular_exec_open();
const NAR_FRAMED_SYMLINK_OPEN: &[u8] = concat_nar_symlink_open();

const fn concat_nar_dir_open() -> &'static [u8] {
    // "(", "type", "directory"
    b"\x01\x00\x00\x00\x00\x00\x00\x00(\x00\x00\x00\x00\x00\x00\x00\
      \x04\x00\x00\x00\x00\x00\x00\x00type\x00\x00\x00\x00\
      \x09\x00\x00\x00\x00\x00\x00\x00directory\x00\x00\x00\x00\x00\x00\x00"
}

const fn concat_nar_entry_open() -> &'static [u8] {
    // "entry", "(", "name"
    b"\x05\x00\x00\x00\x00\x00\x00\x00entry\x00\x00\x00\
      \x01\x00\x00\x00\x00\x00\x00\x00(\x00\x00\x00\x00\x00\x00\x00\
      \x04\x00\x00\x00\x00\x00\x00\x00name\x00\x00\x00\x00"
}

const fn concat_nar_regular_open() -> &'static [u8] {
    // "(", "type", "regular", "contents"
    b"\x01\x00\x00\x00\x00\x00\x00\x00(\x00\x00\x00\x00\x00\x00\x00\
      \x04\x00\x00\x00\x00\x00\x00\x00type\x00\x00\x00\x00\
      \x07\x00\x00\x00\x00\x00\x00\x00regular\x00\
      \x08\x00\x00\x00\x00\x00\x00\x00contents"
}

const fn concat_nar_regular_exec_open() -> &'static [u8] {
    // "(", "type", "regular", "executable", "", "contents"
    b"\x01\x00\x00\x00\x00\x00\x00\x00(\x00\x00\x00\x00\x00\x00\x00\
      \x04\x00\x00\x00\x00\x00\x00\x00type\x00\x00\x00\x00\
      \x07\x00\x00\x00\x00\x00\x00\x00regular\x00\
      \x0a\x00\x00\x00\x00\x00\x00\x00executable\x00\x00\x00\x00\x00\x00\
      \x00\x00\x00\x00\x00\x00\x00\x00\
      \x08\x00\x00\x00\x00\x00\x00\x00contents"
}

const fn concat_nar_symlink_open() -> &'static [u8] {
    // "(", "type", "symlink", "target"
    b"\x01\x00\x00\x00\x00\x00\x00\x00(\x00\x00\x00\x00\x00\x00\x00\
      \x04\x00\x00\x00\x00\x00\x00\x00type\x00\x00\x00\x00\
      \x07\x00\x00\x00\x00\x00\x00\x00symlink\x00\
      \x06\x00\x00\x00\x00\x00\x00\x00target\x00\x00"
}

const CHUNK_ENCODING_RAW: u8 = 0x00;
const CHUNK_ENCODING_ZSTD: u8 = 0x01;

const HEX_DIGITS: &[u8; 16] = b"0123456789abcdef";

#[derive(Clone, Copy)]
enum ShardNamespace {
    Chunks = 0,
    Manifests = 1,
    Nodes = 2,
    Roots = 3,
    ByNar = 4,
}

impl ShardNamespace {
    const fn dir_name(self) -> &'static str {
        match self {
            Self::Chunks => "chunks",
            Self::Manifests => "manifests",
            Self::Nodes => "nodes",
            Self::Roots => "roots",
            Self::ByNar => "by-nar",
        }
    }
}

/// Lock-free 256-bit presence cache per sharded namespace so each shard
/// directory (`00`..`ff`) is created at most once per `ChunkStore` lifetime.
#[derive(Debug)]
struct ShardDirCache {
    created: [[AtomicU64; 4]; 5],
}

impl Default for ShardDirCache {
    fn default() -> Self {
        Self {
            created: std::array::from_fn(|_| std::array::from_fn(|_| AtomicU64::new(0))),
        }
    }
}

/// Optional per-chunk compression policy.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum ChunkCompression {
    /// Store raw chunk bytes (pure structural + FastCDC deduplication).
    #[default]
    None,
    /// Compress chunks with zstd when smaller than raw; falls back to raw otherwise.
    Zstd { level: i32 },
}

/// Configuration for a [`ChunkStore`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ChunkStoreConfig {
    pub chunking: ChunkingConfig,
    pub compression: ChunkCompression,
    /// Verify BLAKE3 digests on every read from disk.
    pub verify_on_read: bool,
}

impl Default for ChunkStoreConfig {
    fn default() -> Self {
        Self {
            chunking: ChunkingConfig::default(),
            compression: ChunkCompression::None,
            verify_on_read: true,
        }
    }
}

/// Detailed accounting returned by [`ChunkStore::ingest_nar`] and [`ChunkStore::ingest_path`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct IngestReport {
    pub root_digest: Blake3Digest,
    pub root: StoreObjectRoot,
    pub chunks_total: u64,
    pub chunks_new: u64,
    pub chunks_deduped: u64,
    pub chunk_bytes_logical: u64,
    pub chunk_bytes_written: u64,
    pub manifests_new: u64,
    pub manifests_deduped: u64,
    pub directories_new: u64,
    pub directories_deduped: u64,
}

/// On-disk storage statistics for a [`ChunkStore`].
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct StorageStats {
    pub chunk_count: u64,
    pub chunk_bytes: u64,
    pub manifest_count: u64,
    pub manifest_bytes: u64,
    pub directory_count: u64,
    pub directory_bytes: u64,
    pub root_count: u64,
    pub root_bytes: u64,
    pub index_bytes: u64,
    /// Sum of exact file byte lengths across all CAS objects and indexes.
    pub total_disk_bytes: u64,
    /// Sum of filesystem-allocated 512-byte blocks (`st_blocks * 512`).
    pub total_allocated_bytes: u64,
    /// Sum of `nar_size` across all stored `StoreObjectRoot`s.
    pub logical_nar_bytes: u64,
}

impl StorageStats {
    /// Fraction of logical NAR bytes saved on disk (`0.0..1.0`, or negative if overhead exceeds savings).
    pub fn dedup_savings_ratio(&self) -> f64 {
        if self.logical_nar_bytes == 0 {
            return 0.0;
        }
        1.0 - (self.total_disk_bytes as f64 / self.logical_nar_bytes as f64)
    }

    /// Fraction of logical NAR bytes saved measuring block-allocated disk usage.
    pub fn allocated_savings_ratio(&self) -> f64 {
        if self.logical_nar_bytes == 0 {
            return 0.0;
        }
        1.0 - (self.total_allocated_bytes as f64 / self.logical_nar_bytes as f64)
    }
}

/// Transport-independent source for content-addressed Merkle delta transfers.
///
/// Local [`ChunkStore`] instances implement this directly; remote HTTP/gRPC
/// binary caches plug into [`ChunkStore::sync_from`] by implementing these
/// four content-addressed object getters.
pub trait ChunkSource {
    fn fetch_root(&self, digest: Blake3Digest) -> io::Result<Vec<u8>>;
    fn fetch_directory(&self, digest: Blake3Digest) -> io::Result<Vec<u8>>;
    fn fetch_manifest(&self, digest: Blake3Digest) -> io::Result<Vec<u8>>;
    /// Return raw (uncompressed) chunk bytes matching `digest`.
    fn fetch_chunk(&self, digest: Blake3Digest) -> io::Result<Vec<u8>>;
}

impl<T: ChunkSource + ?Sized> ChunkSource for &T {
    fn fetch_root(&self, digest: Blake3Digest) -> io::Result<Vec<u8>> {
        (*self).fetch_root(digest)
    }

    fn fetch_directory(&self, digest: Blake3Digest) -> io::Result<Vec<u8>> {
        (*self).fetch_directory(digest)
    }

    fn fetch_manifest(&self, digest: Blake3Digest) -> io::Result<Vec<u8>> {
        (*self).fetch_manifest(digest)
    }

    fn fetch_chunk(&self, digest: Blake3Digest) -> io::Result<Vec<u8>> {
        (*self).fetch_chunk(digest)
    }
}

/// Summary of a Merkle delta synchronization via [`ChunkStore::sync_from`].
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct DeltaSyncReport {
    pub root_digest: Blake3Digest,
    pub already_present: bool,
    pub directories_transferred: u64,
    pub directories_skipped: u64,
    pub manifests_transferred: u64,
    pub manifests_skipped: u64,
    pub chunks_transferred: u64,
    pub chunks_skipped: u64,
    pub bytes_transferred: u64,
}

/// Local on-disk content-addressed chunk store using FastCDC and BLAKE3 Merkle trees.
#[derive(Clone, Debug)]
pub struct ChunkStore {
    root: PathBuf,
    tmp_dir: PathBuf,
    config: ChunkStoreConfig,
    shards: Arc<ShardDirCache>,
}

enum Visit<'a> {
    Node(&'a DirEntryKind),
    Entry(&'a [u8]),
    EndEntry,
    EndDirectory(&'a DirectoryNode),
}

/// Visit directory entries in NAR order. The visitor can prune a subtree by
/// returning None for its directory. Keep only the active ancestor chain.
fn walk_merkle(
    root: &DirEntryKind,
    mut visit: impl FnMut(Visit<'_>) -> io::Result<Option<DirectoryNode>>,
) -> io::Result<()> {
    let Some(dir) = visit(Visit::Node(root))? else {
        return Ok(());
    };
    let mut stack = vec![(dir, 0usize)];
    let mut remaining = crate::limits::TREE_ITEMS - 1;
    while let Some((dir, index)) = stack.last_mut() {
        if *index != 0 {
            visit(Visit::EndEntry)?;
        }
        let Some((name, child)) = dir.entry(*index) else {
            visit(Visit::EndDirectory(dir))?;
            stack.pop();
            continue;
        };
        *index += 1;
        remaining = remaining
            .checked_sub(1)
            .ok_or_else(|| invalid("CAS tree item limit exceeded"))?;
        visit(Visit::Entry(name))?;
        if let Some(next) = visit(Visit::Node(child))? {
            if stack.len() >= MAX_TREE_DEPTH {
                return Err(invalid("CAS Merkle tree exceeds maximum depth"));
            }
            stack.push((next, 0));
        }
    }
    Ok(())
}

impl ChunkStore {
    /// Open or initialize a content-addressed chunk store at `root`.
    pub fn open(root: impl Into<PathBuf>, config: ChunkStoreConfig) -> io::Result<Self> {
        let root = root.into();
        for sub in [
            "chunks",
            "manifests",
            "nodes",
            "roots",
            "by-nar",
            "by-path",
            "tmp",
        ] {
            fs::create_dir_all(root.join(sub))?;
        }
        let tmp_dir = root.join("tmp");
        Ok(Self {
            root,
            tmp_dir,
            config,
            shards: Arc::new(ShardDirCache::default()),
        })
    }

    /// Open or initialize a chunk store with default configuration.
    pub fn open_default(root: impl Into<PathBuf>) -> io::Result<Self> {
        Self::open(root, ChunkStoreConfig::default())
    }

    pub fn root_dir(&self) -> &Path {
        &self.root
    }

    pub fn config(&self) -> ChunkStoreConfig {
        self.config
    }

    fn sharded_hex_path(&self, dir_name: &str, hex: &[u8; 64]) -> PathBuf {
        let hex_str =
            std::str::from_utf8(hex).unwrap_or_else(|_| unreachable!("hex digits are ASCII"));
        let mut p = PathBuf::with_capacity(self.root.as_os_str().len() + dir_name.len() + 69);
        p.push(&self.root);
        p.push(dir_name);
        p.push(&hex_str[..2]);
        p.push(hex_str);
        p
    }

    fn sharded_path(&self, ns: ShardNamespace, digest: Blake3Digest) -> PathBuf {
        let mut hex = [0u8; 64];
        digest.write_hex_bytes(&mut hex);
        self.sharded_hex_path(ns.dir_name(), &hex)
    }

    fn shard_dir_path(&self, ns: ShardNamespace, shard: u8) -> PathBuf {
        let prefix = [
            HEX_DIGITS[(shard >> 4) as usize],
            HEX_DIGITS[(shard & 0x0f) as usize],
        ];
        let prefix_str =
            std::str::from_utf8(&prefix).unwrap_or_else(|_| unreachable!("hex digits are ASCII"));
        let dir_name = ns.dir_name();
        let mut p = PathBuf::with_capacity(self.root.as_os_str().len() + dir_name.len() + 4);
        p.push(&self.root);
        p.push(dir_name);
        p.push(prefix_str);
        p
    }

    #[inline]
    fn ensure_shard_dir(&self, ns: ShardNamespace, shard: u8) -> io::Result<()> {
        let word = (shard >> 6) as usize;
        let bit = 1u64 << (shard & 63);
        let slot = &self.shards.created[ns as usize][word];
        if (slot.load(Ordering::Acquire) & bit) != 0 {
            return Ok(());
        }
        let shard_dir = self.shard_dir_path(ns, shard);
        match fs::create_dir(&shard_dir) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                fs::create_dir_all(&shard_dir)?;
            }
            Err(e) => return Err(e),
        }
        slot.fetch_or(bit, Ordering::Release);
        Ok(())
    }

    fn by_nar_path(&self, nar_sha256: &[u8; 32]) -> PathBuf {
        let mut hex = [0u8; 64];
        write_hex_32(nar_sha256, &mut hex);
        self.sharded_hex_path("by-nar", &hex)
    }

    fn by_store_path(&self, store_path: &StorePath) -> PathBuf {
        self.root.join("by-path").join(store_path.base_name())
    }

    /// Atomically publish an immutable CAS object from up to two slices (avoiding
    /// extra framing copies), never overwriting an existing file.
    /// Returns `(was_new, bytes_written)`.
    fn publish_immutable_parts(
        &self,
        ns: ShardNamespace,
        shard: u8,
        dest: &Path,
        header: &[u8],
        body: &[u8],
    ) -> io::Result<(bool, u64)> {
        if dest.exists() {
            return Ok((false, 0));
        }
        self.ensure_shard_dir(ns, shard)?;
        let mut tmp = tempfile::Builder::new()
            .prefix(".obj-")
            .tempfile_in(&self.tmp_dir)?;
        write_all_pair(tmp.as_file_mut(), header, body)?;
        let total_len = (header.len() + body.len()) as u64;
        let tmp_path = tmp.into_temp_path();

        let res = match renameat_with(CWD, &*tmp_path, CWD, dest, RenameFlags::NOREPLACE) {
            Ok(()) => Ok(()),
            Err(err) if io::Error::from(err).kind() == io::ErrorKind::NotFound => {
                // Handle rare external deletion of a cached shard directory.
                if let Some(parent) = dest.parent() {
                    fs::create_dir_all(parent)?;
                }
                renameat_with(CWD, &*tmp_path, CWD, dest, RenameFlags::NOREPLACE)
                    .map_err(io::Error::from)
            }
            Err(err) => Err(io::Error::from(err)),
        };

        match res {
            Ok(()) => {
                // Keep the renamed file; disarm TempPath cleanup without unlinking dest.
                let _ = tmp_path.keep();
                Ok((true, total_len))
            }
            Err(io_err) if io_err.kind() == io::ErrorKind::AlreadyExists => {
                drop(tmp_path);
                Ok((false, 0))
            }
            Err(io_err) => {
                drop(tmp_path);
                Err(io_err)
            }
        }
    }

    /// Atomically write or update an index entry (e.g. `by-nar` or `by-path`).
    fn write_index(
        &self,
        shard: Option<(ShardNamespace, u8)>,
        dest: &Path,
        payload: &[u8],
    ) -> io::Result<()> {
        if let Some((ns, byte)) = shard {
            self.ensure_shard_dir(ns, byte)?;
        }
        let mut tmp = tempfile::Builder::new()
            .prefix(".idx-")
            .tempfile_in(&self.tmp_dir)?;
        tmp.write_all(payload)?;
        match tmp.persist(dest) {
            Ok(_) => Ok(()),
            Err(e) if e.error.kind() == io::ErrorKind::NotFound => {
                if let Some(parent) = dest.parent() {
                    fs::create_dir_all(parent)?;
                }
                e.file.persist(dest).map_err(|err| err.error)?;
                Ok(())
            }
            Err(e) => Err(e.error),
        }
    }

    pub fn has_chunk(&self, digest: Blake3Digest) -> bool {
        self.sharded_path(ShardNamespace::Chunks, digest).exists()
    }

    pub fn has_manifest(&self, digest: Blake3Digest) -> bool {
        self.sharded_path(ShardNamespace::Manifests, digest)
            .exists()
    }

    pub fn has_directory(&self, digest: Blake3Digest) -> bool {
        self.sharded_path(ShardNamespace::Nodes, digest).exists()
    }

    pub fn has_root(&self, digest: Blake3Digest) -> bool {
        self.sharded_path(ShardNamespace::Roots, digest).exists()
    }

    /// Store raw chunk bytes, returning `(digest, was_new, disk_bytes_written)`.
    pub fn put_chunk(&self, raw: &[u8]) -> io::Result<(Blake3Digest, bool, u64)> {
        let digest = blake3_hash(raw);
        let dest = self.sharded_path(ShardNamespace::Chunks, digest);
        if dest.exists() {
            return Ok((digest, false, 0));
        }

        let (was_new, written) = match self.config.compression {
            ChunkCompression::None => self.publish_immutable_parts(
                ShardNamespace::Chunks,
                digest.0[0],
                &dest,
                &[CHUNK_ENCODING_RAW],
                raw,
            )?,
            ChunkCompression::Zstd { level } => {
                let mut out = Vec::with_capacity(1 + raw.len());
                out.push(CHUNK_ENCODING_ZSTD);
                let mut encoder = zstd::Encoder::new(out, level)?;
                let _ = encoder.set_pledged_src_size(Some(raw.len() as u64));
                encoder.write_all(raw)?;
                let out = encoder.finish()?;
                if out.len() < 1 + raw.len() {
                    self.publish_immutable_parts(
                        ShardNamespace::Chunks,
                        digest.0[0],
                        &dest,
                        &out,
                        &[],
                    )?
                } else {
                    self.publish_immutable_parts(
                        ShardNamespace::Chunks,
                        digest.0[0],
                        &dest,
                        &[CHUNK_ENCODING_RAW],
                        raw,
                    )?
                }
            }
        };

        Ok((digest, was_new, written))
    }

    /// Read a chunk's raw bytes into `out` (reusing its allocation) without
    /// copying the 1-byte framing prefix, capping zstd decompression at
    /// [`ABSOLUTE_MAX_CHUNK_SIZE`].
    fn read_chunk_into(
        &self,
        digest: Blake3Digest,
        verify: bool,
        out: &mut Vec<u8>,
    ) -> io::Result<()> {
        out.clear();
        let mut file = File::open(self.sharded_path(ShardNamespace::Chunks, digest))?;
        let mut tag = [0u8; 1];
        match file.read_exact(&mut tag) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => {
                return Err(invalid("empty CAS chunk blob"));
            }
            Err(e) => return Err(e),
        }

        match tag[0] {
            CHUNK_ENCODING_RAW => {
                let hint = usize::try_from(file.metadata()?.len().saturating_sub(1))
                    .ok()
                    .filter(|&len| len <= ABSOLUTE_MAX_CHUNK_SIZE)
                    .ok_or_else(|| invalid("oversized raw CAS chunk"))?;
                out.reserve(hint);
                file.take(ABSOLUTE_MAX_CHUNK_SIZE as u64 + 1)
                    .read_to_end(out)?;
                if out.len() > ABSOLUTE_MAX_CHUNK_SIZE {
                    return Err(invalid("oversized raw CAS chunk"));
                }
            }
            CHUNK_ENCODING_ZSTD => {
                let mut decoder = zstd::Decoder::new(file)?;
                // 1 << 24 == 16 MiB == ABSOLUTE_MAX_CHUNK_SIZE.
                decoder.window_log_max(24)?;
                (&mut decoder)
                    .take(ABSOLUTE_MAX_CHUNK_SIZE as u64 + 1)
                    .read_to_end(out)?;
                if out.len() > ABSOLUTE_MAX_CHUNK_SIZE {
                    return Err(invalid("CAS zstd chunk exceeds maximum allowed chunk size"));
                }
            }
            _ => return Err(invalid("unknown CAS chunk compression tag")),
        }

        if verify && blake3_hash(out) != digest {
            return Err(invalid("CAS chunk BLAKE3 digest mismatch"));
        }
        Ok(())
    }

    /// Read and verify a chunk's raw bytes.
    pub fn get_chunk(&self, digest: Blake3Digest) -> io::Result<Vec<u8>> {
        let mut out = Vec::new();
        self.read_chunk_into(digest, self.config.verify_on_read, &mut out)?;
        Ok(out)
    }

    pub fn put_manifest(&self, manifest: &FileManifest) -> io::Result<(Blake3Digest, bool)> {
        let bytes = manifest.encode();
        let digest = blake3_hash(&bytes);
        let dest = self.sharded_path(ShardNamespace::Manifests, digest);
        let (was_new, _) = self.publish_immutable_parts(
            ShardNamespace::Manifests,
            digest.0[0],
            &dest,
            &bytes,
            &[],
        )?;
        Ok((digest, was_new))
    }

    fn get_manifest_checked(&self, digest: Blake3Digest, verify: bool) -> io::Result<FileManifest> {
        let bytes = read_object(self.sharded_path(ShardNamespace::Manifests, digest))?;
        if verify && blake3_hash(&bytes) != digest {
            return Err(invalid("CAS file manifest BLAKE3 digest mismatch"));
        }
        FileManifest::decode(&bytes)
    }

    pub fn get_manifest(&self, digest: Blake3Digest) -> io::Result<FileManifest> {
        self.get_manifest_checked(digest, self.config.verify_on_read)
    }

    pub fn put_directory(&self, dir: &DirectoryNode) -> io::Result<(Blake3Digest, bool)> {
        let bytes = dir.encode();
        if bytes.len() as u64 > crate::limits::CAS_OBJECT_BYTES {
            return Err(invalid("oversized CAS directory"));
        }
        let digest = blake3_hash(&bytes);
        let dest = self.sharded_path(ShardNamespace::Nodes, digest);
        let (was_new, _) =
            self.publish_immutable_parts(ShardNamespace::Nodes, digest.0[0], &dest, &bytes, &[])?;
        Ok((digest, was_new))
    }

    fn get_directory_checked(
        &self,
        digest: Blake3Digest,
        verify: bool,
    ) -> io::Result<DirectoryNode> {
        let bytes = read_object(self.sharded_path(ShardNamespace::Nodes, digest))?;
        if verify && blake3_hash(&bytes) != digest {
            return Err(invalid("CAS directory node BLAKE3 digest mismatch"));
        }
        DirectoryNode::decode(&bytes)
    }

    pub fn get_directory(&self, digest: Blake3Digest) -> io::Result<DirectoryNode> {
        self.get_directory_checked(digest, self.config.verify_on_read)
    }

    pub fn put_root(&self, root: &StoreObjectRoot) -> io::Result<(Blake3Digest, bool)> {
        let bytes = root.encode();
        let digest = blake3_hash(&bytes);
        let dest = self.sharded_path(ShardNamespace::Roots, digest);
        let (was_new, _) =
            self.publish_immutable_parts(ShardNamespace::Roots, digest.0[0], &dest, &bytes, &[])?;
        self.write_index(
            Some((ShardNamespace::ByNar, root.nar_sha256[0])),
            &self.by_nar_path(&root.nar_sha256),
            digest.as_bytes(),
        )?;
        Ok((digest, was_new))
    }

    pub fn get_root(&self, digest: Blake3Digest) -> io::Result<StoreObjectRoot> {
        let bytes = read_object(self.sharded_path(ShardNamespace::Roots, digest))?;
        if self.config.verify_on_read && blake3_hash(&bytes) != digest {
            return Err(invalid("CAS store object root BLAKE3 digest mismatch"));
        }
        StoreObjectRoot::decode(&bytes)
    }

    /// Look up a CAS root digest by Nix NAR SHA-256 hash.
    pub fn lookup_by_nar_sha256(&self, nar_sha256: &[u8; 32]) -> io::Result<Option<Blake3Digest>> {
        read_digest_index(&self.by_nar_path(nar_sha256))
    }

    /// Associate a `/nix/store/<hash>-<name>` store path with a CAS root digest.
    pub fn register_store_path(
        &self,
        store_path: &StorePath,
        root_digest: Blake3Digest,
    ) -> io::Result<()> {
        if !self.has_root(root_digest) {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!("CAS root {root_digest} does not exist"),
            ));
        }
        self.write_index(
            None,
            &self.by_store_path(store_path),
            root_digest.as_bytes(),
        )
    }

    /// Look up the CAS root digest registered for a `/nix/store` path.
    pub fn lookup_store_path(&self, store_path: &StorePath) -> io::Result<Option<Blake3Digest>> {
        read_digest_index(&self.by_store_path(store_path))
    }

    /// Ingest a streaming canonical NAR into the content-addressed chunk store.
    ///
    /// Computes the exact NAR SHA-256 and byte length while splitting every
    /// regular file into FastCDC chunks and building a BLAKE3 Merkle directory
    /// tree in bounded memory.
    pub fn ingest_nar(&self, reader: impl Read) -> io::Result<IngestReport> {
        let mut hashing = Sha256CountingReader::new(reader);
        let mut stats = IngestCounters::default();
        let mut dir_stack: Vec<OpenDir> = Vec::new();
        let mut root_kind: Option<DirEntryKind> = None;

        nar::decode(&mut hashing, |event| match event {
            nar::Event::Directory => {
                dir_stack.push(OpenDir {
                    builder: DirectoryNodeBuilder::default(),
                    pending_name: None,
                });
                Ok(())
            }
            nar::Event::Entry(name) => {
                let top = dir_stack
                    .last_mut()
                    .ok_or_else(|| invalid("NAR entry outside directory"))?;
                top.pending_name = Some(name.as_bytes().to_vec());
                Ok(())
            }
            nar::Event::EndDirectory => {
                let open = dir_stack
                    .pop()
                    .ok_or_else(|| invalid("unexpected NAR end of directory"))?;
                let node = open.builder.finish();
                let (digest, was_new) = self.put_directory(&node)?;
                if was_new {
                    stats.directories_new += 1;
                } else {
                    stats.directories_deduped += 1;
                }
                attach_node(
                    &mut dir_stack,
                    &mut root_kind,
                    DirEntryKind::Directory { digest },
                )
            }
            nar::Event::Symlink(target) => attach_node(
                &mut dir_stack,
                &mut root_kind,
                DirEntryKind::Symlink {
                    target: target.as_bytes().to_vec(),
                },
            ),
            nar::Event::Regular {
                executable,
                size,
                contents,
            } => {
                let file_ref = self.ingest_file_stream(contents, size, &mut stats)?;
                attach_node(
                    &mut dir_stack,
                    &mut root_kind,
                    DirEntryKind::Regular {
                        executable,
                        size,
                        file_ref,
                    },
                )
            }
        })?;

        if !dir_stack.is_empty() {
            return Err(invalid("unclosed NAR directory stack"));
        }
        let root_node = root_kind.ok_or_else(|| invalid("empty NAR stream"))?;
        let (nar_sha256, nar_size) = hashing.finish();
        let root = StoreObjectRoot::new(nar_sha256, nar_size, root_node)?;
        let (root_digest, _) = self.put_root(&root)?;

        Ok(stats.into_report(root_digest, root))
    }

    /// Ingest a filesystem path (regular file, symlink, or directory tree) in a
    /// single streaming pass, computing the exact canonical NAR SHA-256 and
    /// byte length without staging a temporary NAR file.
    pub fn ingest_path(&self, path: &Path) -> io::Result<IngestReport> {
        let root_path = nar::archive_root(path)?;
        let mut nar_sink = Sha256CountingWriter::new(io::sink());
        nar_sink.write_all(NAR_FRAMED_MAGIC)?;
        let mut stats = IngestCounters::default();
        let root_node = self.ingest_fs_node(&root_path, &mut nar_sink, &mut stats)?;
        let (nar_sha256, nar_size) = nar_sink.finish();
        let root = StoreObjectRoot::new(nar_sha256, nar_size, root_node)?;
        let (root_digest, _) = self.put_root(&root)?;
        Ok(stats.into_report(root_digest, root))
    }

    /// Ingest a `/nix/store/<hash>-<name>` object from `physical_store_dir` and
    /// register its store-path compatibility index.
    pub fn ingest_store_path(
        &self,
        store_path: &StorePath,
        physical_store_dir: &Path,
    ) -> io::Result<IngestReport> {
        let full_path = physical_store_dir.join(store_path.base_name());
        let report = self.ingest_path(&full_path)?;
        self.register_store_path(store_path, report.root_digest)?;
        Ok(report)
    }

    fn ingest_fs_node(
        &self,
        root: &Path,
        nar_sink: &mut Sha256CountingWriter<io::Sink>,
        stats: &mut IngestCounters,
    ) -> io::Result<DirEntryKind> {
        struct Parent {
            names: std::vec::IntoIter<Vec<u8>>,
            current: Vec<u8>,
            builder: DirectoryNodeBuilder,
        }

        let mut path = root.to_path_buf();
        let mut parents = Vec::new();
        let mut remaining = crate::limits::TREE_ITEMS - 1;
        loop {
            let meta = path.symlink_metadata()?;
            let mut completed = if meta.is_dir() {
                if parents.len() >= MAX_TREE_DEPTH {
                    return Err(invalid("directory nesting exceeds NAR limit"));
                }
                nar_sink.write_all(NAR_FRAMED_DIR_OPEN)?;
                let mut names = Vec::new();
                let mut total = 0usize;
                for entry in fs::read_dir(&path)? {
                    if names.len() >= crate::limits::CAS_ENTRIES || remaining == 0 {
                        return Err(invalid("CAS tree item limit exceeded"));
                    }
                    remaining -= 1;
                    let name = entry?.file_name().as_bytes().to_vec();
                    validate_entry_name(&name)?;
                    total = total
                        .checked_add(name.len())
                        .ok_or_else(|| invalid("directory size overflow"))?;
                    names.push(name);
                }
                names.sort_unstable();
                parents.push(Parent {
                    builder: DirectoryNodeBuilder::with_capacity(names.len(), total),
                    names: names.into_iter(),
                    current: Vec::new(),
                });
                None
            } else {
                Some(self.ingest_leaf(&path, &meta, nar_sink, stats)?)
            };
            loop {
                let Some(parent) = parents.last_mut() else {
                    return completed.ok_or_else(|| invalid("missing CAS root"));
                };
                if let Some(kind) = completed.take() {
                    path.pop();
                    nar_sink.write_all(NAR_FRAMED_CLOSE)?;
                    parent.builder.push_sorted(&parent.current, kind)?;
                }
                if let Some(name) = parent.names.next() {
                    nar_sink.write_all(NAR_FRAMED_ENTRY_OPEN)?;
                    write_nar_string(nar_sink, &name)?;
                    nar_sink.write_all(NAR_FRAMED_NODE)?;
                    path.push(OsStr::from_bytes(&name));
                    parent.current = name;
                    break;
                }
                nar_sink.write_all(NAR_FRAMED_CLOSE)?;
                let Some(done) = parents.pop() else {
                    unreachable!("missing CAS parent")
                };
                let (digest, was_new) = self.put_directory(&done.builder.finish())?;
                if was_new {
                    stats.directories_new += 1;
                } else {
                    stats.directories_deduped += 1;
                }
                completed = Some(DirEntryKind::Directory { digest });
            }
        }
    }

    fn ingest_leaf(
        &self,
        path: &Path,
        meta: &fs::Metadata,
        nar_sink: &mut Sha256CountingWriter<io::Sink>,
        stats: &mut IngestCounters,
    ) -> io::Result<DirEntryKind> {
        if !meta.is_file() && !meta.is_symlink() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("unsupported file type at {}", path.display()),
            ));
        }
        let kind = if meta.is_file() {
            let executable = meta.permissions().mode() & 0o100 != 0;
            let size = meta.len();
            nar_sink.write_all(if executable {
                NAR_FRAMED_REGULAR_EXEC_OPEN
            } else {
                NAR_FRAMED_REGULAR_OPEN
            })?;
            nar_sink.write_all(&size.to_le_bytes())?;

            let file = File::open(path)?;
            let mut tee = TeeWriterReader {
                reader: file.take(size),
                writer: nar_sink,
            };
            let file_ref = self.ingest_file_stream(&mut tee, size, stats)?;
            let nar_sink = tee.writer;
            nar_sink.write_all(&NAR_ZEROES[..nar_padding(size)])?;
            nar_sink.write_all(NAR_FRAMED_CLOSE)?;

            DirEntryKind::Regular {
                executable,
                size,
                file_ref,
            }
        } else {
            let target = fs::read_link(path)?.as_os_str().as_bytes().to_vec();
            nar_sink.write_all(NAR_FRAMED_SYMLINK_OPEN)?;
            write_nar_string(nar_sink, &target)?;
            nar_sink.write_all(NAR_FRAMED_CLOSE)?;
            DirEntryKind::Symlink { target }
        };

        Ok(kind)
    }

    fn ingest_file_stream(
        &self,
        reader: &mut dyn Read,
        expected_size: u64,
        stats: &mut IngestCounters,
    ) -> io::Result<FileRef> {
        if expected_size == 0 {
            return Ok(FileRef::Empty);
        }

        let mut chunker =
            StreamingChunker::with_size_hint(reader, self.config.chunking, expected_size);
        let mut chunks = Vec::new();
        // Files <= min_size are guaranteed to produce a single chunk, so a
        // separate whole-file BLAKE3 hasher is unnecessary.
        let mut file_hasher =
            (expected_size > self.config.chunking.min_size() as u64).then(Blake3Hasher::new);
        let mut total = 0u64;

        while let Some(chunk) = chunker.next_chunk()? {
            total = total
                .checked_add(chunk.len() as u64)
                .ok_or_else(|| invalid("file size overflow during chunk ingestion"))?;
            if let Some(hasher) = file_hasher.as_mut() {
                hasher.update(chunk);
            }
            let (digest, was_new, written) = self.put_chunk(chunk)?;
            stats.chunks_total += 1;
            stats.chunk_bytes_logical += chunk.len() as u64;
            if was_new {
                stats.chunks_new += 1;
                stats.chunk_bytes_written += written;
            } else {
                stats.chunks_deduped += 1;
            }
            let chunk_size =
                u32::try_from(chunk.len()).map_err(|_| invalid("chunk length exceeds u32"))?;
            if chunks.len() >= crate::limits::CAS_ENTRIES {
                return Err(invalid("CAS chunk limit exceeded"));
            }
            chunks.push(ChunkRef {
                digest,
                size: chunk_size,
            });
        }

        if total != expected_size {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                format!(
                    "file size changed during ingestion: expected {expected_size}, read {total}"
                ),
            ));
        }

        if chunks.len() == 1 {
            Ok(FileRef::SingleChunk(chunks[0].digest))
        } else {
            let content_digest = file_hasher
                .ok_or_else(|| invalid("missing multi-chunk digest"))?
                .finalize();
            let manifest = FileManifest::new(total, content_digest, chunks)?;
            let (digest, was_new) = self.put_manifest(&manifest)?;
            if was_new {
                stats.manifests_new += 1;
            } else {
                stats.manifests_deduped += 1;
            }
            Ok(FileRef::Chunked(digest))
        }
    }

    /// Reconstruct the exact byte-for-byte canonical NAR stream for `root_digest`,
    /// verifying every chunk, manifest, directory node (when `verify_on_read`
    /// is enabled), and the final NAR SHA-256 and byte length.
    pub fn reconstruct_nar(
        &self,
        root_digest: Blake3Digest,
        out: &mut dyn Write,
    ) -> io::Result<StoreObjectRoot> {
        let root = self.get_root(root_digest)?;
        let mut sink = Sha256CountingWriter::new(out);
        let mut chunk_buf = Vec::new();
        sink.write_all(NAR_FRAMED_MAGIC)?;
        self.emit_nar_node(
            &root.root,
            self.config.verify_on_read,
            &mut chunk_buf,
            &mut sink,
        )?;
        let (actual_sha256, actual_size) = sink.finish();
        if actual_size != root.nar_size {
            return Err(invalid("reconstructed NAR size mismatch"));
        }
        assert_eq!(actual_size, root.nar_size);
        if actual_sha256 != root.nar_sha256 {
            return Err(invalid("reconstructed NAR SHA-256 mismatch"));
        }
        Ok(root)
    }

    /// Reconstruct the exact canonical NAR stream by Nix NAR SHA-256 hash.
    pub fn reconstruct_nar_by_hash(
        &self,
        nar_sha256: &[u8; 32],
        out: &mut dyn Write,
    ) -> io::Result<StoreObjectRoot> {
        let root_digest = self
            .lookup_by_nar_sha256(nar_sha256)?
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "NAR hash not found in CAS"))?;
        self.reconstruct_nar(root_digest, out)
    }

    /// Fully reconstruct and hash a root's canonical NAR stream into `io::sink()`
    /// with strict BLAKE3/size/manifest verification enabled.
    fn verify_root_nar(&self, root: &StoreObjectRoot) -> io::Result<()> {
        let mut sink = Sha256CountingWriter::new(io::sink());
        let mut chunk_buf = Vec::new();
        sink.write_all(NAR_FRAMED_MAGIC)?;
        self.emit_nar_node(&root.root, true, &mut chunk_buf, &mut sink)?;
        let (actual_sha256, actual_size) = sink.finish();
        if actual_size != root.nar_size {
            return Err(invalid("delta sync reconstructed NAR size mismatch"));
        }
        assert_eq!(actual_size, root.nar_size);
        if actual_sha256 != root.nar_sha256 {
            return Err(invalid("delta sync reconstructed NAR SHA-256 mismatch"));
        }
        Ok(())
    }

    fn emit_nar_node(
        &self,
        kind: &DirEntryKind,
        verify_digests: bool,
        chunk_buf: &mut Vec<u8>,
        out: &mut dyn Write,
    ) -> io::Result<()> {
        walk_merkle(kind, |event| {
            match event {
                Visit::Entry(name) => {
                    out.write_all(NAR_FRAMED_ENTRY_OPEN)?;
                    write_nar_string(out, name)?;
                    out.write_all(NAR_FRAMED_NODE)?;
                }
                Visit::EndEntry => {
                    out.write_all(NAR_FRAMED_CLOSE)?;
                }
                Visit::EndDirectory(_) => out.write_all(NAR_FRAMED_CLOSE)?,
                Visit::Node(node) => match node {
                    DirEntryKind::Directory { digest } => {
                        out.write_all(NAR_FRAMED_DIR_OPEN)?;
                        return self
                            .get_directory_checked(*digest, verify_digests)
                            .map(Some);
                    }
                    DirEntryKind::Symlink { target } => {
                        out.write_all(NAR_FRAMED_SYMLINK_OPEN)?;
                        write_nar_string(out, target)?;
                        out.write_all(NAR_FRAMED_CLOSE)?;
                    }
                    DirEntryKind::Regular {
                        executable,
                        size,
                        file_ref,
                    } => {
                        out.write_all(if *executable {
                            NAR_FRAMED_REGULAR_EXEC_OPEN
                        } else {
                            NAR_FRAMED_REGULAR_OPEN
                        })?;
                        out.write_all(&size.to_le_bytes())?;
                        self.stream_file_bytes(*file_ref, *size, verify_digests, chunk_buf, out)?;
                        out.write_all(&NAR_ZEROES[..nar_padding(*size)])?;
                        out.write_all(NAR_FRAMED_CLOSE)?;
                    }
                },
            }
            Ok(None)
        })
    }

    fn stream_file_bytes(
        &self,
        file_ref: FileRef,
        expected_size: u64,
        verify_digests: bool,
        chunk_buf: &mut Vec<u8>,
        out: &mut dyn Write,
    ) -> io::Result<()> {
        match file_ref {
            FileRef::Empty => {
                if expected_size != 0 {
                    return Err(invalid("Empty file_ref with non-zero size"));
                }
            }
            FileRef::SingleChunk(digest) => {
                self.read_chunk_into(digest, verify_digests, chunk_buf)?;
                if chunk_buf.len() as u64 != expected_size {
                    return Err(invalid("CAS single-chunk file size mismatch"));
                }
                out.write_all(chunk_buf)?;
            }
            FileRef::Chunked(manifest_digest) => {
                let manifest = self.get_manifest_checked(manifest_digest, verify_digests)?;
                if manifest.total_size != expected_size {
                    return Err(invalid("CAS file manifest total_size mismatch"));
                }
                let mut file_hasher = verify_digests.then(Blake3Hasher::new);
                for chunk_ref in &manifest.chunks {
                    self.read_chunk_into(chunk_ref.digest, verify_digests, chunk_buf)?;
                    if chunk_buf.len()
                        != usize::try_from(chunk_ref.size)
                            .map_err(|_| invalid("oversized chunk"))?
                    {
                        return Err(invalid("CAS chunk size mismatch against manifest"));
                    }
                    if let Some(hasher) = file_hasher.as_mut() {
                        hasher.update(chunk_buf);
                    }
                    out.write_all(chunk_buf)?;
                }
                if let Some(hasher) = file_hasher {
                    if hasher.finalize() != manifest.content_digest {
                        return Err(invalid("CAS reconstructed file BLAKE3 digest mismatch"));
                    }
                }
            }
        }
        Ok(())
    }

    /// Compatibility bridge: materialize a CAS object into a physical `/nix/store`
    /// directory with atomic `NOREPLACE` publication, canonical Nix permissions
    /// (`0o444`/`0o555`), optional intra-object deduplication (`Reflink`/`Hardlink`),
    /// and full NAR SHA-256 verification before publication.
    pub fn materialize_to_store(
        &self,
        root_digest: Blake3Digest,
        store_path: &StorePath,
        physical_store_dir: &Path,
        dedup: Deduplication,
    ) -> io::Result<PathBuf> {
        let root = self.get_root(root_digest)?;
        let destination = physical_store_dir.join(store_path.base_name());
        let stage = tempfile::Builder::new()
            .prefix(".cas-")
            .permissions(Permissions::from_mode(0o700))
            .tempdir_in(physical_store_dir)?;
        let stage_root = stage.path().join("root");

        let mut nar_sink = Sha256CountingWriter::new(io::sink());
        nar_sink.write_all(NAR_FRAMED_MAGIC)?;
        let mut seen: FxHashMap<(FileRef, bool), PathBuf> = FxHashMap::default();
        let mut chunk_buf = Vec::new();
        self.materialize_node(
            &root.root,
            &stage_root,
            dedup,
            &mut seen,
            &mut chunk_buf,
            &mut nar_sink,
        )?;

        let (actual_sha256, actual_size) = nar_sink.finish();
        if actual_size != root.nar_size || actual_sha256 != root.nar_sha256 {
            return Err(invalid(
                "materialized tree failed NAR SHA-256 verification against CAS root",
            ));
        }

        assert_eq!(actual_size, root.nar_size);
        renameat_with(CWD, &stage_root, CWD, &destination, RenameFlags::NOREPLACE)?;
        Ok(destination)
    }

    #[allow(clippy::too_many_arguments)]
    fn materialize_node(
        &self,
        kind: &DirEntryKind,
        path: &Path,
        dedup: Deduplication,
        seen: &mut FxHashMap<(FileRef, bool), PathBuf>,
        chunk_buf: &mut Vec<u8>,
        nar_sink: &mut Sha256CountingWriter<io::Sink>,
    ) -> io::Result<()> {
        let mut path = path.to_owned();
        walk_merkle(kind, |event| {
            match event {
                Visit::Entry(name) => {
                    nar_sink.write_all(NAR_FRAMED_ENTRY_OPEN)?;
                    write_nar_string(nar_sink, name)?;
                    nar_sink.write_all(NAR_FRAMED_NODE)?;
                    path.push(OsStr::from_bytes(name));
                }
                Visit::EndEntry => {
                    path.pop();
                    nar_sink.write_all(NAR_FRAMED_CLOSE)?;
                }
                Visit::EndDirectory(_) => nar_sink.write_all(NAR_FRAMED_CLOSE)?,
                Visit::Node(node) => match node {
                    DirEntryKind::Directory { digest } => {
                        nar_sink.write_all(NAR_FRAMED_DIR_OPEN)?;
                        fs::create_dir(&path)?;
                        return self.get_directory(*digest).map(Some);
                    }
                    DirEntryKind::Symlink { target } => {
                        nar_sink.write_all(NAR_FRAMED_SYMLINK_OPEN)?;
                        write_nar_string(nar_sink, target)?;
                        nar_sink.write_all(NAR_FRAMED_CLOSE)?;
                        symlink(OsStr::from_bytes(target), &path)?;
                    }
                    DirEntryKind::Regular {
                        executable,
                        size,
                        file_ref,
                    } => {
                        nar_sink.write_all(if *executable {
                            NAR_FRAMED_REGULAR_EXEC_OPEN
                        } else {
                            NAR_FRAMED_REGULAR_OPEN
                        })?;
                        nar_sink.write_all(&size.to_le_bytes())?;

                        let verify = self.config.verify_on_read;
                        let key = (*file_ref, *executable);
                        let shared_ok = if dedup != Deduplication::None && *size > 0 {
                            if let Some(existing) = seen.get(&key) {
                                if dedup.try_share(existing, &path).is_ok() {
                                    // Still hash the verified bytes into the NAR SHA-256 context.
                                    self.stream_file_bytes(
                                        *file_ref, *size, verify, chunk_buf, nar_sink,
                                    )?;
                                    true
                                } else {
                                    false
                                }
                            } else {
                                false
                            }
                        } else {
                            false
                        };

                        if !shared_ok {
                            let mut file = File::create_new(&path)?;
                            {
                                let mut tee = DualWriter {
                                    a: &mut file,
                                    b: &mut *nar_sink,
                                };
                                self.stream_file_bytes(
                                    *file_ref, *size, verify, chunk_buf, &mut tee,
                                )?;
                            }
                            file.set_permissions(Permissions::from_mode(if *executable {
                                0o555
                            } else {
                                0o444
                            }))?;
                            if dedup != Deduplication::None
                                && *size > 0
                                && seen.len() < crate::limits::CACHE_ENTRIES
                            {
                                seen.entry(key).or_insert_with(|| path.to_path_buf());
                            }
                        }

                        nar_sink.write_all(&NAR_ZEROES[..nar_padding(*size)])?;
                        nar_sink.write_all(NAR_FRAMED_CLOSE)?;
                    }
                },
            }
            Ok(None)
        })
    }

    /// Perform a Merkle delta synchronization from `source` for `root_digest`.
    ///
    /// Existing local `DirectoryNode`s prune entire subtrees without querying
    /// `source` for their children. Existing `FileManifest`s and `Chunk`s are
    /// similarly skipped. Objects are persisted bottom-up (chunks -> manifests
    /// -> directories), every fetched chunk's length is verified against its
    /// declared size, and the full reconstructed canonical NAR (`nar_sha256`
    /// and `nar_size`) is cryptographically verified before persisting the root
    /// or indexing `by-nar`.
    pub fn sync_from(
        &self,
        source: &impl ChunkSource,
        root_digest: Blake3Digest,
    ) -> io::Result<DeltaSyncReport> {
        let mut report = DeltaSyncReport {
            root_digest,
            ..Default::default()
        };
        if self.has_root(root_digest) {
            report.already_present = true;
            return Ok(report);
        }

        let root_bytes = source.fetch_root(root_digest)?;
        if blake3_hash(&root_bytes) != root_digest {
            return Err(invalid("delta sync root BLAKE3 digest mismatch"));
        }
        report.bytes_transferred += root_bytes.len() as u64;
        let root = StoreObjectRoot::decode(&root_bytes)?;

        let mut synced_dirs = FxHashSet::default();
        let mut synced_manifests = FxHashMap::default();
        let mut synced_chunks = FxHashMap::default();

        self.sync_entry_kind(
            source,
            &root.root,
            &mut synced_dirs,
            &mut synced_manifests,
            &mut synced_chunks,
            &mut report,
        )?;

        // Verify the complete reconstructed NAR matches `root.nar_sha256` and
        // `root.nar_size` (plus all chunk/manifest sizes and content digests)
        // BEFORE publishing the root or updating the `by-nar` index.
        self.verify_root_nar(&root)?;

        self.put_root(&root)?;
        Ok(report)
    }

    #[allow(clippy::too_many_arguments)]
    fn sync_entry_kind(
        &self,
        source: &impl ChunkSource,
        kind: &DirEntryKind,
        synced_dirs: &mut FxHashSet<Blake3Digest>,
        synced_manifests: &mut FxHashMap<Blake3Digest, u64>,
        synced_chunks: &mut FxHashMap<Blake3Digest, u64>,
        report: &mut DeltaSyncReport,
    ) -> io::Result<()> {
        walk_merkle(kind, |event| {
            match event {
                Visit::Entry(_) | Visit::EndEntry => (),
                Visit::EndDirectory(dir) => {
                    self.put_directory(dir)?;
                    report.directories_transferred += 1;
                }
                Visit::Node(DirEntryKind::Symlink { .. }) => (),
                Visit::Node(DirEntryKind::Regular { size, file_ref, .. }) => match *file_ref {
                    FileRef::Empty => (),
                    FileRef::SingleChunk(digest) => {
                        self.sync_chunk(source, digest, *size, synced_chunks, report)?
                    }
                    FileRef::Chunked(digest) => self.sync_manifest(
                        source,
                        digest,
                        *size,
                        synced_manifests,
                        synced_chunks,
                        report,
                    )?,
                },
                Visit::Node(DirEntryKind::Directory { digest }) => {
                    if !synced_dirs.insert(*digest) {
                        return Ok(None);
                    }
                    if self.has_directory(*digest) {
                        report.directories_skipped += 1;
                        return Ok(None);
                    }
                    let dir_bytes = source.fetch_directory(*digest)?;
                    if blake3_hash(&dir_bytes) != *digest {
                        return Err(invalid("delta sync directory BLAKE3 digest mismatch"));
                    }
                    report.bytes_transferred += dir_bytes.len() as u64;
                    return DirectoryNode::decode(&dir_bytes).map(Some);
                }
            }
            Ok(None)
        })
    }

    fn sync_manifest(
        &self,
        source: &impl ChunkSource,
        digest: Blake3Digest,
        expected_total_size: u64,
        synced_manifests: &mut FxHashMap<Blake3Digest, u64>,
        synced_chunks: &mut FxHashMap<Blake3Digest, u64>,
        report: &mut DeltaSyncReport,
    ) -> io::Result<()> {
        if let Some(&prev_size) = synced_manifests.get(&digest) {
            if prev_size != expected_total_size {
                return Err(invalid("delta sync manifest total_size mismatch"));
            }
            return Ok(());
        }
        if self.has_manifest(digest) {
            report.manifests_skipped += 1;
            synced_manifests.insert(digest, expected_total_size);
            return Ok(());
        }
        let manifest_bytes = source.fetch_manifest(digest)?;
        if blake3_hash(&manifest_bytes) != digest {
            return Err(invalid("delta sync manifest BLAKE3 digest mismatch"));
        }
        report.bytes_transferred += manifest_bytes.len() as u64;
        let manifest = FileManifest::decode(&manifest_bytes)?;
        if manifest.total_size != expected_total_size {
            return Err(invalid("delta sync manifest total_size mismatch"));
        }
        for chunk_ref in &manifest.chunks {
            self.sync_chunk(
                source,
                chunk_ref.digest,
                u64::from(chunk_ref.size),
                synced_chunks,
                report,
            )?;
        }
        self.put_manifest(&manifest)?;
        synced_manifests.insert(digest, manifest.total_size);
        report.manifests_transferred += 1;
        Ok(())
    }

    fn sync_chunk(
        &self,
        source: &impl ChunkSource,
        digest: Blake3Digest,
        expected_size: u64,
        synced_chunks: &mut FxHashMap<Blake3Digest, u64>,
        report: &mut DeltaSyncReport,
    ) -> io::Result<()> {
        if expected_size > ABSOLUTE_MAX_CHUNK_SIZE as u64 {
            return Err(invalid(
                "delta sync chunk exceeds maximum allowed chunk size",
            ));
        }
        if let Some(&prev_size) = synced_chunks.get(&digest) {
            if prev_size != expected_size {
                return Err(invalid("delta sync chunk size mismatch"));
            }
            return Ok(());
        }
        if synced_chunks.len() >= crate::limits::TREE_ITEMS {
            return Err(invalid("delta sync chunk limit exceeded"));
        }
        if self.has_chunk(digest) {
            report.chunks_skipped += 1;
            synced_chunks.insert(digest, expected_size);
            return Ok(());
        }
        let raw = source.fetch_chunk(digest)?;
        if raw.len() as u64 != expected_size {
            return Err(invalid("delta sync chunk size mismatch"));
        }
        if blake3_hash(&raw) != digest {
            return Err(invalid("delta sync chunk BLAKE3 digest mismatch"));
        }
        report.bytes_transferred += raw.len() as u64;
        self.put_chunk(&raw)?;
        synced_chunks.insert(digest, expected_size);
        report.chunks_transferred += 1;
        Ok(())
    }

    /// Compute exact on-disk and logical storage accounting across the store.
    pub fn storage_stats(&self) -> io::Result<StorageStats> {
        let mut stats = StorageStats::default();

        let (cc, cb, ca) = scan_dir_stats(&self.root.join("chunks"))?;
        stats.chunk_count = cc;
        stats.chunk_bytes = cb;
        stats.total_allocated_bytes += ca;

        let (mc, mb, ma) = scan_dir_stats(&self.root.join("manifests"))?;
        stats.manifest_count = mc;
        stats.manifest_bytes = mb;
        stats.total_allocated_bytes += ma;

        let (dc, db, da) = scan_dir_stats(&self.root.join("nodes"))?;
        stats.directory_count = dc;
        stats.directory_bytes = db;
        stats.total_allocated_bytes += da;

        // Single pass over `roots/` to gather file stats and logical NAR sizes.
        let mut root_buf = Vec::new();
        for_each_file(&self.root.join("roots"), &mut |path| {
            let mut file = File::open(path)?;
            let meta = file.metadata()?;
            stats.root_count += 1;
            stats.root_bytes += meta.len();
            stats.total_allocated_bytes += meta.blocks() * 512;
            root_buf.clear();
            file.read_to_end(&mut root_buf)?;
            let root = StoreObjectRoot::decode(&root_buf)?;
            stats.logical_nar_bytes += root.nar_size;
            Ok(())
        })?;

        let (_, nar_idx_b, nar_idx_a) = scan_dir_stats(&self.root.join("by-nar"))?;
        let (_, path_idx_b, path_idx_a) = scan_dir_stats(&self.root.join("by-path"))?;
        stats.index_bytes = nar_idx_b + path_idx_b;
        stats.total_allocated_bytes += nar_idx_a + path_idx_a;

        stats.total_disk_bytes = stats.chunk_bytes
            + stats.manifest_bytes
            + stats.directory_bytes
            + stats.root_bytes
            + stats.index_bytes;

        Ok(stats)
    }
}

impl ChunkSource for ChunkStore {
    fn fetch_root(&self, digest: Blake3Digest) -> io::Result<Vec<u8>> {
        let bytes = read_object(self.sharded_path(ShardNamespace::Roots, digest))?;
        if self.config.verify_on_read && blake3_hash(&bytes) != digest {
            return Err(invalid("source CAS root BLAKE3 digest mismatch"));
        }
        Ok(bytes)
    }

    fn fetch_directory(&self, digest: Blake3Digest) -> io::Result<Vec<u8>> {
        let bytes = read_object(self.sharded_path(ShardNamespace::Nodes, digest))?;
        if self.config.verify_on_read && blake3_hash(&bytes) != digest {
            return Err(invalid("source CAS directory BLAKE3 digest mismatch"));
        }
        Ok(bytes)
    }

    fn fetch_manifest(&self, digest: Blake3Digest) -> io::Result<Vec<u8>> {
        let bytes = read_object(self.sharded_path(ShardNamespace::Manifests, digest))?;
        if self.config.verify_on_read && blake3_hash(&bytes) != digest {
            return Err(invalid("source CAS manifest BLAKE3 digest mismatch"));
        }
        Ok(bytes)
    }

    fn fetch_chunk(&self, digest: Blake3Digest) -> io::Result<Vec<u8>> {
        self.get_chunk(digest)
    }
}

struct OpenDir {
    builder: DirectoryNodeBuilder,
    pending_name: Option<Vec<u8>>,
}

fn attach_node(
    dir_stack: &mut [OpenDir],
    root_kind: &mut Option<DirEntryKind>,
    kind: DirEntryKind,
) -> io::Result<()> {
    if let Some(parent) = dir_stack.last_mut() {
        let name = parent
            .pending_name
            .take()
            .ok_or_else(|| invalid("NAR node without preceding entry name"))?;
        parent.builder.push_sorted(&name, kind)?;
    } else {
        if root_kind.is_some() {
            return Err(invalid("multiple NAR root nodes"));
        }
        *root_kind = Some(kind);
    }
    Ok(())
}

#[derive(Default)]
struct IngestCounters {
    chunks_total: u64,
    chunks_new: u64,
    chunks_deduped: u64,
    chunk_bytes_logical: u64,
    chunk_bytes_written: u64,
    manifests_new: u64,
    manifests_deduped: u64,
    directories_new: u64,
    directories_deduped: u64,
}

impl IngestCounters {
    fn into_report(self, root_digest: Blake3Digest, root: StoreObjectRoot) -> IngestReport {
        IngestReport {
            root_digest,
            root,
            chunks_total: self.chunks_total,
            chunks_new: self.chunks_new,
            chunks_deduped: self.chunks_deduped,
            chunk_bytes_logical: self.chunk_bytes_logical,
            chunk_bytes_written: self.chunk_bytes_written,
            manifests_new: self.manifests_new,
            manifests_deduped: self.manifests_deduped,
            directories_new: self.directories_new,
            directories_deduped: self.directories_deduped,
        }
    }
}

fn read_object(path: PathBuf) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    File::open(path)?
        .take(crate::limits::CAS_OBJECT_BYTES + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > crate::limits::CAS_OBJECT_BYTES {
        return Err(invalid("oversized CAS metadata object"));
    }
    Ok(bytes)
}

fn read_digest_index(path: &Path) -> io::Result<Option<Blake3Digest>> {
    match File::open(path) {
        Ok(mut file) => {
            let mut arr = [0; 32];
            file.read_exact(&mut arr)?;
            if file.read(&mut [0u8])? != 0 {
                return Err(invalid("corrupt CAS digest index length"));
            }
            Ok(Some(Blake3Digest::from_bytes(arr)))
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

fn write_all_pair(file: &mut File, a: &[u8], b: &[u8]) -> io::Result<()> {
    let mut a = a;
    let mut b = b;
    while !a.is_empty() || !b.is_empty() {
        let written = if a.is_empty() {
            file.write(b)
        } else if b.is_empty() {
            file.write(a)
        } else {
            file.write_vectored(&[IoSlice::new(a), IoSlice::new(b)])
        };
        match written {
            Ok(0) => {
                return Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "failed to write whole CAS object",
                ));
            }
            Ok(n) => {
                if n <= a.len() {
                    a = &a[n..];
                } else {
                    let rem = n - a.len();
                    a = &[];
                    b = &b[rem..];
                }
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

fn scan_dir_stats(root: &Path) -> io::Result<(u64, u64, u64)> {
    let mut count = 0u64;
    let mut bytes = 0u64;
    let mut allocated = 0u64;
    for_each_file(root, &mut |path| {
        let meta = fs::symlink_metadata(path)?;
        count += 1;
        bytes += meta.len();
        allocated += meta.blocks() * 512;
        Ok(())
    })?;
    Ok((count, bytes, allocated))
}

fn for_each_file(root: &Path, f: &mut dyn FnMut(&Path) -> io::Result<()>) -> io::Result<()> {
    if !root.try_exists()? {
        return Ok(());
    }
    let mut stack = vec![(root.to_path_buf(), 1)];
    let mut remaining = crate::limits::TREE_ITEMS;
    while let Some((dir, depth)) = stack.pop() {
        for entry in fs::read_dir(dir)? {
            remaining = remaining
                .checked_sub(1)
                .ok_or_else(|| invalid("CAS scan limit exceeded"))?;
            let entry = entry?;
            let path = entry.path();
            let ft = entry.file_type()?;
            if ft.is_dir() {
                if depth >= MAX_TREE_DEPTH {
                    return Err(invalid("CAS scan depth limit exceeded"));
                }
                stack.push((path, depth + 1));
            } else if ft.is_file() {
                f(&path)?;
            }
        }
    }
    Ok(())
}

#[inline]
fn nar_padding(len: u64) -> usize {
    (len.wrapping_neg() & 7) as usize
}

fn write_nar_string(out: &mut dyn Write, bytes: &[u8]) -> io::Result<()> {
    let len = bytes.len() as u64;
    out.write_all(&len.to_le_bytes())?;
    out.write_all(bytes)?;
    let pad = nar_padding(len);
    if pad > 0 {
        out.write_all(&NAR_ZEROES[..pad])?;
    }
    Ok(())
}

#[inline]
fn write_hex_32(bytes: &[u8; 32], out: &mut [u8; 64]) {
    for (i, &b) in bytes.iter().enumerate() {
        out[i * 2] = HEX_DIGITS[(b >> 4) as usize];
        out[i * 2 + 1] = HEX_DIGITS[(b & 0x0f) as usize];
    }
}

fn invalid(msg: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg)
}

struct Sha256CountingReader<R> {
    inner: R,
    hash: Sha256Context,
    bytes: u64,
}

impl<R> Sha256CountingReader<R> {
    fn new(inner: R) -> Self {
        Self {
            inner,
            hash: Sha256Context::new(&SHA256),
            bytes: 0,
        }
    }

    fn finish(self) -> ([u8; 32], u64) {
        let digest = self.hash.finish();
        (
            digest
                .as_ref()
                .try_into()
                .unwrap_or_else(|_| unreachable!("SHA256 digest width")),
            self.bytes,
        )
    }
}

impl<R: Read> Read for Sha256CountingReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(buf)?;
        self.hash.update(&buf[..n]);
        self.bytes += n as u64;
        Ok(n)
    }
}

struct Sha256CountingWriter<W> {
    inner: W,
    hash: Sha256Context,
    bytes: u64,
}

impl<W> Sha256CountingWriter<W> {
    fn new(inner: W) -> Self {
        Self {
            inner,
            hash: Sha256Context::new(&SHA256),
            bytes: 0,
        }
    }

    fn finish(self) -> ([u8; 32], u64) {
        let digest = self.hash.finish();
        (
            digest
                .as_ref()
                .try_into()
                .unwrap_or_else(|_| unreachable!("SHA256 digest width")),
            self.bytes,
        )
    }
}

impl<W: Write> Write for Sha256CountingWriter<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let n = self.inner.write(buf)?;
        self.hash.update(&buf[..n]);
        self.bytes += n as u64;
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

struct TeeWriterReader<R, W> {
    reader: R,
    writer: W,
}

impl<R: Read, W: Write> Read for TeeWriterReader<R, W> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.reader.read(buf)?;
        if n > 0 {
            self.writer.write_all(&buf[..n])?;
        }
        Ok(n)
    }
}

struct DualWriter<A, B> {
    a: A,
    b: B,
}

impl<A: Write, B: Write> Write for DualWriter<A, B> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.a.write_all(buf)?;
        self.b.write_all(buf)?;
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.a.flush()?;
        self.b.flush()
    }
}

#[test]
fn merkle_walk_stops_at_directory_limit() {
    let root = DirEntryKind::Directory {
        digest: blake3_hash(b"loop"),
    };
    let dir = DirectoryNode::from_entries(vec![crate::cas::merkle::DirEntry {
        name: b"x".to_vec(),
        kind: root.clone(),
    }])
    .unwrap();
    let mut entries = 0;
    let err = walk_merkle(&root, |event| {
        if let Visit::Node(_) = event {
            entries += 1;
            return Ok(Some(dir.clone()));
        }
        Ok(None)
    })
    .unwrap_err();
    assert_eq!(entries, MAX_TREE_DEPTH + 1);
    assert_eq!(err.kind(), io::ErrorKind::InvalidData);
}

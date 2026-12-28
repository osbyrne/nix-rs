//! On-disk content-addressed chunk store, NAR bridge, `/nix/store`
//! materialization, and Merkle delta synchronization.

use crate::cas::blake3::{blake3_hash, Blake3Digest, Blake3Hasher};
use crate::cas::fastcdc::{ChunkingConfig, StreamingChunker};
use crate::cas::merkle::{
    validate_entry_name, ChunkRef, DirEntry, DirEntryKind, DirectoryNode, FileManifest, FileRef,
    StoreObjectRoot,
};
use crate::unpack::Deduplication;
use nix_rs_core::{nar, StorePath};
use ring::digest::{Context as Sha256Context, SHA256};
use rustix::fs::{renameat_with, RenameFlags, CWD};
use std::collections::{HashMap, HashSet};
use std::ffi::OsStr;
use std::fs::{self, File, Permissions};
use std::io::{self, Read, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{symlink, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};

const NAR_MAGIC: &[u8] = b"nix-archive-1";
const NAR_ZEROES: [u8; 8] = [0; 8];
const MAX_TREE_DEPTH: usize = 1024;

const CHUNK_ENCODING_RAW: u8 = 0x00;
const CHUNK_ENCODING_ZSTD: u8 = 0x01;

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
    config: ChunkStoreConfig,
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
        Ok(Self { root, config })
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

    fn sharded_path(&self, namespace: &str, digest: Blake3Digest) -> PathBuf {
        let hex = digest.to_hex();
        self.root.join(namespace).join(&hex[..2]).join(hex)
    }

    fn by_nar_path(&self, nar_sha256: &[u8; 32]) -> PathBuf {
        let hex = hex_encode(nar_sha256);
        self.root.join("by-nar").join(&hex[..2]).join(hex)
    }

    fn by_store_path(&self, store_path: &StorePath) -> PathBuf {
        self.root.join("by-path").join(store_path.base_name())
    }

    fn tmp_dir(&self) -> PathBuf {
        self.root.join("tmp")
    }

    /// Atomically publish an immutable CAS object (never overwrites an existing file).
    /// Returns `(was_new, bytes_written)`.
    fn publish_immutable(&self, dest: &Path, payload: &[u8]) -> io::Result<(bool, u64)> {
        if dest.exists() {
            return Ok((false, 0));
        }
        if let Some(parent) = dest.parent() {
            fs::create_dir_all(parent)?;
        }
        let mut tmp = tempfile::Builder::new()
            .prefix(".obj-")
            .tempfile_in(self.tmp_dir())?;
        tmp.write_all(payload)?;
        tmp.flush()?;
        let tmp_path = tmp.into_temp_path();
        match renameat_with(CWD, &*tmp_path, CWD, dest, RenameFlags::NOREPLACE) {
            Ok(()) => {
                // Keep the renamed file; disarm TempPath cleanup without unlinking dest.
                let _ = tmp_path.keep();
                Ok((true, payload.len() as u64))
            }
            Err(err) => {
                let io_err: io::Error = err.into();
                if io_err.kind() == io::ErrorKind::AlreadyExists {
                    drop(tmp_path);
                    Ok((false, 0))
                } else {
                    drop(tmp_path);
                    Err(io_err)
                }
            }
        }
    }

    /// Atomically write or update an index entry (e.g. `by-nar` or `by-path`).
    fn write_index(&self, dest: &Path, payload: &[u8]) -> io::Result<()> {
        if let Some(parent) = dest.parent() {
            fs::create_dir_all(parent)?;
        }
        let mut tmp = tempfile::Builder::new()
            .prefix(".idx-")
            .tempfile_in(self.tmp_dir())?;
        tmp.write_all(payload)?;
        tmp.flush()?;
        tmp.persist(dest).map_err(|e| e.error)?;
        Ok(())
    }

    pub fn has_chunk(&self, digest: Blake3Digest) -> bool {
        self.sharded_path("chunks", digest).exists()
    }

    pub fn has_manifest(&self, digest: Blake3Digest) -> bool {
        self.sharded_path("manifests", digest).exists()
    }

    pub fn has_directory(&self, digest: Blake3Digest) -> bool {
        self.sharded_path("nodes", digest).exists()
    }

    pub fn has_root(&self, digest: Blake3Digest) -> bool {
        self.sharded_path("roots", digest).exists()
    }

    /// Store raw chunk bytes, returning `(digest, was_new, disk_bytes_written)`.
    pub fn put_chunk(&self, raw: &[u8]) -> io::Result<(Blake3Digest, bool, u64)> {
        let digest = blake3_hash(raw);
        let dest = self.sharded_path("chunks", digest);
        if dest.exists() {
            return Ok((digest, false, 0));
        }

        let framed = match self.config.compression {
            ChunkCompression::None => {
                let mut out = Vec::with_capacity(1 + raw.len());
                out.push(CHUNK_ENCODING_RAW);
                out.extend_from_slice(raw);
                out
            }
            ChunkCompression::Zstd { level } => {
                let mut encoder = zstd::Encoder::new(Vec::with_capacity(1 + raw.len()), level)?;
                encoder.write_all(raw)?;
                let compressed = encoder.finish()?;
                if compressed.len() < raw.len() {
                    let mut out = Vec::with_capacity(1 + compressed.len());
                    out.push(CHUNK_ENCODING_ZSTD);
                    out.extend_from_slice(&compressed);
                    out
                } else {
                    let mut out = Vec::with_capacity(1 + raw.len());
                    out.push(CHUNK_ENCODING_RAW);
                    out.extend_from_slice(raw);
                    out
                }
            }
        };

        let (was_new, written) = self.publish_immutable(&dest, &framed)?;
        Ok((digest, was_new, written))
    }

    /// Read and verify a chunk's raw bytes.
    pub fn get_chunk(&self, digest: Blake3Digest) -> io::Result<Vec<u8>> {
        let framed = fs::read(self.sharded_path("chunks", digest))?;
        let Some((&tag, body)) = framed.split_first() else {
            return Err(invalid("empty CAS chunk blob"));
        };
        let raw = match tag {
            CHUNK_ENCODING_RAW => body.to_vec(),
            CHUNK_ENCODING_ZSTD => {
                let mut decoder = zstd::Decoder::new(body)?;
                decoder.window_log_max(27)?;
                let mut out = Vec::new();
                decoder.read_to_end(&mut out)?;
                out
            }
            _ => return Err(invalid("unknown CAS chunk compression tag")),
        };
        if self.config.verify_on_read && blake3_hash(&raw) != digest {
            return Err(invalid("CAS chunk BLAKE3 digest mismatch"));
        }
        Ok(raw)
    }

    pub fn put_manifest(&self, manifest: &FileManifest) -> io::Result<(Blake3Digest, bool)> {
        let bytes = manifest.encode();
        let digest = blake3_hash(&bytes);
        let (was_new, _) =
            self.publish_immutable(&self.sharded_path("manifests", digest), &bytes)?;
        Ok((digest, was_new))
    }

    pub fn get_manifest(&self, digest: Blake3Digest) -> io::Result<FileManifest> {
        let bytes = fs::read(self.sharded_path("manifests", digest))?;
        if self.config.verify_on_read && blake3_hash(&bytes) != digest {
            return Err(invalid("CAS file manifest BLAKE3 digest mismatch"));
        }
        FileManifest::decode(&bytes)
    }

    pub fn put_directory(&self, dir: &DirectoryNode) -> io::Result<(Blake3Digest, bool)> {
        let bytes = dir.encode();
        let digest = blake3_hash(&bytes);
        let (was_new, _) = self.publish_immutable(&self.sharded_path("nodes", digest), &bytes)?;
        Ok((digest, was_new))
    }

    pub fn get_directory(&self, digest: Blake3Digest) -> io::Result<DirectoryNode> {
        let bytes = fs::read(self.sharded_path("nodes", digest))?;
        if self.config.verify_on_read && blake3_hash(&bytes) != digest {
            return Err(invalid("CAS directory node BLAKE3 digest mismatch"));
        }
        DirectoryNode::decode(&bytes)
    }

    pub fn put_root(&self, root: &StoreObjectRoot) -> io::Result<(Blake3Digest, bool)> {
        let bytes = root.encode();
        let digest = blake3_hash(&bytes);
        let (was_new, _) = self.publish_immutable(&self.sharded_path("roots", digest), &bytes)?;
        self.write_index(&self.by_nar_path(&root.nar_sha256), digest.as_bytes())?;
        Ok((digest, was_new))
    }

    pub fn get_root(&self, digest: Blake3Digest) -> io::Result<StoreObjectRoot> {
        let bytes = fs::read(self.sharded_path("roots", digest))?;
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
        self.write_index(&self.by_store_path(store_path), root_digest.as_bytes())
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
                    entries: Vec::new(),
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
                let node = DirectoryNode::from_entries(open.entries)?;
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
        write_nar_string(&mut nar_sink, NAR_MAGIC)?;
        let mut stats = IngestCounters::default();
        let root_node = self.ingest_fs_node(&root_path, 0, &mut nar_sink, &mut stats)?;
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
        path: &Path,
        depth: usize,
        nar_sink: &mut Sha256CountingWriter<io::Sink>,
        stats: &mut IngestCounters,
    ) -> io::Result<DirEntryKind> {
        if depth > MAX_TREE_DEPTH {
            return Err(invalid("directory nesting exceeds NAR limit"));
        }
        let meta = path.symlink_metadata()?;
        if !meta.is_dir() && !meta.is_file() && !meta.is_symlink() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("unsupported file type at {}", path.display()),
            ));
        }

        write_nar_string(nar_sink, b"(")?;
        write_nar_string(nar_sink, b"type")?;

        let kind = if meta.is_dir() {
            write_nar_string(nar_sink, b"directory")?;
            let mut names: Vec<Vec<u8>> = fs::read_dir(path)?
                .map(|entry| entry.map(|e| e.file_name().as_bytes().to_vec()))
                .collect::<io::Result<Vec<_>>>()?;
            names.sort_unstable();
            let mut entries: Vec<DirEntry> = Vec::with_capacity(names.len());
            for (i, name) in names.into_iter().enumerate() {
                validate_entry_name(&name)?;
                if i > 0 && entries[i - 1usize].name == name {
                    return Err(invalid("duplicate directory entry name"));
                }
                write_nar_string(nar_sink, b"entry")?;
                write_nar_string(nar_sink, b"(")?;
                write_nar_string(nar_sink, b"name")?;
                write_nar_string(nar_sink, &name)?;
                write_nar_string(nar_sink, b"node")?;

                let child_path = path.join(OsStr::from_bytes(&name));
                let child_kind = self.ingest_fs_node(&child_path, depth + 1, nar_sink, stats)?;
                write_nar_string(nar_sink, b")")?;
                entries.push(DirEntry {
                    name,
                    kind: child_kind,
                });
            }
            write_nar_string(nar_sink, b")")?;

            let node = DirectoryNode::from_entries(entries)?;
            let (digest, was_new) = self.put_directory(&node)?;
            if was_new {
                stats.directories_new += 1;
            } else {
                stats.directories_deduped += 1;
            }
            DirEntryKind::Directory { digest }
        } else if meta.is_file() {
            let executable = meta.permissions().mode() & 0o100 != 0;
            let size = meta.len();
            write_nar_string(nar_sink, b"regular")?;
            if executable {
                write_nar_string(nar_sink, b"executable")?;
                write_nar_string(nar_sink, b"")?;
            }
            write_nar_string(nar_sink, b"contents")?;
            nar_sink.write_all(&size.to_le_bytes())?;

            let file = File::open(path)?;
            let mut tee = TeeWriterReader {
                reader: file.take(size),
                writer: nar_sink,
            };
            let file_ref = self.ingest_file_stream(&mut tee, size, stats)?;
            let nar_sink = tee.writer;
            nar_sink.write_all(&NAR_ZEROES[..nar_padding(size)])?;
            write_nar_string(nar_sink, b")")?;

            DirEntryKind::Regular {
                executable,
                size,
                file_ref,
            }
        } else {
            let target = fs::read_link(path)?.as_os_str().as_bytes().to_vec();
            write_nar_string(nar_sink, b"symlink")?;
            write_nar_string(nar_sink, b"target")?;
            write_nar_string(nar_sink, &target)?;
            write_nar_string(nar_sink, b")")?;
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
        let mut chunk_buf = Vec::new();
        let mut chunks = Vec::new();
        let mut file_hasher = Blake3Hasher::new();
        let mut total = 0u64;

        while chunker.next_chunk(&mut chunk_buf)? {
            total = total
                .checked_add(chunk_buf.len() as u64)
                .ok_or_else(|| invalid("file size overflow during chunk ingestion"))?;
            file_hasher.update(&chunk_buf);
            let (digest, was_new, written) = self.put_chunk(&chunk_buf)?;
            stats.chunks_total += 1;
            stats.chunk_bytes_logical += chunk_buf.len() as u64;
            if was_new {
                stats.chunks_new += 1;
                stats.chunk_bytes_written += written;
            } else {
                stats.chunks_deduped += 1;
            }
            let chunk_size = u32::try_from(chunk_buf.len())
                .map_err(|_| invalid("chunk length exceeds u32"))?;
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
            let manifest = FileManifest::new(total, file_hasher.finalize(), chunks)?;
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
    /// verifying every chunk, manifest, directory node, and the final NAR SHA-256
    /// and byte length.
    pub fn reconstruct_nar(
        &self,
        root_digest: Blake3Digest,
        out: &mut dyn Write,
    ) -> io::Result<StoreObjectRoot> {
        let root = self.get_root(root_digest)?;
        let mut sink = Sha256CountingWriter::new(out);
        write_nar_string(&mut sink, NAR_MAGIC)?;
        self.emit_nar_node(&root.root, 0, &mut sink)?;
        let (actual_sha256, actual_size) = sink.finish();
        if actual_size != root.nar_size {
            return Err(invalid("reconstructed NAR size mismatch"));
        }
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

    fn emit_nar_node(
        &self,
        kind: &DirEntryKind,
        depth: usize,
        out: &mut dyn Write,
    ) -> io::Result<()> {
        if depth > MAX_TREE_DEPTH {
            return Err(invalid("CAS Merkle tree exceeds maximum depth"));
        }
        write_nar_string(out, b"(")?;
        write_nar_string(out, b"type")?;
        match kind {
            DirEntryKind::Directory { digest } => {
                write_nar_string(out, b"directory")?;
                let dir = self.get_directory(*digest)?;
                for entry in &dir.entries {
                    write_nar_string(out, b"entry")?;
                    write_nar_string(out, b"(")?;
                    write_nar_string(out, b"name")?;
                    write_nar_string(out, &entry.name)?;
                    write_nar_string(out, b"node")?;
                    self.emit_nar_node(&entry.kind, depth + 1, out)?;
                    write_nar_string(out, b")")?;
                }
                write_nar_string(out, b")")?;
            }
            DirEntryKind::Symlink { target } => {
                write_nar_string(out, b"symlink")?;
                write_nar_string(out, b"target")?;
                write_nar_string(out, target)?;
                write_nar_string(out, b")")?;
            }
            DirEntryKind::Regular {
                executable,
                size,
                file_ref,
            } => {
                write_nar_string(out, b"regular")?;
                if *executable {
                    write_nar_string(out, b"executable")?;
                    write_nar_string(out, b"")?;
                }
                write_nar_string(out, b"contents")?;
                out.write_all(&size.to_le_bytes())?;
                self.stream_file_bytes(*file_ref, *size, out)?;
                out.write_all(&NAR_ZEROES[..nar_padding(*size)])?;
                write_nar_string(out, b")")?;
            }
        }
        Ok(())
    }

    fn stream_file_bytes(
        &self,
        file_ref: FileRef,
        expected_size: u64,
        out: &mut dyn Write,
    ) -> io::Result<()> {
        match file_ref {
            FileRef::Empty => {
                if expected_size != 0 {
                    return Err(invalid("Empty file_ref with non-zero size"));
                }
            }
            FileRef::SingleChunk(digest) => {
                let chunk = self.get_chunk(digest)?;
                if chunk.len() as u64 != expected_size {
                    return Err(invalid("CAS single-chunk file size mismatch"));
                }
                out.write_all(&chunk)?;
            }
            FileRef::Chunked(manifest_digest) => {
                let manifest = self.get_manifest(manifest_digest)?;
                if manifest.total_size != expected_size {
                    return Err(invalid("CAS file manifest total_size mismatch"));
                }
                let mut file_hasher = Blake3Hasher::new();
                for chunk_ref in &manifest.chunks {
                    let chunk = self.get_chunk(chunk_ref.digest)?;
                    if chunk.len() != chunk_ref.size as usize {
                        return Err(invalid("CAS chunk size mismatch against manifest"));
                    }
                    file_hasher.update(&chunk);
                    out.write_all(&chunk)?;
                }
                if self.config.verify_on_read && file_hasher.finalize() != manifest.content_digest {
                    return Err(invalid("CAS reconstructed file BLAKE3 digest mismatch"));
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
        write_nar_string(&mut nar_sink, NAR_MAGIC)?;
        let mut seen: HashMap<(FileRef, bool), PathBuf> = HashMap::new();
        self.materialize_node(&root.root, &stage_root, 0, dedup, &mut seen, &mut nar_sink)?;

        let (actual_sha256, actual_size) = nar_sink.finish();
        if actual_size != root.nar_size || actual_sha256 != root.nar_sha256 {
            return Err(invalid(
                "materialized tree failed NAR SHA-256 verification against CAS root",
            ));
        }

        renameat_with(CWD, &stage_root, CWD, &destination, RenameFlags::NOREPLACE)?;
        Ok(destination)
    }

    fn materialize_node(
        &self,
        kind: &DirEntryKind,
        path: &Path,
        depth: usize,
        dedup: Deduplication,
        seen: &mut HashMap<(FileRef, bool), PathBuf>,
        nar_sink: &mut Sha256CountingWriter<io::Sink>,
    ) -> io::Result<()> {
        if depth > MAX_TREE_DEPTH {
            return Err(invalid("CAS Merkle tree exceeds maximum depth"));
        }
        write_nar_string(nar_sink, b"(")?;
        write_nar_string(nar_sink, b"type")?;

        match kind {
            DirEntryKind::Directory { digest } => {
                write_nar_string(nar_sink, b"directory")?;
                fs::create_dir(path)?;
                let dir = self.get_directory(*digest)?;
                for entry in &dir.entries {
                    write_nar_string(nar_sink, b"entry")?;
                    write_nar_string(nar_sink, b"(")?;
                    write_nar_string(nar_sink, b"name")?;
                    write_nar_string(nar_sink, &entry.name)?;
                    write_nar_string(nar_sink, b"node")?;
                    let child = path.join(OsStr::from_bytes(&entry.name));
                    self.materialize_node(&entry.kind, &child, depth + 1, dedup, seen, nar_sink)?;
                    write_nar_string(nar_sink, b")")?;
                }
                write_nar_string(nar_sink, b")")?;
            }
            DirEntryKind::Symlink { target } => {
                write_nar_string(nar_sink, b"symlink")?;
                write_nar_string(nar_sink, b"target")?;
                write_nar_string(nar_sink, target)?;
                write_nar_string(nar_sink, b")")?;
                symlink(OsStr::from_bytes(target), path)?;
            }
            DirEntryKind::Regular {
                executable,
                size,
                file_ref,
            } => {
                write_nar_string(nar_sink, b"regular")?;
                if *executable {
                    write_nar_string(nar_sink, b"executable")?;
                    write_nar_string(nar_sink, b"")?;
                }
                write_nar_string(nar_sink, b"contents")?;
                nar_sink.write_all(&size.to_le_bytes())?;

                let key = (*file_ref, *executable);
                let shared_ok = if dedup != Deduplication::None && *size > 0 {
                    if let Some(existing) = seen.get(&key) {
                        let linked = match dedup {
                            Deduplication::Hardlink => fs::hard_link(existing, path),
                            Deduplication::Reflink => reflink_file(existing, path),
                            Deduplication::None => unreachable!(),
                        };
                        if linked.is_ok() {
                            // Still hash the verified bytes into the NAR SHA-256 context.
                            self.stream_file_bytes(*file_ref, *size, nar_sink)?;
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
                    let mut file = File::create_new(path)?;
                    {
                        let mut tee = DualWriter {
                            a: &mut file,
                            b: &mut *nar_sink,
                        };
                        self.stream_file_bytes(*file_ref, *size, &mut tee)?;
                    }
                    file.set_permissions(Permissions::from_mode(if *executable {
                        0o555
                    } else {
                        0o444
                    }))?;
                    if dedup != Deduplication::None && *size > 0 {
                        seen.entry(key).or_insert_with(|| path.to_path_buf());
                    }
                }

                nar_sink.write_all(&NAR_ZEROES[..nar_padding(*size)])?;
                write_nar_string(nar_sink, b")")?;
            }
        }
        Ok(())
    }

    /// Perform a Merkle delta synchronization from `source` for `root_digest`.
    ///
    /// Existing local `DirectoryNode`s prune entire subtrees without querying
    /// `source` for their children. Existing `FileManifest`s and `Chunk`s are
    /// similarly skipped. Objects are persisted bottom-up (chunks -> manifests
    /// -> directories -> root) so an interrupted sync never leaves dangling
    /// references.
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

        let mut synced_dirs = HashSet::new();
        let mut synced_manifests = HashSet::new();
        let mut synced_chunks = HashSet::new();

        self.sync_entry_kind(
            source,
            &root.root,
            0,
            &mut synced_dirs,
            &mut synced_manifests,
            &mut synced_chunks,
            &mut report,
        )?;

        self.put_root(&root)?;
        Ok(report)
    }

    #[allow(clippy::too_many_arguments)]
    fn sync_entry_kind(
        &self,
        source: &impl ChunkSource,
        kind: &DirEntryKind,
        depth: usize,
        synced_dirs: &mut HashSet<Blake3Digest>,
        synced_manifests: &mut HashSet<Blake3Digest>,
        synced_chunks: &mut HashSet<Blake3Digest>,
        report: &mut DeltaSyncReport,
    ) -> io::Result<()> {
        if depth > MAX_TREE_DEPTH {
            return Err(invalid("delta sync Merkle tree exceeds maximum depth"));
        }
        match kind {
            DirEntryKind::Symlink { .. } => Ok(()),
            DirEntryKind::Regular { file_ref, .. } => match *file_ref {
                FileRef::Empty => Ok(()),
                FileRef::SingleChunk(digest) => {
                    self.sync_chunk(source, digest, synced_chunks, report)
                }
                FileRef::Chunked(manifest_digest) => self.sync_manifest(
                    source,
                    manifest_digest,
                    synced_manifests,
                    synced_chunks,
                    report,
                ),
            },
            DirEntryKind::Directory { digest } => {
                if !synced_dirs.insert(*digest) {
                    return Ok(());
                }
                if self.has_directory(*digest) {
                    report.directories_skipped += 1;
                    return Ok(());
                }
                let dir_bytes = source.fetch_directory(*digest)?;
                if blake3_hash(&dir_bytes) != *digest {
                    return Err(invalid("delta sync directory BLAKE3 digest mismatch"));
                }
                report.bytes_transferred += dir_bytes.len() as u64;
                let dir = DirectoryNode::decode(&dir_bytes)?;
                for entry in &dir.entries {
                    self.sync_entry_kind(
                        source,
                        &entry.kind,
                        depth + 1,
                        synced_dirs,
                        synced_manifests,
                        synced_chunks,
                        report,
                    )?;
                }
                self.put_directory(&dir)?;
                report.directories_transferred += 1;
                Ok(())
            }
        }
    }

    fn sync_manifest(
        &self,
        source: &impl ChunkSource,
        digest: Blake3Digest,
        synced_manifests: &mut HashSet<Blake3Digest>,
        synced_chunks: &mut HashSet<Blake3Digest>,
        report: &mut DeltaSyncReport,
    ) -> io::Result<()> {
        if !synced_manifests.insert(digest) {
            return Ok(());
        }
        if self.has_manifest(digest) {
            report.manifests_skipped += 1;
            return Ok(());
        }
        let manifest_bytes = source.fetch_manifest(digest)?;
        if blake3_hash(&manifest_bytes) != digest {
            return Err(invalid("delta sync manifest BLAKE3 digest mismatch"));
        }
        report.bytes_transferred += manifest_bytes.len() as u64;
        let manifest = FileManifest::decode(&manifest_bytes)?;
        for chunk_ref in &manifest.chunks {
            self.sync_chunk(source, chunk_ref.digest, synced_chunks, report)?;
        }
        self.put_manifest(&manifest)?;
        report.manifests_transferred += 1;
        Ok(())
    }

    fn sync_chunk(
        &self,
        source: &impl ChunkSource,
        digest: Blake3Digest,
        synced_chunks: &mut HashSet<Blake3Digest>,
        report: &mut DeltaSyncReport,
    ) -> io::Result<()> {
        if !synced_chunks.insert(digest) {
            return Ok(());
        }
        if self.has_chunk(digest) {
            report.chunks_skipped += 1;
            return Ok(());
        }
        let raw = source.fetch_chunk(digest)?;
        if blake3_hash(&raw) != digest {
            return Err(invalid("delta sync chunk BLAKE3 digest mismatch"));
        }
        report.bytes_transferred += raw.len() as u64;
        self.put_chunk(&raw)?;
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

        let (rc, rb, ra) = scan_dir_stats(&self.root.join("roots"))?;
        stats.root_count = rc;
        stats.root_bytes = rb;
        stats.total_allocated_bytes += ra;

        let (_, nar_idx_b, nar_idx_a) = scan_dir_stats(&self.root.join("by-nar"))?;
        let (_, path_idx_b, path_idx_a) = scan_dir_stats(&self.root.join("by-path"))?;
        stats.index_bytes = nar_idx_b + path_idx_b;
        stats.total_allocated_bytes += nar_idx_a + path_idx_a;

        stats.total_disk_bytes = stats.chunk_bytes
            + stats.manifest_bytes
            + stats.directory_bytes
            + stats.root_bytes
            + stats.index_bytes;

        // Sum logical NAR sizes across all stored roots.
        for_each_file(&self.root.join("roots"), &mut |path| {
            let bytes = fs::read(path)?;
            let root = StoreObjectRoot::decode(&bytes)?;
            stats.logical_nar_bytes += root.nar_size;
            Ok(())
        })?;

        Ok(stats)
    }
}

impl ChunkSource for ChunkStore {
    fn fetch_root(&self, digest: Blake3Digest) -> io::Result<Vec<u8>> {
        let bytes = fs::read(self.sharded_path("roots", digest))?;
        if self.config.verify_on_read && blake3_hash(&bytes) != digest {
            return Err(invalid("source CAS root BLAKE3 digest mismatch"));
        }
        Ok(bytes)
    }

    fn fetch_directory(&self, digest: Blake3Digest) -> io::Result<Vec<u8>> {
        let bytes = fs::read(self.sharded_path("nodes", digest))?;
        if self.config.verify_on_read && blake3_hash(&bytes) != digest {
            return Err(invalid("source CAS directory BLAKE3 digest mismatch"));
        }
        Ok(bytes)
    }

    fn fetch_manifest(&self, digest: Blake3Digest) -> io::Result<Vec<u8>> {
        let bytes = fs::read(self.sharded_path("manifests", digest))?;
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
    entries: Vec<DirEntry>,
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
        parent.entries.push(DirEntry { name, kind });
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

fn read_digest_index(path: &Path) -> io::Result<Option<Blake3Digest>> {
    match fs::read(path) {
        Ok(bytes) => {
            let arr: [u8; 32] = bytes
                .try_into()
                .map_err(|_| invalid("corrupt CAS digest index length"))?;
            Ok(Some(Blake3Digest::from_bytes(arr)))
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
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
    if !root.exists() {
        return Ok(());
    }
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        for entry in fs::read_dir(dir)? {
            let entry = entry?;
            let path = entry.path();
            let ft = entry.file_type()?;
            if ft.is_dir() {
                stack.push(path);
            } else if ft.is_file() {
                f(&path)?;
            }
        }
    }
    Ok(())
}

fn nar_padding(len: u64) -> usize {
    (len.wrapping_neg() & 7) as usize
}

fn write_nar_string(out: &mut dyn Write, bytes: &[u8]) -> io::Result<()> {
    let len = bytes.len() as u64;
    out.write_all(&len.to_le_bytes())?;
    out.write_all(bytes)?;
    out.write_all(&NAR_ZEROES[..nar_padding(len)])
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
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
        (digest.as_ref().try_into().unwrap(), self.bytes)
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
        (digest.as_ref().try_into().unwrap(), self.bytes)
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

#[cfg(target_os = "linux")]
fn reflink_file(source: &Path, path: &Path) -> io::Result<()> {
    let input = File::open(source)?;
    let output = File::create_new(path)?;
    if let Err(err) = rustix::fs::ioctl_ficlone(&output, &input) {
        let _ = fs::remove_file(path);
        return Err(err.into());
    }
    output.set_permissions(input.metadata()?.permissions())
}

#[cfg(target_os = "macos")]
fn reflink_file(source: &Path, path: &Path) -> io::Result<()> {
    use std::ffi::CString;
    let src = CString::new(source.as_os_str().as_bytes())?;
    let dst = CString::new(path.as_os_str().as_bytes())?;
    // SAFETY: both C strings are NUL-terminated and live through the call.
    if unsafe { libc::clonefile(src.as_ptr(), dst.as_ptr(), 0) } == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

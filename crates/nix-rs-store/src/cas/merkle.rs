//! Canonical binary Merkle tree nodes for content-addressed Nix store objects.
//!
//! Each object type carries a distinct 6-byte magic + 2-byte reserved header
//! so raw chunks, file manifests, directory nodes, and store object roots are
//! domain-separated and self-describing.

use crate::cas::blake3::{blake3_hash, Blake3Digest, DIGEST_LEN};
use nix_rs_core::Hash;
use std::io;
use std::iter::FusedIterator;

const MAGIC_FILE_MANIFEST: [u8; 8] = *b"NXCF\x00\x01\x00\x00";
const MAGIC_DIRECTORY_NODE: [u8; 8] = *b"NXCD\x00\x01\x00\x00";
const MAGIC_STORE_ROOT: [u8; 8] = *b"NXCR\x00\x01\x00\x00";

const KIND_REGULAR: u8 = 0x01;
const KIND_EXECUTABLE: u8 = 0x02;
const KIND_SYMLINK: u8 = 0x03;
const KIND_DIRECTORY: u8 = 0x04;

const FILE_REF_EMPTY: u8 = 0x00;
const FILE_REF_SINGLE_CHUNK: u8 = 0x01;
const FILE_REF_CHUNKED: u8 = 0x02;

/// Maximum entry name or symlink target length, matching `nix_rs_core::nar`.
pub const MAX_NAME_LEN: usize = crate::limits::CAS_NAME_LEN;

/// Reference to a single content-addressed chunk blob.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub struct ChunkRef {
    pub digest: Blake3Digest,
    pub size: u32,
}

/// Reference to a regular file's byte payload.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum FileRef {
    /// Zero-byte file; requires no chunk or manifest blob.
    Empty,
    /// Single-chunk file; `digest` is both the chunk blob key and the file's BLAKE3 digest.
    SingleChunk(Blake3Digest),
    /// Multi-chunk file; `digest` is the BLAKE3 key of a canonical [`FileManifest`].
    Chunked(Blake3Digest),
}

/// Ordered chunk manifest for a multi-chunk regular file.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FileManifest {
    pub total_size: u64,
    pub content_digest: Blake3Digest,
    pub chunks: Vec<ChunkRef>,
}

impl FileManifest {
    pub fn new(
        total_size: u64,
        content_digest: Blake3Digest,
        chunks: Vec<ChunkRef>,
    ) -> io::Result<Self> {
        validate_manifest(total_size, &chunks)?;
        Ok(Self {
            total_size,
            content_digest,
            chunks,
        })
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out =
            Vec::with_capacity(8 + 8 + DIGEST_LEN + 4 + self.chunks.len() * (DIGEST_LEN + 4));
        out.extend_from_slice(&MAGIC_FILE_MANIFEST);
        out.extend_from_slice(&self.total_size.to_le_bytes());
        out.extend_from_slice(self.content_digest.as_bytes());
        out.extend_from_slice(&wire_len(self.chunks.len()).to_le_bytes());
        for chunk in &self.chunks {
            out.extend_from_slice(chunk.digest.as_bytes());
            out.extend_from_slice(&chunk.size.to_le_bytes());
        }
        out
    }

    pub fn decode(bytes: &[u8]) -> io::Result<Self> {
        let mut cur = Cursor::new(bytes);
        cur.expect_magic(&MAGIC_FILE_MANIFEST, "file manifest")?;
        let total_size = cur.read_u64()?;
        let content_digest = cur.read_digest()?;
        let count = cur.read_len()?;
        if count > crate::limits::CAS_ENTRIES {
            return Err(invalid("CAS entry limit exceeded"));
        }
        // Sanity check remaining length before allocating.
        if count.saturating_mul(DIGEST_LEN + 4) > cur.remaining() {
            return Err(invalid("truncated file manifest chunk list"));
        }
        let mut chunks = Vec::with_capacity(count);
        for _ in 0..count {
            let digest = cur.read_digest()?;
            let size = cur.read_u32()?;
            chunks.push(ChunkRef { digest, size });
        }
        cur.expect_eof("file manifest")?;
        validate_manifest(total_size, &chunks)?;
        Ok(Self {
            total_size,
            content_digest,
            chunks,
        })
    }

    pub fn digest(&self) -> Blake3Digest {
        blake3_hash(&self.encode())
    }
}

fn validate_manifest(total_size: u64, chunks: &[ChunkRef]) -> io::Result<()> {
    if chunks.len() > crate::limits::CAS_ENTRIES {
        return Err(invalid("CAS chunk limit exceeded"));
    }
    if chunks.is_empty() {
        return Err(invalid("file manifest must contain at least one chunk"));
    }
    let mut sum = 0u64;
    for chunk in chunks {
        if chunk.size == 0 {
            return Err(invalid("file manifest contains zero-length chunk"));
        }
        sum = sum
            .checked_add(u64::from(chunk.size))
            .ok_or_else(|| invalid("file manifest total size overflow"))?;
    }
    if sum != total_size {
        return Err(invalid("file manifest chunk sizes do not match total_size"));
    }
    Ok(())
}

/// A filesystem/NAR node payload (used both for directory entries and archive roots).
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum DirEntryKind {
    Regular {
        executable: bool,
        size: u64,
        file_ref: FileRef,
    },
    Symlink {
        target: Vec<u8>,
    },
    Directory {
        digest: Blake3Digest,
    },
}

impl DirEntryKind {
    fn validate(&self) -> io::Result<()> {
        match self {
            Self::Regular { size, file_ref, .. } => match (*size, file_ref) {
                (0, FileRef::Empty) => Ok(()),
                (0, _) => Err(invalid("zero-byte file must use FileRef::Empty")),
                (_, FileRef::Empty) => Err(invalid("non-empty file cannot use FileRef::Empty")),
                (_, FileRef::SingleChunk(_) | FileRef::Chunked(_)) => Ok(()),
            },
            Self::Symlink { target } => {
                if target.len() > MAX_NAME_LEN || target.contains(&0) {
                    return Err(invalid("invalid symlink target in CAS node"));
                }
                Ok(())
            }
            Self::Directory { .. } => Ok(()),
        }
    }

    fn encode_into(&self, out: &mut Vec<u8>) {
        match self {
            Self::Regular {
                executable,
                size,
                file_ref,
            } => {
                out.push(if *executable {
                    KIND_EXECUTABLE
                } else {
                    KIND_REGULAR
                });
                out.extend_from_slice(&size.to_le_bytes());
                match file_ref {
                    FileRef::Empty => out.push(FILE_REF_EMPTY),
                    FileRef::SingleChunk(digest) => {
                        out.push(FILE_REF_SINGLE_CHUNK);
                        out.extend_from_slice(digest.as_bytes());
                    }
                    FileRef::Chunked(digest) => {
                        out.push(FILE_REF_CHUNKED);
                        out.extend_from_slice(digest.as_bytes());
                    }
                }
            }
            Self::Symlink { target } => {
                out.push(KIND_SYMLINK);
                out.extend_from_slice(&wire_len(target.len()).to_le_bytes());
                out.extend_from_slice(target);
            }
            Self::Directory { digest } => {
                out.push(KIND_DIRECTORY);
                out.extend_from_slice(digest.as_bytes());
            }
        }
    }

    fn decode_from(cur: &mut Cursor<'_>) -> io::Result<Self> {
        let tag = cur.read_u8()?;
        let kind = match tag {
            KIND_REGULAR | KIND_EXECUTABLE => {
                let executable = tag == KIND_EXECUTABLE;
                let size = cur.read_u64()?;
                let ref_tag = cur.read_u8()?;
                let file_ref = match ref_tag {
                    FILE_REF_EMPTY => FileRef::Empty,
                    FILE_REF_SINGLE_CHUNK => FileRef::SingleChunk(cur.read_digest()?),
                    FILE_REF_CHUNKED => FileRef::Chunked(cur.read_digest()?),
                    _ => return Err(invalid("unknown file reference tag")),
                };
                Self::Regular {
                    executable,
                    size,
                    file_ref,
                }
            }
            KIND_SYMLINK => {
                let len = cur.read_len()?;
                if len > MAX_NAME_LEN {
                    return Err(invalid("oversized symlink target in CAS node"));
                }
                let target = cur.read_bytes(len)?.to_vec();
                Self::Symlink { target }
            }
            KIND_DIRECTORY => Self::Directory {
                digest: cur.read_digest()?,
            },
            _ => return Err(invalid("unknown CAS node kind tag")),
        };
        kind.validate()?;
        Ok(kind)
    }
}

/// One named child inside a [`DirectoryNode`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DirEntry {
    pub name: Vec<u8>,
    pub kind: DirEntryKind,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct CompactEntry {
    name_start: u32,
    name_len: u32,
    kind: DirEntryKind,
}

/// Incremental builder for a strictly sorted [`DirectoryNode`] that packs all
/// entry names into a single contiguous byte buffer.
#[derive(Default)]
pub(crate) struct DirectoryNodeBuilder {
    names: Vec<u8>,
    entries: Vec<CompactEntry>,
}

impl DirectoryNodeBuilder {
    pub(crate) fn with_capacity(entry_count: usize, name_bytes: usize) -> Self {
        Self {
            names: Vec::with_capacity(name_bytes),
            entries: Vec::with_capacity(entry_count),
        }
    }

    pub(crate) fn push_sorted(&mut self, name: &[u8], kind: DirEntryKind) -> io::Result<()> {
        validate_entry_name(name)?;
        kind.validate()?;
        if let Some(prev) = self.entries.last() {
            let prev_name =
                &self.names[prev.name_start as usize..(prev.name_start + prev.name_len) as usize];
            if prev_name >= name {
                return Err(invalid("CAS directory node entries are not strictly sorted"));
            }
        }
        let name_start = u32::try_from(self.names.len())
            .map_err(|_| invalid("CAS directory node name buffer exceeds 4 GiB"))?;
        let name_len = u32::try_from(name.len())
            .map_err(|_| invalid("oversized entry name in CAS directory node"))?;
        if self.entries.len() >= crate::limits::CAS_ENTRIES
            || name_start.checked_add(name_len).is_none()
        {
            return Err(invalid("CAS directory limit exceeded"));
        }
        self.names.extend_from_slice(name);
        self.entries.push(CompactEntry {
            name_start,
            name_len,
            kind,
        });
        Ok(())
    }

    pub(crate) fn finish(self) -> DirectoryNode {
        DirectoryNode {
            names: self.names,
            entries: self.entries,
        }
    }
}

/// Canonical Merkle directory node with entries sorted strictly by raw Unix name bytes.
///
/// Entry names are stored contiguously in a single packed byte arena so
/// decoding and iterating a directory incurs zero per-entry heap allocations.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct DirectoryNode {
    names: Vec<u8>,
    entries: Vec<CompactEntry>,
}

impl DirectoryNode {
    /// Validate and construct a canonical `DirectoryNode`, sorting entries in
    /// NAR lexicographical byte order.
    pub fn from_entries(mut entries: Vec<DirEntry>) -> io::Result<Self> {
        if entries.len() > crate::limits::CAS_ENTRIES {
            return Err(invalid("CAS entry limit exceeded"));
        }
        entries.sort_unstable_by(|a, b| a.name.cmp(&b.name));
        let total_name_bytes = entries
            .iter()
            .try_fold(0usize, |n, e| n.checked_add(e.name.len()))
            .filter(|&n| u32::try_from(n).is_ok())
            .ok_or_else(|| invalid("CAS name buffer exceeds u32"))?;
        let mut names = Vec::with_capacity(total_name_bytes);
        let mut compact: Vec<CompactEntry> = Vec::with_capacity(entries.len());
        for entry in entries {
            validate_entry_name(&entry.name)?;
            entry.kind.validate()?;
            if let Some(prev) = compact.last() {
                let prev_name =
                    &names[prev.name_start as usize..(prev.name_start + prev.name_len) as usize];
                if prev_name == entry.name.as_slice() {
                    return Err(invalid("duplicate entry name in CAS directory node"));
                }
            }
            let name_start = u32::try_from(names.len())
                .map_err(|_| invalid("CAS directory node name buffer exceeds 4 GiB"))?;
            let name_len = u32::try_from(entry.name.len())
                .map_err(|_| invalid("oversized entry name in CAS directory node"))?;
            names.extend_from_slice(&entry.name);
            compact.push(CompactEntry {
                name_start,
                name_len,
                kind: entry.kind,
            });
        }
        Ok(Self {
            names,
            entries: compact,
        })
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    #[inline]
    fn name_of(&self, entry: &CompactEntry) -> &[u8] {
        let start = entry.name_start as usize;
        &self.names[start..start + entry.name_len as usize]
    }

    /// Borrow the `(name, kind)` pair at `index`.
    #[inline]
    pub fn entry(&self, index: usize) -> Option<(&[u8], &DirEntryKind)> {
        self.entries
            .get(index)
            .map(|e| (self.name_of(e), &e.kind))
    }

    /// Binary-search for a child entry by exact raw Unix name bytes.
    pub fn get(&self, name: &[u8]) -> Option<&DirEntryKind> {
        let idx = self
            .entries
            .binary_search_by(|e| self.name_of(e).cmp(name))
            .ok()?;
        Some(&self.entries[idx].kind)
    }

    /// Iterate over all `(name, kind)` pairs in canonical sorted NAR order.
    #[inline]
    pub fn iter(&self) -> DirectoryEntries<'_> {
        DirectoryEntries {
            names: &self.names,
            entries: self.entries.iter(),
        }
    }

    /// Materialize an owned `Vec<DirEntry>` copy of this directory's entries.
    pub fn to_entries(&self) -> Vec<DirEntry> {
        self.iter()
            .map(|(name, kind)| DirEntry {
                name: name.to_vec(),
                kind: kind.clone(),
            })
            .collect()
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(12 + self.names.len() + self.entries.len() * 48);
        out.extend_from_slice(&MAGIC_DIRECTORY_NODE);
        out.extend_from_slice(&wire_len(self.entries.len()).to_le_bytes());
        for (name, kind) in self.iter() {
            out.extend_from_slice(&wire_len(name.len()).to_le_bytes());
            out.extend_from_slice(name);
            kind.encode_into(&mut out);
        }
        out
    }

    pub fn decode(bytes: &[u8]) -> io::Result<Self> {
        let mut cur = Cursor::new(bytes);
        cur.expect_magic(&MAGIC_DIRECTORY_NODE, "directory node")?;
        let count = cur.read_len()?;
        if count > crate::limits::CAS_ENTRIES {
            return Err(invalid("CAS entry limit exceeded"));
        }
        // Each entry takes at least 4 (name_len) + 1 (min name) + 1 (kind_tag) bytes.
        if count.saturating_mul(6) > cur.remaining() {
            return Err(invalid("truncated directory node entry list"));
        }
        let est_name_bytes = count.saturating_mul(16).min(cur.remaining());
        let mut builder = DirectoryNodeBuilder::with_capacity(count, est_name_bytes);
        for _ in 0..count {
            let name_len = cur.read_len()?;
            if name_len > MAX_NAME_LEN {
                return Err(invalid("oversized entry name in CAS directory node"));
            }
            let name = cur.read_bytes(name_len)?;
            let kind = DirEntryKind::decode_from(&mut cur)?;
            builder.push_sorted(name, kind)?;
        }
        cur.expect_eof("directory node")?;
        Ok(builder.finish())
    }

    pub fn digest(&self) -> Blake3Digest {
        blake3_hash(&self.encode())
    }
}

/// Zero-copy iterator over `(&[u8], &DirEntryKind)` entries in a [`DirectoryNode`].
pub struct DirectoryEntries<'a> {
    names: &'a [u8],
    entries: std::slice::Iter<'a, CompactEntry>,
}

impl<'a> Iterator for DirectoryEntries<'a> {
    type Item = (&'a [u8], &'a DirEntryKind);

    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        self.entries.next().map(|e| {
            let start = e.name_start as usize;
            (&self.names[start..start + e.name_len as usize], &e.kind)
        })
    }

    #[inline]
    fn size_hint(&self) -> (usize, Option<usize>) {
        self.entries.size_hint()
    }
}

impl<'a> DoubleEndedIterator for DirectoryEntries<'a> {
    #[inline]
    fn next_back(&mut self) -> Option<Self::Item> {
        self.entries.next_back().map(|e| {
            let start = e.name_start as usize;
            (&self.names[start..start + e.name_len as usize], &e.kind)
        })
    }
}

impl ExactSizeIterator for DirectoryEntries<'_> {
    #[inline]
    fn len(&self) -> usize {
        self.entries.len()
    }
}

impl FusedIterator for DirectoryEntries<'_> {}

impl<'a> IntoIterator for &'a DirectoryNode {
    type Item = (&'a [u8], &'a DirEntryKind);
    type IntoIter = DirectoryEntries<'a>;

    #[inline]
    fn into_iter(self) -> Self::IntoIter {
        self.iter()
    }
}

/// Content-addressed root object bridging a Nix NAR (SHA-256 + exact byte size)
/// to its BLAKE3 Merkle tree.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StoreObjectRoot {
    pub nar_sha256: [u8; 32],
    pub nar_size: u64,
    pub root: DirEntryKind,
}

impl StoreObjectRoot {
    pub fn new(nar_sha256: [u8; 32], nar_size: u64, root: DirEntryKind) -> io::Result<Self> {
        root.validate()?;
        Ok(Self {
            nar_sha256,
            nar_size,
            root,
        })
    }

    pub fn nar_hash(&self) -> Hash {
        Hash::Sha256(self.nar_sha256)
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(8 + 32 + 8 + 48);
        out.extend_from_slice(&MAGIC_STORE_ROOT);
        out.extend_from_slice(&self.nar_sha256);
        out.extend_from_slice(&self.nar_size.to_le_bytes());
        self.root.encode_into(&mut out);
        out
    }

    pub fn decode(bytes: &[u8]) -> io::Result<Self> {
        let mut cur = Cursor::new(bytes);
        cur.expect_magic(&MAGIC_STORE_ROOT, "store object root")?;
        let nar_sha256: [u8; 32] = cur.array()?;
        let nar_size = cur.read_u64()?;
        let root = DirEntryKind::decode_from(&mut cur)?;
        cur.expect_eof("store object root")?;
        Ok(Self {
            nar_sha256,
            nar_size,
            root,
        })
    }

    pub fn digest(&self) -> Blake3Digest {
        blake3_hash(&self.encode())
    }
}

pub(crate) fn validate_entry_name(name: &[u8]) -> io::Result<()> {
    if name.is_empty()
        || name.len() > MAX_NAME_LEN
        || matches!(name, b"." | b"..")
        || name.contains(&b'/')
        || name.contains(&0)
    {
        return Err(invalid("invalid CAS entry name"));
    }
    Ok(())
}

fn wire_len(len: usize) -> u32 {
    let Ok(value) = u32::try_from(len) else {
        panic!("CAS field exceeds the u32 wire format");
    };
    value
}

fn invalid(msg: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg)
}

struct Cursor<'a> {
    data: &'a [u8],
}

impl<'a> Cursor<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data }
    }

    fn remaining(&self) -> usize {
        self.data.len()
    }

    fn read_bytes(&mut self, n: usize) -> io::Result<&'a [u8]> {
        if self.data.len() < n {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "truncated CAS object",
            ));
        }
        let (head, tail) = self.data.split_at(n);
        self.data = tail;
        Ok(head)
    }

    fn array<const N: usize>(&mut self) -> io::Result<[u8; N]> {
        self.read_bytes(N)?
            .try_into()
            .map_err(|_| invalid("invalid CAS field width"))
    }

    fn read_len(&mut self) -> io::Result<usize> {
        usize::try_from(self.read_u32()?).map_err(|_| invalid("CAS length exceeds address space"))
    }

    fn read_u8(&mut self) -> io::Result<u8> {
        Ok(self.read_bytes(1)?[0])
    }

    fn read_u32(&mut self) -> io::Result<u32> {
        Ok(u32::from_le_bytes(self.array()?))
    }

    fn read_u64(&mut self) -> io::Result<u64> {
        Ok(u64::from_le_bytes(self.array()?))
    }

    fn read_digest(&mut self) -> io::Result<Blake3Digest> {
        Ok(Blake3Digest::from_bytes(self.array()?))
    }

    fn expect_magic(&mut self, magic: &[u8; 8], label: &str) -> io::Result<()> {
        let got = self.read_bytes(8)?;
        if got != magic {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("invalid magic header for CAS {label}"),
            ));
        }
        Ok(())
    }

    fn expect_eof(&self, label: &str) -> io::Result<()> {
        if !self.data.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("trailing bytes in CAS {label}"),
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_file_manifest_directory_and_root() {
        let d1 = blake3_hash(b"chunk-one");
        let d2 = blake3_hash(b"chunk-two");
        let full = blake3_hash(b"chunk-onechunk-two");

        let manifest = FileManifest::new(
            18,
            full,
            vec![
                ChunkRef {
                    digest: d1,
                    size: 9,
                },
                ChunkRef {
                    digest: d2,
                    size: 9,
                },
            ],
        )
        .unwrap();
        let m_bytes = manifest.encode();
        assert_eq!(FileManifest::decode(&m_bytes).unwrap(), manifest);

        let dir = DirectoryNode::from_entries(vec![
            DirEntry {
                name: b"z-link".to_vec(),
                kind: DirEntryKind::Symlink {
                    target: b"../\xfe\xff".to_vec(),
                },
            },
            DirEntry {
                name: b"a-empty".to_vec(),
                kind: DirEntryKind::Regular {
                    executable: false,
                    size: 0,
                    file_ref: FileRef::Empty,
                },
            },
            DirEntry {
                name: b"b-exec".to_vec(),
                kind: DirEntryKind::Regular {
                    executable: true,
                    size: 18,
                    file_ref: FileRef::Chunked(manifest.digest()),
                },
            },
            DirEntry {
                name: b"c-sub".to_vec(),
                kind: DirEntryKind::Directory {
                    digest: blake3_hash(b"sub"),
                },
            },
        ])
        .unwrap();
        assert_eq!(dir.len(), 4);
        assert_eq!(dir.entry(0).unwrap().0, b"a-empty");
        assert_eq!(dir.entry(3).unwrap().0, b"z-link");
        assert!(dir.get(b"b-exec").is_some());
        assert!(dir.get(b"missing").is_none());
        let d_bytes = dir.encode();
        assert_eq!(DirectoryNode::decode(&d_bytes).unwrap(), dir);

        let root = StoreObjectRoot::new(
            [0x42; 32],
            1234,
            DirEntryKind::Directory {
                digest: dir.digest(),
            },
        )
        .unwrap();
        let r_bytes = root.encode();
        assert_eq!(StoreObjectRoot::decode(&r_bytes).unwrap(), root);

        // Domain separation: decoding one object type as another must fail.
        assert!(DirectoryNode::decode(&m_bytes).is_err());
        assert!(FileManifest::decode(&d_bytes).is_err());
        assert!(StoreObjectRoot::decode(&d_bytes).is_err());
    }

    #[test]
    fn rejects_corrupt_or_unsorted_merkle_nodes() {
        // Unsorted directory entries in wire bytes must be rejected.
        let mut bad = Vec::new();
        bad.extend_from_slice(&MAGIC_DIRECTORY_NODE);
        bad.extend_from_slice(&2u32.to_le_bytes());
        for name in [b"b", b"a"] {
            bad.extend_from_slice(&wire_len(name.len()).to_le_bytes());
            bad.extend_from_slice(name);
            bad.push(KIND_SYMLINK);
            bad.extend_from_slice(&1u32.to_le_bytes());
            bad.push(b'x');
        }
        assert!(DirectoryNode::decode(&bad).is_err());

        // Manifest size mismatch must be rejected.
        assert!(FileManifest::new(
            10,
            blake3_hash(b"abc"),
            vec![ChunkRef {
                digest: blake3_hash(b"abc"),
                size: 3,
            }]
        )
        .is_err());
    }
}

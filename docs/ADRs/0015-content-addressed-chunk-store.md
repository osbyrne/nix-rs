# ADR 0015 — Content-addressed chunk store (FastCDC + BLAKE3 Merkle trees)

## Context

Traditional Nix stores serialize each store object as a monolithic NAR archive
and store each `/nix/store/<hash>-<name>` tree independently. Even small
rebuilds—such as bumping a version string, inserting a few bytes into a binary,
or touching one file in a multi-megabyte package—invalidate the entire NAR hash,
causing redundant whole-NAR binary cache downloads and duplicate local disk
consumption.

Phase 4 (`P4-01`) introduces a content-addressed chunk store (`nix_rs_store::cas`)
that deduplicates local store artifacts at both the directory-subtree and
sub-file chunk levels while preserving bit-for-bit NAR equivalence and a clean
compatibility bridge to `/nix/store`.

## Decision

### 1. Pure-Rust BLAKE3 and FastCDC 2020 Primitives

To keep compile times low and avoid heavy external dependency trees, `cas`
implements both foundational primitives in self-contained pure Rust:

- **BLAKE3 (`cas::blake3`)**: Full 256-bit default-mode BLAKE3 (64-byte blocks,
  1024-byte chunks, binary Merkle CV stack) verified against upstream Nix's
  `nix --extra-experimental-features blake3-hashes hash file --type blake3`
  vectors from 0 bytes through 102,400 bytes.
- **FastCDC 2020 (`cas::fastcdc`)**: Rolling 64-bit Gear hash with a fixed,
  deterministic 256-entry lookup table (`GEAR_TABLE`) and two-phase normalized
  chunking (`Normalization::Level2` by default). Mask bits are placed in the
  most significant bit positions of the 64-bit fingerprint so every cut
  decision depends on a 40–64 byte sliding context window, warmed up over the
  48 bytes preceding `min_size`.
  - Default chunk geometry: `min_size = 16 KiB`, `avg_size = 64 KiB`,
    `max_size = 256 KiB`.
  - `StreamingChunker` operates in bounded `O(max_size)` memory (with
    `with_size_hint` avoiding oversized buffers for small files) and produces
    chunk boundaries identical to in-memory slicing under arbitrary read
    fragmentation.

### 2. Canonical Binary Object Formats (`cas::merkle`)

Every structured CAS object carries an explicit 8-byte domain-separation header
(6-byte ASCII magic + version + 2 zero reserved bytes) so object classes cannot
collide even if placed in a shared digest namespace:

1. **Raw Chunk Blob** (`chunks/<ab>/<blake3-hex>`):
   - Addressed by `BLAKE3(raw_uncompressed_bytes)`.
   - Stored on disk with a 1-byte self-describing framing prefix:
     - `0x00` + raw bytes (`ChunkCompression::None`, default)
     - `0x01` + zstd frame (`ChunkCompression::Zstd { level }`, automatically
       falling back to `0x00` whenever compression does not reduce size)
   - Reads verify `BLAKE3(raw_bytes) == digest` before returning data.

2. **`FileManifest`** (`manifests/<ab>/<blake3-hex>`, header `NXCF\x00\x01\x00\x00`):
   - `total_size: u64` (LE)
   - `content_digest: [u8; 32]` (whole-file BLAKE3 over the concatenated raw bytes)
   - `chunk_count: u32` (LE) followed by `(digest: [u8; 32], size: u32 LE)` pairs.
   - Zero-byte files use `FileRef::Empty` (no chunk or manifest stored);
     single-chunk files use `FileRef::SingleChunk(chunk_digest)` (avoiding a
     separate manifest file for small files); multi-chunk files use
     `FileRef::Chunked(manifest_digest)`.

3. **`DirectoryNode`** (`nodes/<ab>/<blake3-hex>`, header `NXCD\x00\x01\x00\x00`):
   - `entry_count: u32` (LE) followed by entries strictly sorted in ascending
     raw Unix byte order (matching NAR canonical ordering; rejecting empty, `.`,
     `..`, `/`, NUL, >4096-byte, or duplicate names):
     - `name_len: u32` LE + raw `name` bytes
     - `kind_tag: u8`:
       - `0x01` Regular (non-executable) / `0x02` Regular (executable):
         `size: u64` LE + `FileRef` (`0x00`, `0x01` + 32B, or `0x02` + 32B)
       - `0x03` Symlink: `target_len: u32` LE + raw `target` bytes
       - `0x04` Directory: child `DirectoryNode` `digest: [u8; 32]`
   - Identical subtrees anywhere across store objects share the same
     `DirectoryNode` digest and deduplicate in O(1).

4. **`StoreObjectRoot`** (`roots/<ab>/<blake3-hex>`, header `NXCR\x00\x01\x00\x00`):
   - `nar_sha256: [u8; 32]` — exact canonical NAR SHA-256 digest
   - `nar_size: u64` (LE) — exact canonical NAR byte length
   - `root`: encoded `DirEntryKind` (Regular, Symlink, or Directory)

### 3. On-Disk Layout & Compatibility Bridge with `/nix/store`

```text
<cas_root>/
  chunks/<ab>/<blake3-hex>      # Framed FastCDC content chunks
  manifests/<ab>/<blake3-hex>   # Canonical FileManifest blobs
  nodes/<ab>/<blake3-hex>       # Canonical DirectoryNode blobs
  roots/<ab>/<blake3-hex>       # Canonical StoreObjectRoot blobs
  by-nar/<ab>/<nar-sha256-hex>  # 32-byte index: NAR SHA-256 -> root BLAKE3 digest
  by-path/<store-base-name>     # 32-byte index: /nix/store/<base> -> root BLAKE3 digest
  tmp/                          # Staging files for atomic publication
```

All immutable objects are written to `tmp/` and published via
`renameat_with(..., RenameFlags::NOREPLACE)`, treating `EEXIST` as a safe
concurrent deduplication win.

The `/nix/store` compatibility bridge preserves upstream Nix's store-path and
`.narinfo` invariants without modifying `/nix/store` semantics:

- **Ingestion**:
  - `ChunkStore::ingest_nar` streams any canonical NAR through
    `nix_rs_core::nar::decode`, computing `nar_sha256` and `nar_size` while
    chunking files and building the Merkle tree in one pass.
  - `ChunkStore::ingest_path` / `ChunkStore::ingest_store_path` walks an
    existing `/nix/store/<hash>-<name>` tree directly, computing the identical
    canonical NAR SHA-256 and chunking each file in a single read pass without
    staging a temporary NAR, and records the `by-path/<base_name>` and
    `by-nar/<sha256>` indexes.
- **Exact NAR Reconstruction**:
  - `ChunkStore::reconstruct_nar` and `reconstruct_nar_by_hash` emit the exact
    byte-for-byte canonical NAR stream while verifying every chunk BLAKE3,
    manifest whole-file BLAKE3, directory node BLAKE3, final `nar_size`, and
    final `nar_sha256`. This allows the CAS to serve legacy `nix` clients and
    verify signatures against `NarInfo::nar_hash` seamlessly.
- **Atomic `/nix/store` Materialization**:
  - `ChunkStore::materialize_to_store` stages a CAS root into a private
    `.cas-*` temporary directory inside the target physical store directory,
    applies canonical Nix permissions (`0o444`/`0o555`), optionally shares
    duplicate files within the tree via `Deduplication::Reflink` (`FICLONE` /
    `clonefile`) or `Deduplication::Hardlink` keyed by `(FileRef, executable)`,
    verifies the reconstructed NAR SHA-256 against `StoreObjectRoot`, and
    publishes atomically with `RenameFlags::NOREPLACE`. Any corruption or I/O
    failure cleans up the staging directory and leaves `/nix/store` untouched.

### 4. Merkle Delta Binary Cache Transfer (`ChunkSource` + `sync_from`)

`ChunkSource` abstracts remote object retrieval (`fetch_root`, `fetch_directory`,
`fetch_manifest`, `fetch_chunk`) cleanly over local stores or future HTTP/gRPC
substituters. `ChunkStore::sync_from`:

1. Returns immediately with zero bytes transferred if `root_digest` already
   exists locally.
2. Walks the Merkle tree top-down, pruning any `DirectoryNode` digest already
   present locally without requesting its children.
3. Skips any `FileManifest` or `Chunk` digest already present locally.
4. Verifies the BLAKE3 digest of every fetched object before persisting it.
5. Commits objects strictly bottom-up (chunks -> manifests -> directories ->
   root + `by-nar` index) so interrupted transfers never leave dangling
   references.

## Measurement

Run `forge test -p nix-rs-store --test cas -- --ignored --nocapture`.
The synthetic benchmark constructs 5 slightly modified package versions, each
containing ~2.75 MiB of incompressible pseudo-random binaries/libraries (with
byte insertions near the start of a 1 MiB binary that shift all subsequent
offsets, localized mid-file edits in a 1 MiB shared library, an unchanged
768 KiB static-asset subtree, symlinks, and version metadata). Measurements use
`ChunkCompression::None` (pure FastCDC + Merkle deduplication, zero
compression) with the default 16 KiB / 64 KiB / 256 KiB chunking config:

| Workload | Logical NAR bytes | CAS disk bytes | Disk savings | Allocated savings |
| --- | ---: | ---: | ---: | ---: |
| 2 modified package versions | 5,771,872 B | 3,055,301 B | 47.07% | 44.08% |
| 5 modified package versions | 14,429,680 B | 3,563,075 B | 75.31% | 73.29% |

Delta sync of version 2 onto a store holding version 1 transferred `169,223 B`
out of `2,885,936 B` (**94.14% bandwidth saved**; 3 chunks transferred vs. 27
skipped, and 2 unchanged Merkle directory subtrees pruned completely).

## Consequences

- `nix-rs-store` now provides a verified, crash-safe CAS foundation that
  reproduces bit-for-bit canonical NAR streams and bridges cleanly to existing
  `/nix/store` trees without breaking existing CLI or crate APIs.
- Future Phase 4/5 milestones can plug an async HTTP/2 or daemon transport into
  `ChunkSource` for incremental binary cache substitution and add CAS garbage
  collection rooted at `by-path/` and active Nix GC roots.

use nix_rs_core::{nar, StorePath};
use nix_rs_store::{
    Blake3Digest, ChunkCompression, ChunkSource, ChunkStore, ChunkStoreConfig, ChunkingConfig,
    Deduplication,
};
use std::ffi::OsStr;
use std::fs;
use std::io::{self, Read};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{symlink, MetadataExt, PermissionsExt};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use tempfile::tempdir;

fn pseudo_random(len: usize, seed: u64) -> Vec<u8> {
    let mut out = Vec::with_capacity(len);
    let mut s = seed;
    while out.len() < len {
        s = s
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        let bytes = s.to_le_bytes();
        let take = (len - out.len()).min(8);
        out.extend_from_slice(&bytes[..take]);
    }
    out
}

fn encode_nar(path: &Path) -> Vec<u8> {
    let mut out = Vec::new();
    nar::encode(path, &mut out).unwrap();
    out
}

struct FragmentedReader<'a> {
    data: &'a [u8],
    step: usize,
}

impl Read for FragmentedReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = buf.len().min(self.step).min(self.data.len());
        buf[..n].copy_from_slice(&self.data[..n]);
        self.data = &self.data[n..];
        Ok(n)
    }
}

#[test]
fn nar_roundtrip_reproduces_exact_byte_streams_for_all_node_types() -> io::Result<()> {
    let work = tempdir()?;
    let tree = work.path().join("tree");
    fs::create_dir_all(tree.join("bin"))?;
    fs::create_dir_all(tree.join("lib/nested/empty"))?;
    fs::create_dir_all(tree.join("share"))?;

    // Empty file, small single-chunk file, executable script, duplicate files,
    // non-UTF-8 entry name & symlink target, and large multi-chunk binary.
    fs::write(tree.join("empty"), b"")?;
    fs::write(tree.join("share/readme.txt"), b"hello nix-rs chunk store\n")?;
    fs::write(tree.join("share/copy.txt"), b"hello nix-rs chunk store\n")?;
    fs::write(tree.join("bin/tool"), b"#!/bin/sh\necho hi\n")?;
    fs::set_permissions(tree.join("bin/tool"), fs::Permissions::from_mode(0o755))?;
    fs::write(tree.join("bin/tool-nonexec"), b"#!/bin/sh\necho hi\n")?;

    let big = pseudo_random(600 * 1024 + 313, 0x1122_3344_5566_7788);
    fs::write(tree.join("lib/libbig.so"), &big)?;
    fs::write(tree.join("lib/libbig-dup.so"), &big)?;

    symlink(
        OsStr::from_bytes(b"../bin/\xfe\xff"),
        tree.join("share").join(OsStr::from_bytes(b"raw-\xff-link")),
    )?;

    // Also test root regular file, root symlink, and root empty directory.
    let single_file = work.path().join("root-file");
    fs::write(&single_file, pseudo_random(180 * 1024 + 5, 0xABCD))?;
    fs::set_permissions(&single_file, fs::Permissions::from_mode(0o755))?;
    let single_empty = work.path().join("root-empty-file");
    fs::write(&single_empty, b"")?;
    let root_link = work.path().join("root-link");
    symlink(OsStr::from_bytes(b"/target/\xfe"), &root_link)?;
    let empty_dir = work.path().join("root-empty-dir");
    fs::create_dir(&empty_dir)?;

    let chunking = ChunkingConfig::new(8 * 1024, 32 * 1024, 128 * 1024).unwrap();

    for compression in [ChunkCompression::None, ChunkCompression::Zstd { level: 3 }] {
        let cas_dir = tempdir()?;
        let store = ChunkStore::open(
            cas_dir.path(),
            ChunkStoreConfig {
                chunking,
                compression,
                verify_on_read: true,
            },
        )?;

        for path in [&tree, &single_file, &single_empty, &root_link, &empty_dir] {
            let expected_nar = encode_nar(path);

            let from_nar = store.ingest_nar(FragmentedReader {
                data: &expected_nar,
                step: 137,
            })?;
            let from_path = store.ingest_path(path)?;

            assert_eq!(from_nar.root_digest, from_path.root_digest);
            assert_eq!(from_nar.root, from_path.root);
            assert_eq!(from_nar.root.nar_size, expected_nar.len() as u64);

            let mut reconstructed = Vec::new();
            store.reconstruct_nar(from_nar.root_digest, &mut reconstructed)?;
            assert_eq!(
                reconstructed, expected_nar,
                "reconstructed NAR differed for {}",
                path.display()
            );

            let mut by_hash = Vec::new();
            store.reconstruct_nar_by_hash(&from_nar.root.nar_sha256, &mut by_hash)?;
            assert_eq!(by_hash, expected_nar);
        }
    }

    Ok(())
}

/// Build a synthetic Nix store package tree with pseudo-random (incompressible)
/// binaries and libraries so disk savings come purely from FastCDC + Merkle dedup.
fn write_synthetic_package(root: &Path, version: u64, base_bin: &[u8], base_lib: &[u8], base_data: &[u8]) -> io::Result<()> {
    fs::create_dir_all(root.join("bin"))?;
    fs::create_dir_all(root.join("lib/modules"))?;
    fs::create_dir_all(root.join("share/static-assets"))?;
    fs::create_dir_all(root.join("include"))?;

    // 1. Large binary with a small insertion near the beginning on each version
    //    (shifts all subsequent offsets — fixed-size chunking would get ~0% dedup).
    let mut bin = Vec::with_capacity(base_bin.len() + 256);
    bin.extend_from_slice(&base_bin[..1024]);
    let patch = format!("nix-rs-pkg-build-version-{version:04}\0").into_bytes();
    bin.extend_from_slice(&patch);
    bin.extend_from_slice(&base_bin[1024..]);
    fs::write(root.join("bin/app"), &bin)?;
    fs::set_permissions(root.join("bin/app"), fs::Permissions::from_mode(0o755))?;

    // 2. Large shared library with a localized mid-file edit.
    let mut lib = base_lib.to_vec();
    let mid = lib.len() / 2;
    for (i, b) in lib[mid..mid + 64].iter_mut().enumerate() {
        *b ^= ((version as u8).wrapping_mul(31)).wrapping_add(i as u8);
    }
    fs::write(root.join("lib/libcore.so"), &lib)?;

    // 3. Unchanged subtree (deduplicated at the Merkle DirectoryNode level).
    fs::write(root.join("share/static-assets/blob.dat"), base_data)?;
    fs::write(root.join("share/static-assets/manifest.txt"), b"static asset v1\n")?;
    symlink("blob.dat", root.join("share/static-assets/current"))?;

    // 4. Small per-version metadata file.
    fs::write(
        root.join("include/version.h"),
        format!("#define PKG_VERSION {version}\n"),
    )?;

    Ok(())
}

#[test]
fn demonstrates_over_30_percent_disk_savings_across_modified_synthetic_store_trees() -> io::Result<()>
{
    let work = tempdir()?;
    let base_bin = pseudo_random(1024 * 1024, 0x0102_0304_0506_0708);
    let base_lib = pseudo_random(1024 * 1024, 0xA1A2_A3A4_A5A6_A7A8);
    let base_data = pseudo_random(768 * 1024, 0x5555_6666_7777_8888);

    // Pure FastCDC + Merkle dedup (ChunkCompression::None) with default 16K/64K/256K config.
    let cas_dir = tempdir()?;
    let store = ChunkStore::open_default(cas_dir.path())?;

    let mut roots = Vec::new();
    let mut expected_nars = Vec::new();

    for v in 1..=5u64 {
        let pkg = work.path().join(format!("pkg-v{v}"));
        write_synthetic_package(&pkg, v, &base_bin, &base_lib, &base_data)?;
        let expected_nar = encode_nar(&pkg);
        let report = store.ingest_path(&pkg)?;

        // Even after just 2 slightly modified versions, disk savings must exceed 30%.
        if v == 2 {
            let two_ver_stats = store.storage_stats()?;
            assert!(
                two_ver_stats.dedup_savings_ratio() > 0.30,
                "expected >30% disk savings across 2 slightly modified trees, got {:.2}% (disk={} vs logical={})",
                two_ver_stats.dedup_savings_ratio() * 100.0,
                two_ver_stats.total_disk_bytes,
                two_ver_stats.logical_nar_bytes,
            );
        }

        roots.push(report.root_digest);
        expected_nars.push(expected_nar);
    }

    let stats = store.storage_stats()?;
    assert_eq!(stats.root_count, 5);
    assert!(
        stats.dedup_savings_ratio() > 0.65,
        "expected >65% disk savings across 5 modified trees with pure FastCDC+Merkle, got {:.2}% (disk={} vs logical={})",
        stats.dedup_savings_ratio() * 100.0,
        stats.total_disk_bytes,
        stats.logical_nar_bytes,
    );
    assert!(
        stats.allocated_savings_ratio() > 0.30,
        "expected >30% allocated-block savings across 5 modified trees, got {:.2}% (alloc={} vs logical={})",
        stats.allocated_savings_ratio() * 100.0,
        stats.total_allocated_bytes,
        stats.logical_nar_bytes,
    );

    // Every single version must reconstruct bit-for-bit identically to its original NAR.
    for (idx, (root_digest, expected_nar)) in roots.iter().zip(expected_nars.iter()).enumerate() {
        let mut reconstructed = Vec::new();
        store.reconstruct_nar(*root_digest, &mut reconstructed)?;
        assert_eq!(
            reconstructed, *expected_nar,
            "NAR mismatch on reconstructed version {}",
            idx + 1
        );
    }

    Ok(())
}

struct CountingSource<'a> {
    inner: &'a ChunkStore,
    dir_fetches: AtomicU64,
    chunk_fetches: AtomicU64,
}

impl ChunkSource for CountingSource<'_> {
    fn fetch_root(&self, digest: Blake3Digest) -> io::Result<Vec<u8>> {
        self.inner.fetch_root(digest)
    }

    fn fetch_directory(&self, digest: Blake3Digest) -> io::Result<Vec<u8>> {
        self.dir_fetches.fetch_add(1, Ordering::Relaxed);
        self.inner.fetch_directory(digest)
    }

    fn fetch_manifest(&self, digest: Blake3Digest) -> io::Result<Vec<u8>> {
        self.inner.fetch_manifest(digest)
    }

    fn fetch_chunk(&self, digest: Blake3Digest) -> io::Result<Vec<u8>> {
        self.chunk_fetches.fetch_add(1, Ordering::Relaxed);
        self.inner.fetch_chunk(digest)
    }
}

#[test]
fn merkle_delta_sync_prunes_unchanged_subtrees_and_chunks() -> io::Result<()> {
    let work = tempdir()?;
    let base_bin = pseudo_random(1024 * 1024, 0xDEAD_BEEF);
    let base_lib = pseudo_random(1024 * 1024, 0xFACE_B00C);
    let base_data = pseudo_random(512 * 1024, 0x0BAD_F00D);

    let v1_dir = work.path().join("v1");
    let v2_dir = work.path().join("v2");
    write_synthetic_package(&v1_dir, 1, &base_bin, &base_lib, &base_data)?;
    write_synthetic_package(&v2_dir, 2, &base_bin, &base_lib, &base_data)?;

    let remote_dir = tempdir()?;
    let local_dir = tempdir()?;
    let remote = ChunkStore::open_default(remote_dir.path())?;
    let local = ChunkStore::open_default(local_dir.path())?;

    let v1 = remote.ingest_path(&v1_dir)?;
    let v2 = remote.ingest_path(&v2_dir)?;
    let v2_expected_nar = encode_nar(&v2_dir);

    // First sync transfers v1 in full.
    let first = local.sync_from(&remote, v1.root_digest)?;
    assert!(!first.already_present);
    assert!(first.chunks_transferred > 0);
    assert!(first.directories_transferred > 0);

    // Repeating v1 sync is a complete no-op.
    let repeat = local.sync_from(&remote, v1.root_digest)?;
    assert!(repeat.already_present);
    assert_eq!(repeat.bytes_transferred, 0);

    // Delta sync v2: unchanged subtrees and unchanged FastCDC chunks are skipped.
    let counting = CountingSource {
        inner: &remote,
        dir_fetches: AtomicU64::new(0),
        chunk_fetches: AtomicU64::new(0),
    };
    let delta = local.sync_from(&counting, v2.root_digest)?;
    assert!(!delta.already_present);
    assert!(
        delta.directories_skipped >= 1,
        "expected unchanged Merkle subdirectories to be pruned"
    );
    assert!(
        delta.chunks_skipped > delta.chunks_transferred,
        "expected majority of chunks to be skipped during delta sync: {delta:?}"
    );
    assert_eq!(
        counting.chunk_fetches.load(Ordering::Relaxed),
        delta.chunks_transferred
    );
    let transfer_ratio = delta.bytes_transferred as f64 / v2.root.nar_size as f64;
    assert!(
        transfer_ratio < 0.25,
        "expected delta transfer <25% of full NAR size, got {:.2}% ({} / {} bytes)",
        transfer_ratio * 100.0,
        delta.bytes_transferred,
        v2.root.nar_size
    );

    // Reconstructed v2 NAR on local store is bit-for-bit identical.
    let mut reconstructed = Vec::new();
    local.reconstruct_nar(v2.root_digest, &mut reconstructed)?;
    assert_eq!(reconstructed, v2_expected_nar);
    Ok(())
}

#[test]
fn nix_store_compatibility_bridge_ingest_register_and_materialize() -> io::Result<()> {
    let src_store = tempdir()?;
    let cas_dir = tempdir()?;
    let sp = StorePath::parse("/nix/store/00000000000000000000000000000000-cas-bridge").unwrap();
    let pkg = src_store.path().join(sp.base_name());
    fs::create_dir_all(pkg.join("bin"))?;
    fs::create_dir_all(pkg.join("dup"))?;
    let payload = pseudo_random(200 * 1024 + 17, 0x9999);
    fs::write(pkg.join("bin/prog"), &payload)?;
    fs::set_permissions(pkg.join("bin/prog"), fs::Permissions::from_mode(0o755))?;
    fs::write(pkg.join("dup/a"), &payload)?;
    fs::write(pkg.join("dup/b"), &payload)?;
    symlink("../bin/prog", pkg.join("dup/link"))?;

    let expected_nar = encode_nar(&pkg);
    let cas = ChunkStore::open_default(cas_dir.path())?;
    let report = cas.ingest_store_path(&sp, src_store.path())?;
    assert_eq!(cas.lookup_store_path(&sp)?, Some(report.root_digest));
    assert_eq!(
        cas.lookup_by_nar_sha256(&report.root.nar_sha256)?,
        Some(report.root_digest)
    );

    for policy in [
        Deduplication::None,
        Deduplication::Hardlink,
        Deduplication::Reflink,
    ] {
        let dst_store = tempdir()?;
        let materialized =
            cas.materialize_to_store(report.root_digest, &sp, dst_store.path(), policy)?;
        assert_eq!(materialized, dst_store.path().join(sp.base_name()));
        assert_eq!(encode_nar(&materialized), expected_nar);

        // Canonical permissions on regular files.
        assert_eq!(
            fs::metadata(materialized.join("bin/prog"))?.permissions().mode() & 0o777,
            0o555
        );
        assert_eq!(
            fs::metadata(materialized.join("dup/a"))?.permissions().mode() & 0o777,
            0o444
        );

        let ino_a = fs::metadata(materialized.join("dup/a"))?.ino();
        let ino_b = fs::metadata(materialized.join("dup/b"))?.ino();
        let ino_prog = fs::metadata(materialized.join("bin/prog"))?.ino();
        assert_eq!(ino_a == ino_b, policy == Deduplication::Hardlink);
        assert_ne!(ino_a, ino_prog);

        // Atomic NOREPLACE: second materialization must fail with AlreadyExists.
        let err = cas
            .materialize_to_store(report.root_digest, &sp, dst_store.path(), policy)
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::AlreadyExists);
        assert_eq!(dst_store.path().read_dir()?.count(), 1);
    }

    Ok(())
}

#[test]
fn detects_chunk_and_node_corruption_without_leaving_partial_store_paths() -> io::Result<()> {
    let work = tempdir()?;
    let tree = work.path().join("tree");
    fs::create_dir(&tree)?;
    fs::write(tree.join("data"), pseudo_random(200 * 1024, 0x1234))?;

    let cas_dir = tempdir()?;
    let cas = ChunkStore::open_default(cas_dir.path())?;
    let report = cas.ingest_path(&tree)?;

    // Flip one byte in the first chunk blob on disk.
    let mut chunk_path = None;
    for shard in fs::read_dir(cas_dir.path().join("chunks"))? {
        for entry in fs::read_dir(shard?.path())? {
            chunk_path = Some(entry?.path());
            break;
        }
        if chunk_path.is_some() {
            break;
        }
    }
    let chunk_path = chunk_path.expect("at least one chunk stored");
    let mut bytes = fs::read(&chunk_path)?;
    *bytes.last_mut().unwrap() ^= 0xFF;
    fs::write(&chunk_path, bytes)?;

    let err = cas
        .reconstruct_nar(report.root_digest, &mut io::sink())
        .unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::InvalidData);

    let dst_store = tempdir()?;
    let sp = StorePath::parse("/nix/store/11111111111111111111111111111111-corrupt").unwrap();
    let err = cas
        .materialize_to_store(report.root_digest, &sp, dst_store.path(), Deduplication::None)
        .unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    assert_eq!(dst_store.path().read_dir()?.count(), 0);
    Ok(())
}

struct TamperingChunkSource<'a> {
    inner: &'a ChunkStore,
}

impl ChunkSource for TamperingChunkSource<'_> {
    fn fetch_root(&self, digest: Blake3Digest) -> io::Result<Vec<u8>> {
        self.inner.fetch_root(digest)
    }

    fn fetch_directory(&self, digest: Blake3Digest) -> io::Result<Vec<u8>> {
        self.inner.fetch_directory(digest)
    }

    fn fetch_manifest(&self, digest: Blake3Digest) -> io::Result<Vec<u8>> {
        self.inner.fetch_manifest(digest)
    }

    fn fetch_chunk(&self, digest: Blake3Digest) -> io::Result<Vec<u8>> {
        let mut bytes = self.inner.fetch_chunk(digest)?;
        if let Some(first) = bytes.first_mut() {
            *first ^= 0x01;
        }
        Ok(bytes)
    }
}

#[test]
fn delta_sync_rejects_tampered_remote_chunks_without_publishing_root() -> io::Result<()> {
    let work = tempdir()?;
    let tree = work.path().join("pkg");
    fs::create_dir(&tree)?;
    fs::write(tree.join("payload"), pseudo_random(180 * 1024, 0x3333))?;

    let remote_dir = tempdir()?;
    let local_dir = tempdir()?;
    let remote = ChunkStore::open_default(remote_dir.path())?;
    let local = ChunkStore::open_default(local_dir.path())?;
    let report = remote.ingest_path(&tree)?;

    let tampered = TamperingChunkSource { inner: &remote };
    let err = local.sync_from(&tampered, report.root_digest).unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    assert!(!local.has_root(report.root_digest));
    assert!(local.lookup_by_nar_sha256(&report.root.nar_sha256)?.is_none());
    Ok(())
}

#[test]
#[ignore = "prints synthetic deduplication and delta transfer measurements"]
fn measure_dedup_and_delta_savings() -> io::Result<()> {
    let work = tempdir()?;
    let base_bin = pseudo_random(1024 * 1024, 0x0102_0304_0506_0708);
    let base_lib = pseudo_random(1024 * 1024, 0xA1A2_A3A4_A5A6_A7A8);
    let base_data = pseudo_random(768 * 1024, 0x5555_6666_7777_8888);

    let cas_dir = tempdir()?;
    let store = ChunkStore::open_default(cas_dir.path())?;
    let mut roots = Vec::new();
    for v in 1..=5u64 {
        let pkg = work.path().join(format!("pkg-v{v}"));
        write_synthetic_package(&pkg, v, &base_bin, &base_lib, &base_data)?;
        let report = store.ingest_path(&pkg)?;
        roots.push(report);
        if v == 2 || v == 5 {
            let stats = store.storage_stats()?;
            println!(
                "versions={v}: logical={} B, disk={} B ({:.2}% savings), alloc={} B ({:.2}% savings), chunks={}, manifests={}, dirs={}",
                stats.logical_nar_bytes,
                stats.total_disk_bytes,
                stats.dedup_savings_ratio() * 100.0,
                stats.total_allocated_bytes,
                stats.allocated_savings_ratio() * 100.0,
                stats.chunk_count,
                stats.manifest_count,
                stats.directory_count,
            );
        }
    }

    let local_dir = tempdir()?;
    let local = ChunkStore::open_default(local_dir.path())?;
    let first = local.sync_from(&store, roots[0].root_digest)?;
    let delta = local.sync_from(&store, roots[1].root_digest)?;
    println!(
        "sync v1: transferred={} B (chunks={}, dirs={})",
        first.bytes_transferred, first.chunks_transferred, first.directories_transferred
    );
    println!(
        "delta v1->v2: transferred={} B / {} B NAR ({:.2}% bandwidth saved), chunks_transferred={}, chunks_skipped={}, dirs_transferred={}, dirs_skipped={}",
        delta.bytes_transferred,
        roots[1].root.nar_size,
        (1.0 - delta.bytes_transferred as f64 / roots[1].root.nar_size as f64) * 100.0,
        delta.chunks_transferred,
        delta.chunks_skipped,
        delta.directories_transferred,
        delta.directories_skipped,
    );
    Ok(())
}

#[test]
fn concurrent_ingests_deduplicate_safely_with_zero_temp_leaks() -> io::Result<()> {
    let work = tempdir()?;
    let base = pseudo_random(256 * 1024, 0x7777);
    let mut trees = Vec::new();
    for i in 0..4u64 {
        let dir = work.path().join(format!("t{i}"));
        fs::create_dir(&dir)?;
        fs::write(dir.join("shared"), &base)?;
        fs::write(dir.join("id"), format!("tree-{i}"))?;
        trees.push(dir);
    }

    let cas_dir = tempdir()?;
    let cas = ChunkStore::open_default(cas_dir.path())?;

    let results: Vec<Blake3Digest> = std::thread::scope(|s| {
        let mut handles = Vec::new();
        for tid in 0..8usize {
            let cas = cas.clone();
            let dir = trees[tid % trees.len()].clone();
            handles.push(s.spawn(move || cas.ingest_path(&dir).unwrap().root_digest));
        }
        handles.into_iter().map(|h| h.join().unwrap()).collect()
    });

    for i in 0..4 {
        assert_eq!(results[i], results[i + 4]);
    }
    assert_eq!(cas_dir.path().join("tmp").read_dir()?.count(), 0);
    for (dir, digest) in trees.iter().zip(results.iter().take(4)) {
        let mut reconstructed = Vec::new();
        cas.reconstruct_nar(*digest, &mut reconstructed)?;
        assert_eq!(reconstructed, encode_nar(dir));
    }
    Ok(())
}

use nix_rs_core::{nar, Hash, StorePath};
use nix_rs_store::{unpack_nar, Deduplication, NarInfo, StoreHash};
use std::ffi::OsStr;
use std::fs;
use std::io::{self, Read, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{symlink, MetadataExt, PermissionsExt};
use std::path::Path;
use tempfile::tempdir;

#[path = "unpack/benchmark.rs"]
mod benchmark;

struct Reader<F>(F);
impl<F: FnMut(&mut [u8]) -> io::Result<usize>> Read for Reader<F> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        (self.0)(buf)
    }
}

fn archive(path: &Path) -> Vec<u8> {
    let mut bytes = vec![];
    nar::encode(path, &mut bytes).unwrap();
    bytes
}

fn hash(bytes: &[u8]) -> StoreHash {
    StoreHash::new("sha256", Hash::sha256(bytes).as_bytes().to_vec()).unwrap()
}

fn info(nar: &[u8], compression: &str) -> NarInfo {
    NarInfo {
        path: StorePath::parse("/nix/store/00000000000000000000000000000000-test").unwrap(),
        nar_hash: hash(nar),
        nar_size: nar.len() as u64,
        references: Default::default(),
        url: String::new(),
        compression: compression.into(),
        file_hash: None,
        file_size: None,
        deriver: None,
        ca: None,
        signature: String::new(),
    }
}

fn compress(bytes: &[u8], compression: &str) -> Vec<u8> {
    match compression {
        "xz" => {
            let mut writer = liblzma::write::XzEncoder::new(vec![], 1);
            writer.write_all(bytes).unwrap();
            writer.finish().unwrap()
        }
        "zstd" => {
            let mut writer = zstd::Encoder::new(vec![], 1).unwrap();
            writer.include_checksum(true).unwrap();
            writer.write_all(bytes).unwrap();
            writer.finish().unwrap()
        }
        _ => unreachable!(),
    }
}

#[test]
fn round_trip_fragmented_streams_and_deduplicate_by_contents_and_mode() -> io::Result<()> {
    let source = tempdir()?;
    let dir = source.path();
    fs::create_dir(dir.join("sub"))?;
    fs::create_dir(dir.join("sub/empty"))?;
    let name = OsStr::from_bytes(b"sub/\xff");
    symlink(OsStr::from_bytes(b"../\xfe"), dir.join(name))?;
    for file in ["small", "sub/small", "exec"] {
        fs::write(dir.join(file), b"abc")?;
    }
    fs::set_permissions(dir.join("exec"), fs::Permissions::from_mode(0o755))?;
    let mut bytes = vec![3; (1 << 20) + 7];
    fs::write(dir.join("large"), &bytes)?;
    fs::write(dir.join("sub/large"), &bytes)?;
    *bytes.last_mut().unwrap() = 4;
    fs::write(dir.join("distinct"), &bytes)?;
    let nar = archive(dir);

    for codec in ["zstd", "xz"] {
        let input = compress(&nar, codec);
        let mut meta = info(&nar, codec);
        meta.file_hash = Some(hash(&input));
        meta.file_size = Some(input.len() as u64);
        for policy in [
            Deduplication::Hardlink,
            Deduplication::Reflink,
            Deduplication::None,
        ] {
            let store = tempdir()?;
            let mut stream = input.as_slice();
            let short = Reader(|buf: &mut [u8]| {
                let n = buf.len().min(7);
                stream.read(&mut buf[..n])
            });
            let path = unpack_nar(short, &meta, store.path(), policy)?;
            assert_eq!(path, store.path().join(meta.path.base_name()));
            assert_eq!(archive(&path), nar);
            let inode = |name| fs::metadata(path.join(name)).unwrap().ino();
            for (a, b) in [("small", "sub/small"), ("large", "sub/large")] {
                assert_eq!(inode(a) == inode(b), policy == Deduplication::Hardlink);
            }
            assert_ne!(inode("small"), inode("exec"));
            assert_ne!(inode("large"), inode("distinct"));
            assert_eq!(store.path().read_dir()?.count(), 1);
        }
    }
    Ok(())
}

#[test]
fn roots_and_atomic_no_clobber() -> io::Result<()> {
    let source = tempdir()?;
    fs::write(source.path().join("file"), b"abc")?;
    symlink("/no/such/path", source.path().join("link"))?;
    fs::create_dir(source.path().join("empty"))?;
    for name in ["file", "link", "empty"] {
        let nar = archive(&source.path().join(name));
        let meta = info(&nar, "none");
        if name == "file" {
            // nix nar pack FILE | sha256sum
            assert_eq!(
                meta.nar_hash.to_hex(),
                "11a71b4754d812f4aea20161c533bdaa112ac5c853013e65d3aa9640b5735230"
            );
        }
        let store = tempdir()?;
        let unpack = || unpack_nar(&nar[..], &meta, store.path(), Deduplication::None);
        let root = unpack()?;
        let original = root.symlink_metadata()?.ino();
        assert_eq!(unpack().unwrap_err().kind(), io::ErrorKind::AlreadyExists);
        assert_eq!(root.symlink_metadata()?.ino(), original);
        assert_eq!(archive(&root), nar);
        assert_eq!(store.path().read_dir()?.count(), 1);
    }
    Ok(())
}

fn reject(input: &[u8], meta: &NarInfo) {
    let store = tempdir().unwrap();
    unpack_nar(input, meta, store.path(), Deduplication::Hardlink).unwrap_err();
    assert_eq!(store.path().read_dir().unwrap().count(), 0);
}

#[test]
fn corrupt_or_truncated_frames_and_bad_metadata_leave_nothing() {
    let source = tempdir().unwrap();
    fs::write(source.path().join("file"), vec![1; 600_000]).unwrap();
    let nar = archive(source.path());
    for codec in ["xz", "zstd"] {
        let compressed = compress(&nar, codec);
        let mut meta = info(&nar, codec);
        reject(&compressed[..compressed.len() - 1], &meta);
        let mut damaged = compressed.clone();
        *damaged.last_mut().unwrap() ^= 1;
        reject(&damaged, &meta);
        reject(&[&compressed[..], b"bad trailer"].concat(), &meta);
        meta.nar_size += 1;
        reject(&compressed, &meta);
        meta.nar_size -= 2;
        reject(&compressed, &meta);
        meta.nar_size += 1;
        meta.nar_hash = hash(b"wrong");
        reject(&compressed, &meta);
        meta.nar_hash = hash(&nar);
        meta.file_size = Some(compressed.len() as u64 + 1);
        reject(&compressed, &meta);
        meta.file_size = None;
        meta.file_hash = Some(hash(b"wrong"));
        reject(&compressed, &meta);
    }
    reject(&nar, &info(&nar, "unknown"));
}

#[test]
fn reject_invalid_nar_even_with_matching_hash_and_handle_worker_failure() {
    let source = tempdir().unwrap();
    fs::write(source.path().join("xx"), vec![7; 2 << 20]).unwrap();
    let mut nar = archive(source.path());
    let pos = nar.windows(2).position(|v| v == b"xx").unwrap();
    nar[pos..pos + 2].copy_from_slice(b"..");
    reject(&nar, &info(&nar, "none"));
    nar[pos..pos + 2].copy_from_slice(b"xx");
    // A valid NAR name longer than the filesystem's component limit.
    nar[pos - 8..pos].copy_from_slice(&512u64.to_le_bytes());
    nar.splice(pos..pos + 8, [b'x'; 512]);
    reject(&nar, &info(&nar, "none"));
}

#[test]
fn large_files_reach_staging_before_input_eof() -> io::Result<()> {
    let source = tempdir()?;
    fs::write(source.path().join("file"), vec![19; 4 << 20])?;
    let nar = archive(&source.path().join("file"));
    let meta = info(&nar, "none");
    let store = tempdir()?;
    let mut input = nar.as_slice();
    let reader = Reader(|buf: &mut [u8]| {
        if input.is_empty() {
            assert!(!store.path().join(meta.path.base_name()).exists());
            let stage = store.path().read_dir()?.next().unwrap()?.path();
            assert!(stage.join("root").metadata()?.len() > 0);
        }
        input.read(buf)
    });
    let path = unpack_nar(reader, &meta, store.path(), Deduplication::None)?;
    assert_eq!(archive(&path), nar);
    Ok(())
}

#[test]
fn concurrent_publishers_cannot_replace_the_winner() -> io::Result<()> {
    let source = tempdir()?;
    fs::write(source.path().join("a"), b"one")?;
    fs::write(source.path().join("b"), b"two")?;
    let store = tempdir()?;
    let run = |name| {
        let nar = archive(&source.path().join(name));
        let meta = info(&nar, "none");
        unpack_nar(&nar[..], &meta, store.path(), Deduplication::None)
    };
    let (a, b) = std::thread::scope(|s| {
        let a = s.spawn(|| run("a"));
        let b = run("b");
        (a.join().unwrap(), b)
    });
    let (path, expected, error) = match (a, b) {
        (Ok(path), Err(error)) => (path, b"one", error),
        (Err(error), Ok(path)) => (path, b"two", error),
        _ => panic!("expected exactly one successful publication"),
    };
    assert_eq!(error.kind(), io::ErrorKind::AlreadyExists);
    assert_eq!(fs::read(path)?, expected);
    assert_eq!(store.path().read_dir()?.count(), 1);
    Ok(())
}

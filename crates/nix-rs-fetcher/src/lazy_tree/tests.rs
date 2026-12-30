use super::*;
use nix_rs_core::nar;
use std::ffi::OsStr;
use std::fs;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::symlink;
use std::os::unix::net::UnixListener;

struct Fixture(PathBuf);

impl Fixture {
    fn new(name: &str) -> io::Result<Self> {
        let path = std::env::temp_dir().join(format!("lazy-{name}-{}", std::process::id()));
        fs::create_dir(&path)?;
        let fixture = Self(path);
        fs::create_dir(fixture.0.join("src"))?;
        fs::create_dir(fixture.0.join("cache"))?;
        Ok(fixture)
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

// Observe actual directory and child opens/reads, even on noatime mounts
// and as root. The socket below also catches recursive NARs on other Unix OSes.
#[cfg(target_os = "linux")]
fn watch(dir: &Path) -> io::Result<fs::File> {
    use rustix::fs::inotify::{self, CreateFlags, WatchFlags};

    let fd = inotify::init(CreateFlags::NONBLOCK | CreateFlags::CLOEXEC)?;
    inotify::add_watch(&fd, dir, WatchFlags::OPEN | WatchFlags::ACCESS)?;
    Ok(fs::File::from(fd))
}

#[test]
fn untouched_sibling_is_never_opened_or_hashed() -> io::Result<()> {
    let fixture = Fixture::new("sibling")?;
    let root = fixture.0.join("src");
    let cache = fixture.0.join("cache");
    let big = root.join("vendor");
    fs::create_dir(&big)?;
    fs::File::create(big.join("large"))?.set_len(1 << 30)?;
    let _trap = UnixListener::bind(big.join("0-socket"))?;
    fs::create_dir(root.join("selected"))?;
    fs::write(root.join("selected/file"), "hello\n")?;

    #[cfg(target_os = "linux")]
    let mut events = watch(&big)?;
    let tree = LazyTree::new(&root)?;
    let selected = tree.subpath("./selected")?;
    let file = selected.subpath("file")?;
    assert!(tree.accesses().is_empty());
    assert_eq!(tree.read_dir(".")?, ["selected", "vendor"]);
    assert!(selected.path_exists("file")?);
    assert!(!selected.path_exists("missing")?);
    assert_eq!(file.read_file("")?, b"hello\n");
    assert_eq!(tree.clone().read_file("selected//./file")?, b"hello\n");
    assert!(fs::read_dir(&cache)?.next().is_none());

    // Nix 2.35.6: nix hash path selected and nix store add --name selected selected
    let hash = selected.nar_hash()?;
    assert_eq!(
        hash.to_sri(),
        "sha256-m/i4zIJHKRtapNnPwNUoFromRkwfucNCdbqZ1oxSjWo="
    );
    assert!(fs::read_dir(&cache)?.next().is_none());
    let path = selected.ingest(&cache, "selected")?;
    assert_eq!(
        path.as_str(),
        "/nix/store/isznjs4ikpd47ci1c9j1n55b0yhw80jl-selected"
    );
    let mut expected = Vec::new();
    nar::encode(&root.join("selected"), &mut expected)?;
    assert_eq!(
        fs::read(cache.join(format!("nar/{}.nar", hash.to_base32())))?,
        expected
    );
    assert_eq!(fs::read_dir(cache.join("nar"))?.count(), 1);
    assert_eq!(
        file.accesses(),
        BTreeSet::from([
            Access::ReadDir(PathBuf::new()),
            Access::PathExists("selected/file".into()),
            Access::PathExists("selected/missing".into()),
            Access::ReadFile("selected/file".into()),
            Access::NarHash("selected".into()),
            Access::Ingest("selected".into()),
        ])
    );
    #[cfg(target_os = "linux")]
    {
        use std::io::Read;
        assert_eq!(
            events.read(&mut [0; 4096]).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        // Positive control: listing the sibling must trip the watch.
        fs::read_dir(&big)?.collect::<io::Result<Vec<_>>>()?;
        assert!(events.read(&mut [0; 4096])? > 0);
    }
    Ok(())
}

#[test]
fn file_ingestion_reuses_content_across_names_and_slices() -> io::Result<()> {
    let fixture = Fixture::new("file")?;
    let root = fixture.0.join("src");
    let cache = fixture.0.join("cache");
    fs::write(root.join("file"), "hello\n")?;
    let _trap = UnixListener::bind(root.join("socket"))?;
    let tree = LazyTree::new(&root)?;
    let file = tree.subpath("file")?;
    let path = file.ingest(&cache, "hello")?;
    assert_eq!(
        path.as_str(),
        "/nix/store/gwina1sjk7g95wq6fxc6b7s1hza53h74-hello"
    );
    let hash = "04zwf782yjwnh3q6hz5izfd6jyip8kgw6g6yj43fiqhbyhdd0dqw";
    assert_eq!(
        fs::read_to_string(cache.join("nix-cache-info"))?,
        "StoreDir: /nix/store\n"
    );
    let info = cache.join(format!("{}.narinfo", path.hash_part()));
    assert_eq!(
        fs::read_to_string(info)?,
        format!(
            "StorePath: {path}\nURL: nar/{hash}.nar\nCompression: none\n\
             FileHash: sha256:{hash}\nFileSize: 120\nNarHash: sha256:{hash}\n\
             NarSize: 120\nReferences: \nCA: fixed:r:sha256:{hash}\n"
        )
    );

    #[cfg(target_os = "linux")]
    let mut events = watch(&root)?;
    assert_eq!(tree.subpath("./file")?.nar_hash()?.to_base32(), hash);
    assert_eq!(file.ingest(&cache, "hello")?, path);
    assert_ne!(file.ingest(&cache, "renamed")?, path);
    assert_eq!(fs::read_dir(cache.join("nar"))?.count(), 1);
    #[cfg(target_os = "linux")]
    {
        use std::io::Read;
        assert_eq!(
            events.read(&mut [0; 4096]).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
    }

    fs::write(root.join("file"), "changed")?;
    let fresh = LazyTree::new(&root)?.subpath("file")?;
    assert_ne!(fresh.ingest(&cache, "hello")?, path);
    Ok(())
}

#[test]
fn slices_preserve_raw_names_and_never_follow_links() -> io::Result<()> {
    let fixture = Fixture::new("paths")?;
    let root = fixture.0.join("src");
    let odd = OsStr::from_bytes(b"\xff");
    fs::write(root.join(odd), [0, 255])?;
    fs::write(fixture.0.join("secret"), "outside")?;
    symlink("..", root.join("link"))?;
    symlink("missing", root.join("broken"))?;
    let tree = LazyTree::new(&root)?;
    assert_eq!(
        tree.read_dir("")?,
        [OsStr::new("broken"), OsStr::new("link"), odd]
    );
    assert_eq!(tree.read_file(odd)?, [0, 255]);
    assert!(tree.path_exists("broken")?);
    assert!(!tree.path_exists("link/secret")?);
    assert!(tree.read_dir("link").is_err());
    assert!(tree.read_file("link/secret").is_err());
    assert!(tree.read_file("link").is_err());
    let link = tree.subpath("link")?;
    assert!(link.subpath("secret")?.nar_hash().is_err());
    let mut bytes = vec![];
    nar::encode(&root.join("link"), &mut bytes)?;
    assert_eq!(link.nar_hash()?, Hash::sha256(&bytes));
    for invalid in ["/etc", "../secret", "link/../secret", "a\0b"] {
        assert_eq!(
            tree.path_exists(invalid).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
        assert!(link.subpath(invalid).is_err());
    }
    Ok(())
}

#[test]
fn failed_ingestion_never_publishes_partial_objects() -> io::Result<()> {
    let fixture = Fixture::new("failure")?;
    let root = fixture.0.join("src");
    let cache = fixture.0.join("cache");
    fs::write(root.join("a"), "contents")?;
    let _trap = UnixListener::bind(root.join("bad"))?;
    let tree = LazyTree::new(&root)?;
    assert!(tree.ingest(&root, "source").is_err());
    assert!(tree.ingest(&cache, "../invalid").is_err());
    assert!(fs::read_dir(&cache)?.next().is_none());
    assert!(tree.ingest(&cache, "source").is_err());
    assert!(fs::read_dir(cache.join("nar"))?.next().is_none());
    assert_eq!(fs::read_dir(&cache)?.count(), 2);
    assert!(tree.source.archives.lock().unwrap().is_empty());
    Ok(())
}

#[test]
fn concurrent_ingestion_publishes_one_complete_object() -> io::Result<()> {
    let fixture = Fixture::new("parallel")?;
    let root = fixture.0.join("src");
    let cache = fixture.0.join("cache");
    fs::write(root.join("file"), [1; 32768])?;
    let tree = LazyTree::new(&root)?;
    #[cfg(target_os = "linux")]
    let mut events = watch(&root.join("file"))?;
    let paths = std::thread::scope(|scope| {
        let writers: Vec<_> = (0..4)
            .map(|_| scope.spawn(|| tree.ingest(&cache, "source")))
            .collect();
        writers
            .into_iter()
            .map(|w| w.join().unwrap())
            .collect::<io::Result<Vec<_>>>()
    })?;
    #[cfg(target_os = "linux")]
    {
        use std::io::Read;
        let mut buf = [0u8; 4096];
        let mut opens = 0;
        loop {
            match events.read(&mut buf) {
                Ok(0) => break,
                Ok(read) => {
                    let mut offset = 0;
                    while offset + 16 <= read {
                        let mask = u32::from_ne_bytes(
                            buf[offset + 4..offset + 8].try_into().unwrap(),
                        );
                        if mask & 0x20 != 0 {
                            opens += 1;
                        }
                        offset += 16;
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(e) => return Err(e),
            }
        }
        assert_eq!(opens, 1, "singleflight should encode the source only once");
    }
    assert!(paths.iter().all(|path| path == &paths[0]));
    assert_eq!(fs::read_dir(&cache)?.count(), 3);
    assert_eq!(fs::read_dir(cache.join("nar"))?.count(), 1);
    let nar = cache.join(format!("nar/{}.nar", tree.nar_hash()?.to_base32()));
    assert_eq!(Hash::sha256(&fs::read(&nar)?), tree.nar_hash()?);
    fs::write(&nar, "truncated")?;
    assert_eq!(
        tree.ingest(&cache, "source").unwrap_err().kind(),
        io::ErrorKind::InvalidData
    );
    Ok(())
}

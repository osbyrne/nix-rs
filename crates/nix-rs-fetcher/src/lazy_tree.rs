//! On-demand access to a stable, literal source tree.

mod cache;

use rustc_hash::FxHashMap;
use cache::Archive;
use nix_rs_core::{nar, Hash, StorePath};
use rustix::fd::{AsFd, BorrowedFd, OwnedFd};
use rustix::fs::{fstat, open, openat, statat, AtFlags, FileType, Mode, OFlags};
use std::collections::BTreeSet;
use std::ffi::{OsStr, OsString};
use std::fs::File;
use std::io::{self, Read, Write};
use std::os::unix::ffi::OsStrExt;
use std::path::{Component, Path, PathBuf};
use std::sync::{Arc, Mutex};

/// An evaluation request, relative to the original root. The empty path is
/// the root. A directory listing depends on its names, a NAR on all its contents.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum Access {
    ReadFile(PathBuf),
    ReadDir(PathBuf),
    PathExists(PathBuf),
    NarHash(PathBuf),
    Ingest(PathBuf),
}

struct Source {
    root: PathBuf,
    root_fd: OwnedFd,
    accesses: Mutex<BTreeSet<Access>>,
    archives: Mutex<FxHashMap<PathBuf, Archive>>,
    flights: Mutex<FxHashMap<PathBuf, Arc<Mutex<()>>>>,
}

/// A view of one file or subtree, with shared tracking across clones and slices.
///
/// Use one tree per stable evaluation input. Reopen after changes. Like
/// [`crate::SourceFilter::Path`], this includes hidden and untracked entries.
/// Symlinks are leaf nodes and are never followed below the trusted root.
///
/// ```no_run
/// # fn example() -> std::io::Result<()> {
/// use nix_rs_fetcher::LazyTree;
/// let repo = LazyTree::new("checkout")?;
/// let package = repo.subpath("packages/editor")?;
/// let expression = package.read_file("default.nix")?;
/// // Only when evaluation needs a store path for this input:
/// let path = package.subpath("src")?.ingest("cache", "editor-src")?;
/// # Ok(())
/// # }
/// ```
#[derive(Clone)]
pub struct LazyTree {
    source: Arc<Source>,
    relative: PathBuf,
}

enum Located {
    Root,
    Child {
        // `None` means the pinned source root itself, avoiding an open of the
        // root directory when the target is a direct child.
        parent: Option<OwnedFd>,
        name: OsString,
    },
}

impl LazyTree {
    /// Resolve the source directory without listing it.
    pub fn new(root: impl AsRef<Path>) -> io::Result<Self> {
        let root = root.as_ref().canonicalize()?;
        let root_fd = open(
            &root,
            OFlags::RDONLY | OFlags::CLOEXEC | OFlags::DIRECTORY | OFlags::NOFOLLOW,
            Mode::empty(),
        )?;
        if !matches!(
            FileType::from_raw_mode(fstat(&root_fd)?.st_mode),
            FileType::Directory
        ) {
            return Err(io::ErrorKind::NotADirectory.into());
        }
        Ok(Self {
            source: Arc::new(Source {
                root,
                root_fd,
                accesses: Mutex::default(),
                archives: Mutex::default(),
                flights: Mutex::default(),
            }),
            relative: PathBuf::new(),
        })
    }

    /// Slice without accessing the filesystem. Only relative paths without
    /// parent components are accepted, including for slices of slices.
    pub fn subpath(&self, path: impl AsRef<Path>) -> io::Result<Self> {
        let mut view = self.clone();
        for part in path.as_ref().components() {
            match part {
                Component::CurDir => {}
                Component::Normal(name) if !name.as_encoded_bytes().contains(&0) => {
                    view.relative.push(name);
                }
                _ => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "invalid source path",
                    ))
                }
            }
        }
        Ok(view)
    }

    /// Snapshot of all distinct requests, including misses and failed I/O.
    pub fn accesses(&self) -> BTreeSet<Access> {
        self.source
            .accesses
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    fn record(&self, operation: fn(PathBuf) -> Access) -> io::Result<()> {
        let mut accesses = self
            .source
            .accesses
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let access = operation(self.relative.clone());
        if accesses.len() >= crate::limits::WALK_ENTRIES && !accesses.contains(&access) {
            return Err(io::Error::other("lazy tree access limit exceeded"));
        }
        accesses.insert(access);
        Ok(())
    }

    // Resolve the parent directory once from the pinned root descriptor. The
    // final component is opened separately with O_NOFOLLOW, so neither
    // intermediate symlinks nor a swap race can escape the source root.
    fn resolve_node(&self) -> io::Result<Located> {
        let Some(name) = self.relative.file_name() else {
            return Ok(Located::Root);
        };
        let parent_rel = self.relative.parent().unwrap_or_else(|| Path::new(""));
        let parent = if parent_rel.as_os_str().is_empty() {
            None
        } else {
            Some(open_dir_beneath(self.source.root_fd.as_fd(), parent_rel)?)
        };
        Ok(Located::Child {
            parent,
            name: name.to_os_string(),
        })
    }

    fn parent_fd<'a>(&'a self, parent: &'a Option<OwnedFd>) -> BorrowedFd<'a> {
        parent
            .as_ref()
            .map_or(self.source.root_fd.as_fd(), |fd| fd.as_fd())
    }

    fn stat_target(&self) -> io::Result<FileType> {
        match self.resolve_node()? {
            Located::Root => {
                let st = fstat(&self.source.root_fd)?;
                Ok(FileType::from_raw_mode(st.st_mode))
            }
            Located::Child { parent, name } => {
                let st = statat(self.parent_fd(&parent), &name, AtFlags::SYMLINK_NOFOLLOW)?;
                Ok(FileType::from_raw_mode(st.st_mode))
            }
        }
    }

    /// Read a regular file as bytes. Special files and symlinks are rejected.
    pub fn read_file(&self, path: impl AsRef<Path>) -> io::Result<Vec<u8>> {
        let view = self.subpath(path)?;
        view.record(Access::ReadFile)?;
        let Located::Child { parent, name } = view.resolve_node()? else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "expected a regular file",
            ));
        };
        let parent_fd = view.parent_fd(&parent);
        let st = statat(parent_fd, &name, AtFlags::SYMLINK_NOFOLLOW)?;
        if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "expected a regular file",
            ));
        }
        let flags = OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::NONBLOCK;
        let fd = openat(parent_fd, &name, flags, Mode::empty()).map_err(|err| match err {
            rustix::io::Errno::LOOP
            | rustix::io::Errno::NXIO
            | rustix::io::Errno::OPNOTSUPP => {
                io::Error::new(io::ErrorKind::InvalidInput, "expected a regular file")
            }
            other => io::Error::from(other),
        })?;
        let st = fstat(&fd)?;
        if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "expected a regular file",
            ));
        }
        let mut file = File::from(fd).take(crate::limits::FILE_BYTES + 1);
        let mut bytes = Vec::new();
        file.read_to_end(&mut bytes)?;
        if bytes.len() as u64 > crate::limits::FILE_BYTES {
            return Err(io::Error::other("lazy tree file size limit exceeded"));
        }
        Ok(bytes)
    }

    /// List direct child names in raw Unix byte order.
    pub fn read_dir(&self, path: impl AsRef<Path>) -> io::Result<Vec<OsString>> {
        let view = self.subpath(path)?;
        view.record(Access::ReadDir)?;
        let fd = match view.resolve_node()? {
            Located::Root => rustix::io::dup(self.source.root_fd.as_fd())?,
            Located::Child { parent, name } => openat(
                view.parent_fd(&parent),
                &name,
                OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::DIRECTORY,
                Mode::empty(),
            )
            .map_err(|err| match err {
                rustix::io::Errno::LOOP | rustix::io::Errno::NOTDIR => {
                    io::Error::from(io::ErrorKind::NotADirectory)
                }
                other => io::Error::from(other),
            })?,
        };
        let dir = rustix::fs::Dir::read_from(&fd)?;
        let mut names = Vec::new();
        for entry in dir {
            let entry = entry?;
            let raw = entry.file_name().to_bytes();
            if raw == b"." || raw == b".." {
                continue;
            }
            if names.len() >= crate::limits::WALK_ENTRIES {
                return Err(io::Error::other("lazy tree directory limit exceeded"));
            }
            names.push(OsStr::from_bytes(raw).to_os_string());
        }
        names.sort_unstable();
        Ok(names)
    }

    /// Test for a node, including a dangling symlink. Propagate I/O errors.
    pub fn path_exists(&self, path: impl AsRef<Path>) -> io::Result<bool> {
        use io::ErrorKind::{NotADirectory, NotFound};
        let view = self.subpath(path)?;
        view.record(Access::PathExists)?;
        match view.stat_target() {
            Ok(_) => Ok(true),
            Err(e) if matches!(e.kind(), NotFound | NotADirectory) => Ok(false),
            Err(e) => Err(e),
        }
    }

    // Never hold the shared lock during filesystem I/O.
    fn cached_archive(&self) -> Option<Archive> {
        let archives = self
            .source
            .archives
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        archives.get(&self.relative).copied()
    }

    fn remember(&self, archive: Archive) {
        let mut archives = self
            .source
            .archives
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if archives.len() >= crate::limits::CACHE_ENTRIES {
            archives.clear();
        }
        archives.insert(self.relative.clone(), archive);
    }

    fn flight(&self) -> io::Result<Arc<Mutex<()>>> {
        let mut flights = self
            .source
            .flights
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if flights.len() >= crate::limits::CACHE_ENTRIES && !flights.contains_key(&self.relative) {
            flights.retain(|_, flight| Arc::strong_count(flight) > 1);
            if flights.len() >= crate::limits::CACHE_ENTRIES {
                return Err(io::Error::other("too many concurrent archive requests"));
            }
        }
        Ok(flights
            .entry(self.relative.clone())
            .or_insert_with(|| Arc::new(Mutex::new(())))
            .clone())
    }

    fn encode_node(&self, out: &mut dyn Write) -> io::Result<()> {
        match self.resolve_node()? {
            Located::Root => {
                nar::encode_at(self.source.root_fd.as_fd(), OsStr::new("."), out)
            }
            Located::Child { parent, name } => {
                nar::encode_at(self.parent_fd(&parent), &name, out)
            }
        }
    }

    /// SHA-256 of the canonical NAR rooted at this slice. No store writes.
    pub fn nar_hash(&self) -> io::Result<Hash> {
        self.record(Access::NarHash)?;
        self.stat_target()?;
        if let Some(archive) = self.cached_archive() {
            return Ok(archive.hash);
        }
        let flight = self.flight()?;
        let _guard = flight.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(archive) = self.cached_archive() {
            return Ok(archive.hash);
        }
        let mut encode = |out: &mut dyn Write| self.encode_node(out);
        let archive = Archive::stream(&mut encode, &mut io::sink())?;
        self.remember(archive);
        Ok(archive.hash)
    }

    /// Add just this slice to a local Nix binary cache (a `file://` store).
    /// Supply an existing, trusted, dedicated cache directory disjoint from the source.
    /// The returned path is logical and is not registered with the host daemon.
    pub fn ingest(&self, cache_dir: impl AsRef<Path>, name: &str) -> io::Result<StorePath> {
        self.record(Access::Ingest)?;
        self.stat_target()?;
        let cache_dir = cache_dir.as_ref().canonicalize()?;
        if cache_dir.starts_with(&self.source.root) || self.source.root.starts_with(&cache_dir) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "overlapping source and cache directories",
            ));
        }
        let flight = self.flight()?;
        let _guard = flight.lock().unwrap_or_else(|e| e.into_inner());
        let (store_path, archive) = cache::ingest(
            &cache_dir,
            name,
            self.cached_archive(),
            |out| self.encode_node(out),
        )?;
        self.remember(archive);
        Ok(store_path)
    }
}

// Open a directory below `root` without following any symlink. On Linux,
// openat2 confines the whole path in one syscall; elsewhere, open each
// component with O_NOFOLLOW from the pinned descriptor.
#[cfg(any(target_os = "linux", target_os = "android"))]
fn open_dir_beneath(root: BorrowedFd<'_>, path: &Path) -> io::Result<OwnedFd> {
    use rustix::fs::{openat2, ResolveFlags};
    let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC;
    let path = if path.as_os_str().is_empty() {
        Path::new(".")
    } else {
        path
    };
    match openat2(
        root,
        path,
        flags,
        Mode::empty(),
        ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS,
    ) {
        Ok(fd) => Ok(fd),
        Err(rustix::io::Errno::LOOP) => Err(io::Error::from(io::ErrorKind::NotADirectory)),
        Err(rustix::io::Errno::NOSYS) => open_dir_stepwise(root, path),
        Err(err) => Err(err.into()),
    }
}

#[cfg(not(any(target_os = "linux", target_os = "android")))]
fn open_dir_beneath(root: BorrowedFd<'_>, path: &Path) -> io::Result<OwnedFd> {
    open_dir_stepwise(root, path)
}

fn open_dir_stepwise(root: BorrowedFd<'_>, path: &Path) -> io::Result<OwnedFd> {
    let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC | OFlags::NOFOLLOW;
    let mut current = rustix::io::dup(root)?;
    if path.as_os_str().is_empty() || path == Path::new(".") {
        return Ok(current);
    }
    for component in path.components() {
        let Component::Normal(name) = component else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid source path",
            ));
        };
        let name = std::ffi::CString::new(name.as_bytes())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid source name"))?;
        current = openat(&current, &name, flags, Mode::empty()).map_err(|err| match err {
            rustix::io::Errno::LOOP | rustix::io::Errno::NOTDIR => {
                io::Error::from(io::ErrorKind::NotADirectory)
            }
            other => io::Error::from(other),
        })?;
    }
    Ok(current)
}

#[cfg(test)]
mod tests;

//! On-demand access to a stable, literal source tree.

mod cache;

use cache::Archive;
use nix_rs_core::{Hash, StorePath};
use std::collections::{BTreeSet, HashMap};
use std::ffi::OsString;
use std::fs::{self, FileType};
use std::io;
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
    accesses: Mutex<BTreeSet<Access>>,
    archives: Mutex<HashMap<PathBuf, Archive>>,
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

impl LazyTree {
    /// Resolve the source directory without listing it.
    pub fn new(root: impl AsRef<Path>) -> io::Result<Self> {
        let root = root.as_ref().canonicalize()?;
        if !root.metadata()?.is_dir() {
            return Err(io::ErrorKind::NotADirectory.into());
        }
        Ok(Self {
            source: Arc::new(Source {
                root,
                accesses: Mutex::default(),
                archives: Mutex::default(),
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
        self.source.accesses.lock().unwrap().clone()
    }

    // lstat each prefix so even a slice constructed through a symlink cannot
    // cause a lookup outside the source. Never enumerate the parents.
    fn lookup(&self, operation: fn(PathBuf) -> Access) -> io::Result<(PathBuf, FileType)> {
        self.source
            .accesses
            .lock()
            .unwrap()
            .insert(operation(self.relative.clone()));
        let mut path = self.source.root.clone();
        let mut ty = path.symlink_metadata()?.file_type();
        for component in &self.relative {
            if !ty.is_dir() {
                return Err(io::ErrorKind::NotADirectory.into());
            }
            path.push(component);
            ty = path.symlink_metadata()?.file_type();
        }
        Ok((path, ty))
    }

    /// Read a regular file as bytes. Special files and symlinks are rejected.
    pub fn read_file(&self, path: impl AsRef<Path>) -> io::Result<Vec<u8>> {
        let (path, ty) = self.subpath(path)?.lookup(Access::ReadFile)?;
        if !ty.is_file() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "expected a regular file",
            ));
        }
        fs::read(path)
    }

    /// List direct child names in raw Unix byte order.
    pub fn read_dir(&self, path: impl AsRef<Path>) -> io::Result<Vec<OsString>> {
        let (path, ty) = self.subpath(path)?.lookup(Access::ReadDir)?;
        if !ty.is_dir() {
            return Err(io::ErrorKind::NotADirectory.into());
        }
        let mut names = fs::read_dir(path)?
            .map(|entry| entry.map(|e| e.file_name()))
            .collect::<io::Result<Vec<_>>>()?;
        names.sort_unstable();
        Ok(names)
    }

    /// Test for a node, including a dangling symlink. Propagate I/O errors.
    pub fn path_exists(&self, path: impl AsRef<Path>) -> io::Result<bool> {
        use io::ErrorKind::{NotADirectory, NotFound};
        match self.subpath(path)?.lookup(Access::PathExists) {
            Ok(_) => Ok(true),
            Err(e) if matches!(e.kind(), NotFound | NotADirectory) => Ok(false),
            Err(e) => Err(e),
        }
    }

    // Never hold the shared lock during filesystem I/O.
    fn cached_archive(&self) -> Option<Archive> {
        let archives = self.source.archives.lock().unwrap();
        archives.get(&self.relative).copied()
    }

    fn remember(&self, archive: Archive) {
        let mut archives = self.source.archives.lock().unwrap();
        archives.insert(self.relative.clone(), archive);
    }

    /// SHA-256 of the canonical NAR rooted at this slice. No store writes.
    pub fn nar_hash(&self) -> io::Result<Hash> {
        let (path, _) = self.lookup(Access::NarHash)?;
        if let Some(archive) = self.cached_archive() {
            return Ok(archive.hash);
        }
        let archive = Archive::stream(&path, &mut io::sink())?;
        self.remember(archive);
        Ok(archive.hash)
    }

    /// Add just this slice to a local Nix binary cache (a `file://` store).
    /// Supply an existing, trusted, dedicated cache directory disjoint from the source.
    /// The returned path is logical and is not registered with the host daemon.
    pub fn ingest(&self, cache_dir: impl AsRef<Path>, name: &str) -> io::Result<StorePath> {
        let (path, _) = self.lookup(Access::Ingest)?;
        let cache_dir = cache_dir.as_ref().canonicalize()?;
        if cache_dir.starts_with(&self.source.root) || self.source.root.starts_with(&cache_dir) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "overlapping source and cache directories",
            ));
        }
        let (store_path, archive) = cache::ingest(&cache_dir, &path, name, self.cached_archive())?;
        self.remember(archive);
        Ok(store_path)
    }
}

#[cfg(test)]
mod tests;

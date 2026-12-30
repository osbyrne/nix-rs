//! Parallel source discovery and streaming working-tree NARs.
//!
//! Use [`SourceFilter::Path`] for literal `nix hash path` semantics, even on a
//! repository, and [`SourceFilter::Git`] for a local Git flake. As with the core
//! encoder, keep the input stable between discovery and the last file read.

#![forbid(unsafe_code)]

mod limits;

mod git;
mod lazy_tree;
pub mod lock;
pub mod flake;

pub use lazy_tree::{Access, LazyTree};

use ignore::{WalkBuilder, WalkState};
use nix_rs_core::{hash::HashAlgorithm, nar, Hash};
use rustc_hash::FxHashMap;
use std::ffi::{OsStr, OsString};
use std::io::{self, Write};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};

pub const STATUS: &str = "native";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SourceFilter {
    /// Include everything, even hidden files, empty directories and Git metadata.
    Path,
    /// Only present index entries, using their current contents and permissions.
    /// Requires Git on PATH for a single read-only `git ls-files` invocation.
    /// Tracked files remain included even if a later ignore rule matches them.
    Git,
    /// Apply nested .gitignore files without requiring an index. Omit .git
    /// and ignore rules from outside the root, including user configuration.
    GitIgnore,
}

/// Compute the SHA-256 NAR digest without staging files or an archive.
pub fn nar_hash(path: &Path, filter: SourceFilter) -> io::Result<Hash> {
    HashAlgorithm::Sha256.hash_with(|out| encode(path, filter, out))
}

/// Walk in parallel, then stream a canonical archive in raw filename order.
pub fn encode(path: &Path, filter: SourceFilter, out: &mut dyn Write) -> io::Result<()> {
    let root = nar::archive_root(path)?;
    // WalkBuilder follows a root symlink even with follow_links disabled.
    if !root.symlink_metadata()?.is_dir() {
        if filter == SourceFilter::Git {
            return Err(io::ErrorKind::NotADirectory.into());
        }
        return nar::encode(&root, out);
    }
    let mut dirs = walk(&root, filter)?;
    nar::encode_with(&root, out, |dir| {
        dirs.take(dir).ok_or_else(|| {
            io::Error::other(format!("directory changed during walk: {}", dir.display()))
        })
    })
}

const NONE: u32 = u32::MAX;

#[derive(Clone, Copy)]
struct Link {
    start: u32,
    len: u32,
    next: u32,
}

struct DirNode {
    head: u32,
}

// Directory listings packed into contiguous byte and link slabs. Only the
// directory paths remain in a map; entry names never allocate individually.
#[derive(Default)]
struct DirectoryArena {
    paths: FxHashMap<PathBuf, u32>,
    nodes: Vec<DirNode>,
    links: Vec<Link>,
    bytes: Vec<u8>,
}

impl DirectoryArena {
    fn ensure_dir(&mut self, path: &Path) -> u32 {
        if let Some(&id) = self.paths.get(path) {
            return id;
        }
        let id = u32::try_from(self.nodes.len())
            .unwrap_or_else(|_| unreachable!("directory arena overflow"));
        self.nodes.push(DirNode { head: NONE });
        self.paths.insert(path.to_owned(), id);
        id
    }

    fn copy_span(&mut self, name: &[u8]) -> (u32, u32) {
        let start = u32::try_from(self.bytes.len())
            .unwrap_or_else(|_| unreachable!("directory name slab overflow"));
        self.bytes.extend_from_slice(name);
        let len = u32::try_from(name.len())
            .unwrap_or_else(|_| unreachable!("directory entry name overflow"));
        (start, len)
    }

    fn attach_span(&mut self, node: u32, start: u32, len: u32) {
        let id = u32::try_from(self.links.len())
            .unwrap_or_else(|_| unreachable!("directory link arena overflow"));
        let head = self.nodes[node as usize].head;
        self.links.push(Link {
            start,
            len,
            next: head,
        });
        self.nodes[node as usize].head = id;
    }

    fn push_name(&mut self, node: u32, name: &[u8]) {
        let (start, len) = self.copy_span(name);
        self.attach_span(node, start, len);
    }

    fn record(&mut self, entry: ignore::DirEntry) {
        if entry.file_type().is_some_and(|ty| ty.is_dir()) {
            self.ensure_dir(entry.path());
        } else {
            let parent = entry
                .path()
                .parent()
                .unwrap_or_else(|| unreachable!("source entry outside root"));
            let node = self.ensure_dir(parent);
            let name = entry.file_name();
            self.push_name(node, name.as_encoded_bytes());
        }
    }

    fn take(&mut self, path: &Path) -> Option<Vec<OsString>> {
        let id = self.paths.remove(path)?;
        let mut names = Vec::new();
        let mut link = self.nodes[id as usize].head;
        while link != NONE {
            let entry = self.links[link as usize];
            let start = entry.start as usize;
            let end = start + entry.len as usize;
            names.push(OsStr::from_bytes(&self.bytes[start..end]).to_os_string());
            link = entry.next;
        }
        Some(names)
    }
}

// Each worker publishes its local arena once, without locking for each path.
struct Worker<'a> {
    local: DirectoryArena,
    batches: &'a Mutex<Vec<DirectoryArena>>,
}

impl Worker<'_> {
    fn record(&mut self, entry: ignore::DirEntry) {
        self.local.record(entry);
    }
}

impl Drop for Worker<'_> {
    fn drop(&mut self) {
        self.batches
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(std::mem::take(&mut self.local));
    }
}

// Link each directory to its parent on first insertion. This also creates
// intermediate directories for the tracked view, but only for surviving files.
fn merge(root: &Path, batches: Vec<DirectoryArena>) -> DirectoryArena {
    let mut dirs = DirectoryArena::default();
    dirs.ensure_dir(root);
    for batch in batches {
        for (dir, source_id) in &batch.paths {
            let source_head = batch.nodes[*source_id as usize].head;
            let mut cur = dir.clone();
            let mut carry: Option<(u32, u32)> = None;
            loop {
                if let Some(&target) = dirs.paths.get(&cur) {
                    if let Some((start, len)) = carry {
                        dirs.attach_span(target, start, len);
                    } else {
                        let mut link = source_head;
                        while link != NONE {
                            let entry = batch.links[link as usize];
                            let start = entry.start as usize;
                            let end = start + entry.len as usize;
                            dirs.push_name(target, &batch.bytes[start..end]);
                            link = entry.next;
                        }
                    }
                    break;
                }
                let new_id = u32::try_from(dirs.nodes.len())
                    .unwrap_or_else(|_| unreachable!("directory arena overflow"));
                dirs.nodes.push(DirNode { head: NONE });
                dirs.paths.insert(cur.clone(), new_id);
                if let Some((start, len)) = carry {
                    dirs.attach_span(new_id, start, len);
                } else {
                    let mut link = source_head;
                    while link != NONE {
                        let entry = batch.links[link as usize];
                        let start = entry.start as usize;
                        let end = start + entry.len as usize;
                        dirs.push_name(new_id, &batch.bytes[start..end]);
                        link = entry.next;
                    }
                }
                let Some(name) = cur.file_name() else {
                    break;
                };
                let (start, len) = dirs.copy_span(name.as_encoded_bytes());
                cur = cur
                    .parent()
                    .unwrap_or_else(|| unreachable!("directory outside source root"))
                    .to_owned();
                carry = Some((start, len));
            }
        }
    }
    dirs
}

fn walk(root: &Path, filter: SourceFilter) -> io::Result<DirectoryArena> {
    let mut builder = WalkBuilder::new(root);
    builder.standard_filters(false);
    let mut gitlinks = Default::default();
    match filter {
        SourceFilter::Path => {}
        SourceFilter::GitIgnore => {
            builder
                .git_ignore(true)
                .require_git(false)
                .filter_entry(|entry| entry.file_name() != ".git");
        }
        SourceFilter::Git => {
            gitlinks = git::filter(root, &mut builder)?;
        }
    }

    let entries = std::sync::atomic::AtomicUsize::new(0);
    let batches = Mutex::new(Vec::new());
    let error = OnceLock::new();
    builder.build_parallel().run(|| {
        let mut worker = Worker {
            local: DirectoryArena::default(),
            batches: &batches,
        };
        let error = &error;
        let gitlinks = &gitlinks;
        let entries = &entries;
        Box::new(move |result| {
            let entry = match result {
                Ok(entry) => entry,
                Err(err) => {
                    let _ = error.set(err);
                    return WalkState::Quit;
                }
            };
            if entry.depth() > crate::limits::WALK_DEPTH
                || entries.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
                    >= crate::limits::WALK_ENTRIES
            {
                let _ = error.set(ignore::Error::Io(io::Error::other(
                    "source tree limit exceeded",
                )));
                return WalkState::Quit;
            }
            if let Some(err) = entry.error() {
                let _ = error.set(err.clone());
                return WalkState::Quit;
            }
            if filter == SourceFilter::Git && entry.file_type().is_some_and(|ty| ty.is_dir()) {
                // A directory with only deleted descendants disappears. A
                // submodule, by contrast, contributes an empty directory.
                if gitlinks.contains(entry.path()) {
                    worker.record(entry);
                    return WalkState::Skip;
                }
                return WalkState::Continue;
            }
            worker.record(entry);
            WalkState::Continue
        })
    });
    if let Some(err) = error.into_inner() {
        let kind = err
            .io_error()
            .map_or(io::ErrorKind::InvalidData, io::Error::kind);
        return Err(io::Error::new(kind, err));
    }

    Ok(merge(
        root,
        batches
            .into_inner()
            .map_err(|_| io::Error::other("directory worker failed"))?,
    ))
}

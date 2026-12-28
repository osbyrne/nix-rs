//! Parallel source discovery and streaming working-tree NARs.
//!
//! Use [`SourceFilter::Path`] for literal `nix hash path` semantics, even on a
//! repository, and [`SourceFilter::Git`] for a local Git flake. As with the core
//! encoder, keep the input stable between discovery and the last file read.

#![forbid(unsafe_code)]

mod git;
mod lazy_tree;
pub mod lock;
pub mod flake;

pub use lazy_tree::{Access, LazyTree};

use ignore::{WalkBuilder, WalkState};
use nix_rs_core::{hash::HashAlgorithm, nar, Hash};
use std::collections::{hash_map::Entry, HashMap};
use std::ffi::OsString;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};

pub const STATUS: &str = "passthrough";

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
        dirs.remove(dir).ok_or_else(|| {
            io::Error::other(format!("directory changed during walk: {}", dir.display()))
        })
    })
}

type Directories = HashMap<PathBuf, Vec<OsString>>;

// Each worker publishes its listings once, without locking for each path.
struct Worker<'a> {
    local: Directories,
    batches: &'a Mutex<Vec<Directories>>,
}

impl Worker<'_> {
    fn record(&mut self, entry: ignore::DirEntry) {
        if entry.file_type().is_some_and(|ty| ty.is_dir()) {
            self.local.entry(entry.into_path()).or_default();
        } else {
            let parent = entry.path().parent().unwrap();
            let name = entry.file_name().to_owned();
            if let Some(names) = self.local.get_mut(parent) {
                names.push(name);
            } else {
                self.local.insert(parent.to_owned(), vec![name]);
            }
        }
    }
}

impl Drop for Worker<'_> {
    fn drop(&mut self) {
        self.batches
            .lock()
            .unwrap()
            .push(std::mem::take(&mut self.local));
    }
}

// Link each directory to its parent on first insertion. This also creates
// intermediate directories for the tracked view, but only for surviving files.
fn merge(root: &Path, batches: Vec<Directories>) -> Directories {
    let mut dirs = HashMap::from([(root.to_owned(), Vec::new())]);
    for (mut dir, mut names) in batches.into_iter().flatten() {
        loop {
            match dirs.entry(dir) {
                Entry::Occupied(mut entry) => {
                    entry.get_mut().append(&mut names);
                    break;
                }
                Entry::Vacant(entry) => {
                    let name = entry.key().file_name().unwrap().to_owned();
                    dir = entry.key().parent().unwrap().to_owned();
                    entry.insert(names);
                    names = vec![name];
                }
            }
        }
    }
    dirs
}

fn walk(root: &Path, filter: SourceFilter) -> io::Result<Directories> {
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

    let batches = Mutex::new(Vec::new());
    let error = OnceLock::new();
    builder.build_parallel().run(|| {
        let mut worker = Worker {
            local: Directories::new(),
            batches: &batches,
        };
        let error = &error;
        let gitlinks = &gitlinks;
        Box::new(move |result| {
            let entry = match result {
                Ok(entry) => entry,
                Err(err) => {
                    let _ = error.set(err);
                    return WalkState::Quit;
                }
            };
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

    Ok(merge(root, batches.into_inner().unwrap()))
}

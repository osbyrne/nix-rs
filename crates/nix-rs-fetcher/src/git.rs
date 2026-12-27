//! Use Git's read-only index listing for linked worktrees, split and sparse
//! indexes and different object ID formats. Discovery and NAR I/O stay in Rust.

use ignore::WalkBuilder;
use std::collections::{HashMap, HashSet};
use std::ffi::OsStr;
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::process::Command;

enum Kind {
    File,
    Directory,
    Gitlink,
}

pub(super) fn filter(root: &Path, builder: &mut WalkBuilder) -> io::Result<HashSet<PathBuf>> {
    let output = Command::new("git")
        .current_dir(root)
        .env_remove("GIT_DIR")
        .env_remove("GIT_WORK_TREE")
        .env_remove("GIT_INDEX_FILE")
        .env_remove("GIT_COMMON_DIR")
        .args([
            "-c",
            "core.fsmonitor=false",
            "ls-files",
            "--cached",
            "--stage",
            "-z",
            "--",
            ".",
        ])
        .output()?;
    if !output.status.success() {
        return Err(io::Error::other(format!(
            "cannot read Git index at {}: {}",
            root.display(),
            String::from_utf8_lossy(&output.stderr).trim()
        )));
    }

    let mut index = HashMap::new();
    let mut links = HashSet::new();
    // --stage -z prints MODE SP OID SP STAGE TAB RAW_PATH NUL. Only the
    // first tab separates fields. Tabs, newlines and non-UTF8 names are legal.
    for record in output
        .stdout
        .split(|&byte| byte == 0)
        .filter(|r| !r.is_empty())
    {
        let tab = record.iter().position(|&b| b == b'\t').ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "invalid git ls-files record")
        })?;
        let path = root.join(OsStr::from_bytes(&record[tab + 1..]));
        let kind = if record.starts_with(b"160000 ") {
            links.insert(path.clone());
            Kind::Gitlink
        } else {
            Kind::File
        };
        for ancestor in path.ancestors().skip(1) {
            if ancestor == root || index.contains_key(ancestor) {
                break;
            }
            index.insert(ancestor.to_owned(), Kind::Directory);
        }
        index.insert(path, kind);
    }

    // Filter before descending, including when a tracked parent was replaced
    // by a symlink or a file was replaced by an untracked directory.
    builder.filter_entry(move |entry| {
        let is_dir = entry.file_type().is_some_and(|ty| ty.is_dir());
        match index.get(entry.path()) {
            Some(Kind::Directory) => is_dir,
            Some(Kind::File) => !is_dir,
            Some(Kind::Gitlink) => true,
            None => false,
        }
    });
    Ok(links)
}

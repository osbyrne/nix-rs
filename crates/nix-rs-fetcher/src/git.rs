//! Use Git's read-only index listing for linked worktrees, split and sparse
//! indexes and different object ID formats. Discovery and NAR I/O stay in Rust.

use ignore::WalkBuilder;
use rustc_hash::FxHashMap;
use rustc_hash::FxHashSet;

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

fn invalid_record(message: &str) -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        format!("invalid git ls-files record: {message}"),
    )
}

pub(super) fn filter(root: &Path, builder: &mut WalkBuilder) -> io::Result<FxHashSet<PathBuf>> {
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

    let mut index = FxHashMap::default();
    let mut links = FxHashSet::default();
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
        let header = &record[..tab];
        let mut fields = header.split(|&b| b == b' ');
        let mode = fields
            .next()
            .ok_or_else(|| invalid_record("missing mode"))?;
        let oid = fields
            .next()
            .ok_or_else(|| invalid_record("missing object id"))?;
        let stage = fields
            .next()
            .ok_or_else(|| invalid_record("missing stage"))?;
        if fields.next().is_some()
            || mode.is_empty()
            || !mode.iter().all(|b| (b'0'..=b'7').contains(b))
            || !matches!(oid.len(), 40 | 64)
            || !oid.iter().all(|b| b.is_ascii_hexdigit())
            || stage.is_empty()
            || !stage.iter().all(|b| b.is_ascii_digit())
        {
            return Err(invalid_record("malformed header"));
        }
        let stage_number: u8 = std::str::from_utf8(stage)
            .ok()
            .and_then(|s| s.parse().ok())
            .filter(|stage| *stage <= 3)
            .ok_or_else(|| invalid_record("invalid stage"))?;
        // Unmerged index entries (stages 1-3) describe conflicts, not the
        // current tracked view. Skip every stage of a conflicted path.
        if stage_number != 0 {
            continue;
        }
        let path = root.join(OsStr::from_bytes(&record[tab + 1..]));
        let kind = if mode == b"160000" {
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
            Some(Kind::Gitlink) => is_dir,
            None => false,
        }
    });
    Ok(links)
}

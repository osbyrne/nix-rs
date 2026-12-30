//! Read a local working tree. Git supplies index and revision information,
//! while Rust computes the Nix dirty-tree fingerprint over the actual files.

use nix_rs_core::{hash::HashAlgorithm, nar};
use std::ffi::OsStr;
use std::io::{self, Write};
use std::os::unix::ffi::OsStrExt;
use std::path::Path;
use std::process::Command;

fn git(root: &Path, args: &[&str]) -> io::Result<Vec<u8>> {
    let output = Command::new("git")
        .current_dir(root)
        .env_remove("GIT_DIR")
        .env_remove("GIT_WORK_TREE")
        .env_remove("GIT_INDEX_FILE")
        .env_remove("GIT_COMMON_DIR")
        .args(["--no-optional-locks", "-c", "core.fsmonitor=false"])
        .args(args)
        .output()?;
    if !output.status.success() {
        return Err(io::Error::other(
            String::from_utf8_lossy(&output.stderr).trim().to_owned(),
        ));
    }
    Ok(output.stdout)
}

pub fn tracked(dir: &Path) -> io::Result<bool> {
    let files = git(dir, &["ls-files", "-z", "--", "flake.nix", "flake.lock"])?;
    let tracked = |name| files.split(|b| *b == 0).any(|file| file == name);
    if !tracked(b"flake.nix".as_slice()) {
        return Err(io::Error::other("flake.nix is not tracked by Git"));
    }
    Ok(tracked(b"flake.lock".as_slice()))
}

pub struct Revision {
    pub rev: Option<String>,
    pub reference: Option<String>,
    pub modified: u64,
    pub count: Option<u64>,
    changed: Vec<Vec<u8>>,
    deleted: Vec<Vec<u8>>,
}

fn number(root: &Path, args: &[&str]) -> io::Result<u64> {
    String::from_utf8_lossy(&git(root, args)?)
        .trim()
        .parse()
        .map_err(io::Error::other)
}

pub fn revision(root: &Path) -> io::Result<Revision> {
    let status = git(
        root,
        &[
            "status",
            "--porcelain=v2",
            "--branch",
            "-z",
            "-uno",
            "--no-renames",
        ],
    )?;
    let mut rev = None;
    let mut reference = None;
    let mut changed = Vec::new();
    let mut deleted = Vec::new();
    for line in status.split(|b| *b == 0).filter(|line| !line.is_empty()) {
        if let Some(oid) = line.strip_prefix(b"# branch.oid ") {
            if oid != b"(initial)" {
                rev = Some(
                    std::str::from_utf8(oid)
                        .map_err(io::Error::other)?
                        .to_owned(),
                );
            }
        } else if let Some(name) = line.strip_prefix(b"# branch.head ") {
            if name != b"(detached)" {
                reference = Some(format!(
                    "refs/heads/{}",
                    std::str::from_utf8(name).map_err(io::Error::other)?
                ));
            }
        } else if line.starts_with(b"1 ") {
            // Eight fixed fields precede the raw, NUL-terminated path.
            let file = line
                .splitn(9, |b| *b == b' ')
                .nth(8)
                .ok_or_else(|| io::Error::other("invalid Git status"))?;
            if line[2..4].contains(&b'D') {
                deleted.push(file.to_vec());
            } else {
                changed.push(file.to_vec());
            }
        } else if !line.starts_with(b"# ") {
            return Err(io::Error::other("unsupported Git index state"));
        }
    }

    let modified = if rev.is_some() {
        number(root, &["log", "-1", "--format=%ct", "HEAD"])?
    } else {
        0
    };
    let count = if changed.is_empty() && deleted.is_empty() && rev.is_some() {
        Some(number(root, &["rev-list", "--count", "HEAD"])?)
    } else {
        None
    };
    Ok(Revision {
        rev,
        reference,
        modified,
        count,
        changed,
        deleted,
    })
}

#[cfg(test)]
thread_local! { static FINGERPRINTS: std::cell::Cell<u32> = const { std::cell::Cell::new(0) }; }

impl Revision {
    // Evaluation only needs revision metadata. Read changed file contents
    // exclusively for callers that expose the fingerprint.
    pub fn fingerprint(&mut self, root: &Path) -> io::Result<String> {
        let mut fingerprint = self.rev.clone().unwrap_or_else(|| "0".repeat(40));
        if self.count.is_none() {
            let Self {
                changed, deleted, ..
            } = self;
            changed.sort_unstable();
            deleted.sort_unstable();
            #[cfg(test)]
            FINGERPRINTS.set(FINGERPRINTS.get() + 1);
            let digest = HashAlgorithm::Sha512.hash_with(|out| {
                for file in changed {
                    write_field(out, b"modified:")?;
                    write_field(out, &[b"/", file.as_slice()].concat())?;
                    nar::encode(&root.join(OsStr::from_bytes(file)), out)?;
                }
                for file in deleted {
                    write_field(out, b"deleted:")?;
                    write_field(out, &[b"/", file.as_slice()].concat())?;
                }
                Ok(())
            })?;
            fingerprint.push_str(&format!(";d={}", digest.to_hex()));
        }
        Ok(fingerprint)
    }
}

fn write_field(out: &mut dyn Write, field: &[u8]) -> io::Result<()> {
    out.write_all(&(field.len() as u64).to_le_bytes())?;
    out.write_all(field)?;
    out.write_all(&[0; 7][..field.len().wrapping_neg() % 8])
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn dirty_evaluation_does_not_read_files_for_fingerprint() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        git(root, &["init", "-q"]).unwrap();
        std::fs::write(root.join("flake.nix"), "{ outputs = { self }: {}; }").unwrap();
        git(root, &["add", "flake.nix"]).unwrap();
        super::super::evaluation_root(root.to_str().unwrap()).unwrap();
        assert_eq!(FINGERPRINTS.get(), 0);
        revision(root).unwrap().fingerprint(root).unwrap();
        assert_eq!(FINGERPRINTS.get(), 1);
    }
}

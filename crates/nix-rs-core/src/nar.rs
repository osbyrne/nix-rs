//! Streaming Nix Archives. Names and symlink targets are raw Unix bytes.
//! File bodies are copied directly between readers and writers, never staged.
//!
//! Encoding walks directories via `dirfd`-relative `rustix::fs` calls
//! (`openat(..., O_NOFOLLOW | O_NONBLOCK)` + `fstat` + `readlinkat`) to eliminate
//! `lstat -> open` symlink TOCTOU races and detects both file shrinkage and file growth.

use rustix::fd::{AsFd, BorrowedFd, OwnedFd};
use rustix::fs::{fstat, openat, readlinkat, statat, AtFlags, FileType, Mode, OFlags, CWD};
use rustix::io::Errno;
use std::ffi::{CStr, CString, OsStr, OsString};
use std::io::{self, Read, Write};
#[cfg(any(target_os = "linux", target_os = "android"))]
use std::mem::MaybeUninit;
use std::os::unix::ffi::OsStrExt;
use std::path::{Component, Path, PathBuf};

const ZEROES: [u8; 8] = [0; 8];
const IO_BUF_SIZE: usize = 64 * 1024;
const SMALL_STACK_MAX: usize = 256;

const OPEN_FLAGS: OFlags = OFlags::RDONLY
    .union(OFlags::CLOEXEC)
    .union(OFlags::NOFOLLOW)
    .union(OFlags::NONBLOCK);

const fn frame_len(tokens: &[&[u8]]) -> usize {
    let mut total = 0;
    let mut i = 0;
    while i < tokens.len() {
        let len = tokens[i].len();
        total += 8 + ((len + 7) & !7);
        i += 1;
    }
    total
}

const fn frame_tokens<const N: usize>(tokens: &[&[u8]]) -> [u8; N] {
    let mut out = [0u8; N];
    let mut pos = 0;
    let mut i = 0;
    while i < tokens.len() {
        let tok = tokens[i];
        let len_bytes = (tok.len() as u64).to_le_bytes();
        let mut j = 0;
        while j < 8 {
            out[pos + j] = len_bytes[j];
            j += 1;
        }
        pos += 8;
        let mut k = 0;
        while k < tok.len() {
            out[pos + k] = tok[k];
            k += 1;
        }
        pos += (tok.len() + 7) & !7;
        i += 1;
    }
    out
}

// Pre-framed static 8-byte-aligned NAR token clusters.
const FRAME_MAGIC: [u8; frame_len(&[b"nix-archive-1"])] = frame_tokens(&[b"nix-archive-1"]);
const FRAME_OPEN_TYPE: [u8; frame_len(&[b"(", b"type"])] = frame_tokens(&[b"(", b"type"]);
const FRAME_OPEN_DIR: [u8; frame_len(&[b"(", b"type", b"directory"])] =
    frame_tokens(&[b"(", b"type", b"directory"]);
const FRAME_OPEN_REGULAR: [u8; frame_len(&[b"(", b"type", b"regular", b"contents"])] =
    frame_tokens(&[b"(", b"type", b"regular", b"contents"]);
const FRAME_OPEN_REGULAR_EXEC: [u8; frame_len(&[
    b"(",
    b"type",
    b"regular",
    b"executable",
    b"",
    b"contents",
])] = frame_tokens(&[b"(", b"type", b"regular", b"executable", b"", b"contents"]);
const FRAME_OPEN_SYMLINK: [u8; frame_len(&[b"(", b"type", b"symlink", b"target"])] =
    frame_tokens(&[b"(", b"type", b"symlink", b"target"]);
const FRAME_ENTRY_PREFIX: [u8; frame_len(&[b"entry", b"(", b"name"])] =
    frame_tokens(&[b"entry", b"(", b"name"]);
const FRAME_ENTRY_OPEN_NAME: [u8; frame_len(&[b"(", b"name"])] = frame_tokens(&[b"(", b"name"]);
const FRAME_ENTRY_NODE: [u8; frame_len(&[b"node"])] = frame_tokens(&[b"node"]);
const FRAME_TARGET: [u8; frame_len(&[b"target"])] = frame_tokens(&[b"target"]);
const FRAME_EXEC_CONTENTS: [u8; frame_len(&[b"", b"contents"])] =
    frame_tokens(&[b"", b"contents"]);
const FRAME_CLOSE: [u8; frame_len(&[b")"])] = frame_tokens(&[b")"]);
const FRAME_CLOSE_ENTRY: [u8; frame_len(&[b")", b")"])] = frame_tokens(&[b")", b")"]);

#[inline]
fn valid_name(name: &[u8]) -> bool {
    !matches!(name, b"" | b"." | b"..") && !name.contains(&b'/') && !name.contains(&0)
}

#[inline]
fn padding(len: u64) -> usize {
    (len.wrapping_neg() & 7) as usize
}

fn write_string<W: Write + ?Sized>(out: &mut W, bytes: &[u8]) -> io::Result<()> {
    let len = bytes.len() as u64;
    let pad = padding(len);
    if bytes.len() <= SMALL_STACK_MAX {
        let mut buf = [0u8; 8 + SMALL_STACK_MAX + 7];
        buf[..8].copy_from_slice(&len.to_le_bytes());
        buf[8..8 + bytes.len()].copy_from_slice(bytes);
        return out.write_all(&buf[..8 + bytes.len() + pad]);
    }
    out.write_all(&len.to_le_bytes())?;
    out.write_all(bytes)?;
    if pad != 0 {
        out.write_all(&ZEROES[..pad])?;
    }
    Ok(())
}

fn write_entry_header<W: Write + ?Sized>(out: &mut W, name: &[u8]) -> io::Result<()> {
    let len = name.len() as u64;
    let pad = padding(len);
    if name.len() <= SMALL_STACK_MAX {
        let mut buf = [0u8; FRAME_ENTRY_PREFIX.len() + 8 + SMALL_STACK_MAX + 7 + FRAME_ENTRY_NODE.len()];
        let mut pos = 0;
        buf[pos..pos + FRAME_ENTRY_PREFIX.len()].copy_from_slice(&FRAME_ENTRY_PREFIX);
        pos += FRAME_ENTRY_PREFIX.len();
        buf[pos..pos + 8].copy_from_slice(&len.to_le_bytes());
        pos += 8;
        buf[pos..pos + name.len()].copy_from_slice(name);
        pos += name.len() + pad;
        buf[pos..pos + FRAME_ENTRY_NODE.len()].copy_from_slice(&FRAME_ENTRY_NODE);
        pos += FRAME_ENTRY_NODE.len();
        return out.write_all(&buf[..pos]);
    }
    out.write_all(&FRAME_ENTRY_PREFIX)?;
    write_string(out, name)?;
    out.write_all(&FRAME_ENTRY_NODE)
}

fn write_symlink_node<W: Write + ?Sized>(out: &mut W, target: &[u8]) -> io::Result<()> {
    if target.len() as u64 > crate::limits::NAR_FIELD_BYTES {
        return Err(invalid("NAR symlink target too long"));
    }
    let len = target.len() as u64;
    let pad = padding(len);
    if target.len() <= SMALL_STACK_MAX {
        let mut buf = [0u8; FRAME_OPEN_SYMLINK.len() + 8 + SMALL_STACK_MAX + 7];
        let mut pos = 0;
        buf[pos..pos + FRAME_OPEN_SYMLINK.len()].copy_from_slice(&FRAME_OPEN_SYMLINK);
        pos += FRAME_OPEN_SYMLINK.len();
        buf[pos..pos + 8].copy_from_slice(&len.to_le_bytes());
        pos += 8;
        buf[pos..pos + target.len()].copy_from_slice(target);
        pos += target.len() + pad;
        return out.write_all(&buf[..pos]);
    }
    out.write_all(&FRAME_OPEN_SYMLINK)?;
    write_string(out, target)
}

/// Byte offset of the payload in a NAR whose root is a non-executable
/// regular file. Flat fixed outputs hash only this payload, excluding padding.
pub const FLAT_CONTENTS_OFFSET: u64 = (FRAME_MAGIC.len() + FRAME_OPEN_REGULAR.len() + 8) as u64;

fn write_regular_header<W: Write + ?Sized>(
    out: &mut W,
    executable: bool,
    size: u64,
) -> io::Result<()> {
    let mut buf = [0u8; FRAME_OPEN_REGULAR_EXEC.len() + 8];
    let prefix: &[u8] = if executable {
        &FRAME_OPEN_REGULAR_EXEC
    } else {
        &FRAME_OPEN_REGULAR
    };
    buf[..prefix.len()].copy_from_slice(prefix);
    buf[prefix.len()..prefix.len() + 8].copy_from_slice(&size.to_le_bytes());
    out.write_all(&buf[..prefix.len() + 8])
}

/// Resolve "." and ".." lexically as Nix does, without following symlinks.
/// A trailing slash must not cause lstat to follow the final component.
pub fn archive_root(path: &Path) -> io::Result<PathBuf> {
    let mut root = PathBuf::new();
    for component in std::path::absolute(path)?.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                root.pop();
            }
            other => root.push(other),
        }
    }
    Ok(root)
}

enum OpenedNode {
    Dir(OwnedFd),
    File {
        fd: OwnedFd,
        size: u64,
        executable: bool,
    },
    Symlink,
}

fn is_nofollow_symlink_errno(err: Errno) -> bool {
    #[cfg(target_os = "freebsd")]
    if err == Errno::MLINK {
        return true;
    }
    #[cfg(target_os = "netbsd")]
    if err == Errno::FTYPE {
        return true;
    }
    err == Errno::LOOP
}

fn open_node_at<P>(dirfd: BorrowedFd<'_>, name: P, link_buf: &mut Vec<u8>) -> io::Result<OpenedNode>
where
    P: Copy + rustix::path::Arg,
{
    match openat(dirfd, name, OPEN_FLAGS, Mode::empty()) {
        Ok(fd) => {
            let st = fstat(&fd).map_err(io::Error::from)?;
            match FileType::from_raw_mode(st.st_mode) {
                FileType::Directory => Ok(OpenedNode::Dir(fd)),
                FileType::RegularFile => {
                    let size = u64::try_from(st.st_size)
                        .map_err(|_| invalid("negative regular file size"))?;
                    let executable = (st.st_mode & 0o100) != 0;
                    Ok(OpenedNode::File {
                        fd,
                        size,
                        executable,
                    })
                }
                _ => Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "unsupported file type during NAR encoding",
                )),
            }
        }
        Err(err) if is_nofollow_symlink_errno(err) => {
            let reuse = std::mem::take(link_buf);
            let target = readlinkat(dirfd, name, reuse).map_err(io::Error::from)?;
            *link_buf = target.into_bytes();
            Ok(OpenedNode::Symlink)
        }
        Err(err) if err == Errno::NXIO || err == Errno::OPNOTSUPP => {
            // Opening a Unix domain socket or certain special files fails with ENXIO/EOPNOTSUPP.
            // Classify it cleanly as InvalidInput when lstat confirms an unsupported file type.
            if let Ok(st) = statat(dirfd, name, AtFlags::SYMLINK_NOFOLLOW) {
                if !matches!(
                    FileType::from_raw_mode(st.st_mode),
                    FileType::RegularFile | FileType::Directory | FileType::Symlink
                ) {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "unsupported file type during NAR encoding",
                    ));
                }
            }
            Err(io::Error::from(err))
        }
        Err(err) => Err(io::Error::from(err)),
    }
}

#[inline]
fn read_fd_retry(fd: BorrowedFd<'_>, buf: &mut [u8]) -> io::Result<usize> {
    loop {
        match rustix::io::read(fd, &mut *buf) {
            Ok(n) => return Ok(n),
            Err(Errno::INTR) => continue,
            Err(e) => return Err(io::Error::from(e)),
        }
    }
}

fn copy_regular_file<W: Write + ?Sized>(
    fd: BorrowedFd<'_>,
    size: u64,
    executable: bool,
    io_buf: &mut [u8],
    out: &mut W,
) -> io::Result<()> {
    write_regular_header(out, executable, size)?;
    let mut bytes_written = 0u64;
    let mut remaining = size;
    let mut padded = false;
    while remaining > 0 {
        let n = read_fd_retry(fd, io_buf)?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "file shrank during NAR encoding",
            ));
        }
        if (n as u64) > remaining {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "file grew during NAR encoding",
            ));
        }
        remaining -= n as u64;
        if remaining == 0 {
            let pad = padding(size);
            if n + pad <= io_buf.len() {
                io_buf[n..n + pad].fill(0);
                out.write_all(&io_buf[..n + pad])?;
                padded = true;
            } else {
                out.write_all(&io_buf[..n])?;
            }
            // Detect concurrent file growth past the st_size reported by fstat.
            let mut probe = [0u8; 1];
            if read_fd_retry(fd, &mut probe)? != 0 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "file grew during NAR encoding",
                ));
            }
        } else {
            out.write_all(&io_buf[..n])?;
        }
        bytes_written += n as u64;
    }
    assert_eq!(bytes_written, size);
    if size == 0 {
        let mut probe = [0u8; 1];
        if read_fd_retry(fd, &mut probe)? != 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "file grew during NAR encoding",
            ));
        }
    }
    if !padded {
        let pad = padding(size);
        if pad != 0 {
            out.write_all(&ZEROES[..pad])?;
        }
    }
    Ok(())
}

fn append_name(
    raw: &[u8],
    name_bytes: &mut Vec<u8>,
    name_spans: &mut Vec<(usize, usize)>,
) -> io::Result<()> {
    if !valid_name(raw) {
        return Err(invalid("invalid or duplicate NAR entry name"));
    }
    if name_spans.len() >= crate::limits::NAR_PENDING_NAMES
        || name_bytes.len().saturating_add(raw.len()) >= crate::limits::NAR_NAME_BYTES
        || raw.len() as u64 > crate::limits::NAR_FIELD_BYTES
    {
        return Err(invalid("NAR directory metadata limit exceeded"));
    }
    let start = name_bytes.len();
    name_bytes.extend_from_slice(raw);
    name_bytes.push(0);
    name_spans.push((start, start + raw.len()));
    Ok(())
}

fn count_node(remaining: &mut usize) -> io::Result<()> {
    *remaining = remaining
        .checked_sub(1)
        .ok_or_else(|| invalid("NAR node limit exceeded"))?;
    Ok(())
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn read_dir_entries(
    fd: BorrowedFd<'_>,
    dirent_buf: &mut Vec<MaybeUninit<u8>>,
    name_bytes: &mut Vec<u8>,
    name_spans: &mut Vec<(usize, usize)>,
) -> io::Result<()> {
    if dirent_buf.len() < 8192 {
        dirent_buf.resize(8192, MaybeUninit::uninit());
    }
    'read: loop {
        'resize: {
            let mut iter = rustix::fs::RawDir::new(fd, dirent_buf.as_mut_slice());
            while let Some(entry) = iter.next() {
                let entry = match entry {
                    Err(Errno::INVAL) => break 'resize,
                    Err(e) => return Err(io::Error::from(e)),
                    Ok(e) => e,
                };
                let raw = entry.file_name().to_bytes();
                if raw == b"." || raw == b".." {
                    continue;
                }
                append_name(raw, name_bytes, name_spans)?;
            }
            break 'read;
        }
        let new_len = dirent_buf.len().saturating_mul(2);
        if new_len > crate::limits::DIRENT_BYTES {
            return Err(invalid("oversized directory record"));
        }
        dirent_buf.resize(new_len, MaybeUninit::uninit());
    }
    Ok(())
}

#[cfg(not(any(target_os = "linux", target_os = "android")))]
fn read_dir_entries(
    fd: BorrowedFd<'_>,
    name_bytes: &mut Vec<u8>,
    name_spans: &mut Vec<(usize, usize)>,
) -> io::Result<()> {
    let mut dir = rustix::fs::Dir::read_from(fd).map_err(io::Error::from)?;
    while let Some(entry) = dir.next() {
        let entry = entry.map_err(io::Error::from)?;
        let raw = entry.file_name().to_bytes();
        if raw == b"." || raw == b".." {
            continue;
        }
        append_name(raw, name_bytes, name_spans)?;
    }
    Ok(())
}

struct DirFrame {
    fd: OwnedFd,
    names_start: usize,
    names_end: usize,
    next_idx: usize,
    bytes_mark: usize,
}

fn sort_and_dedup_check(
    name_bytes: &[u8],
    spans: &mut [(usize, usize)],
) -> io::Result<()> {
    spans.sort_unstable_by(|a, b| name_bytes[a.0..a.1].cmp(&name_bytes[b.0..b.1]));
    for pair in spans.windows(2) {
        if name_bytes[pair[0].0..pair[0].1] == name_bytes[pair[1].0..pair[1].1] {
            return Err(invalid("invalid or duplicate NAR entry name"));
        }
        assert!(name_bytes[pair[0].0..pair[0].1] < name_bytes[pair[1].0..pair[1].1]);
    }
    Ok(())
}

/// Write one canonical archive, without following the root or nested symlinks.
///
/// Uses safe `dirfd`-relative `rustix::fs` calls and reusable scratch buffers
/// for zero steady-state per-entry heap allocations.
pub fn encode<W: Write + ?Sized>(path: &Path, out: &mut W) -> io::Result<()> {
    let root = archive_root(path)?;
    let mut link_buf: Vec<u8> = Vec::with_capacity(256);
    let current = open_node_at(CWD, root.as_os_str(), &mut link_buf)?;
    encode_node(current, link_buf, out)
}

/// Write one canonical archive for `name` relative to the directory `dirfd`,
/// without following the final component or nested symlinks.
///
/// The root node is pinned to `dirfd`, so concurrent replacement of a parent
/// path outside that descriptor cannot redirect traversal.
pub fn encode_at<W: Write + ?Sized>(
    dirfd: BorrowedFd<'_>,
    name: &OsStr,
    out: &mut W,
) -> io::Result<()> {
    let name = CString::new(name.as_encoded_bytes()).map_err(|_| invalid("NUL in path"))?;
    let mut link_buf: Vec<u8> = Vec::with_capacity(256);
    let current = open_node_at(dirfd, name.as_c_str(), &mut link_buf)?;
    encode_node(current, link_buf, out)
}

fn encode_node<W: Write + ?Sized>(
    mut current: OpenedNode,
    mut link_buf: Vec<u8>,
    out: &mut W,
) -> io::Result<()> {
    let mut io_buf = vec![0u8; IO_BUF_SIZE];
    #[cfg(any(target_os = "linux", target_os = "android"))]
    let mut dirent_buf: Vec<MaybeUninit<u8>> = Vec::with_capacity(8192);
    let mut name_bytes: Vec<u8> = Vec::with_capacity(1024);
    let mut name_spans: Vec<(usize, usize)> = Vec::with_capacity(64);
    let mut parents: Vec<DirFrame> = Vec::with_capacity(16);

    out.write_all(&FRAME_MAGIC)?;

    let mut remaining = crate::limits::NAR_ITEMS;
    loop {
        count_node(&mut remaining)?;
        let mut complete = match current {
            OpenedNode::Dir(dir_fd) => {
                if parents.len() >= crate::limits::NAR_DEPTH {
                    return Err(invalid("NAR nesting limit exceeded"));
                }
                out.write_all(&FRAME_OPEN_DIR)?;
                let bytes_mark = name_bytes.len();
                let names_start = name_spans.len();
                #[cfg(any(target_os = "linux", target_os = "android"))]
                read_dir_entries(
                    dir_fd.as_fd(),
                    &mut dirent_buf,
                    &mut name_bytes,
                    &mut name_spans,
                )?;
                #[cfg(not(any(target_os = "linux", target_os = "android")))]
                read_dir_entries(dir_fd.as_fd(), &mut name_bytes, &mut name_spans)?;
                let names_end = name_spans.len();
                sort_and_dedup_check(&name_bytes, &mut name_spans[names_start..names_end])?;
                parents.push(DirFrame {
                    fd: dir_fd,
                    names_start,
                    names_end,
                    next_idx: names_start,
                    bytes_mark,
                });
                false
            }
            OpenedNode::File {
                fd,
                size,
                executable,
            } => {
                copy_regular_file(fd.as_fd(), size, executable, &mut io_buf, out)?;
                true
            }
            OpenedNode::Symlink => {
                write_symlink_node(out, &link_buf)?;
                true
            }
        };

        loop {
            if complete {
                if parents.is_empty() {
                    out.write_all(&FRAME_CLOSE)?;
                    return Ok(());
                }
                out.write_all(&FRAME_CLOSE_ENTRY)?;
            }
            let frame = parents
                .last_mut()
                .ok_or_else(|| invalid("missing parent directory"))?;
            if frame.next_idx < frame.names_end {
                let (start, end) = name_spans[frame.next_idx];
                frame.next_idx += 1;
                let child_bytes = &name_bytes[start..end];
                let child_cstr = CStr::from_bytes_with_nul(&name_bytes[start..=end])
                    .map_err(|_| invalid("invalid or duplicate NAR entry name"))?;
                write_entry_header(out, child_bytes)?;
                current = open_node_at(frame.fd.as_fd(), child_cstr, &mut link_buf)?;
                break;
            }
            let finished = parents
                .pop()
                .ok_or_else(|| invalid("missing parent directory"))?;
            name_spans.truncate(finished.names_start);
            name_bytes.truncate(finished.bytes_mark);
            complete = true;
        }
    }
}

/// Encode a selection of the filesystem tree. For each directory, `read_dir`
/// receives its absolute path and returns just the child names to include.
/// The encoder orders them and opens each child relative to its parent `dirfd`.
pub fn encode_with<W: Write + ?Sized>(
    path: &Path,
    out: &mut W,
    mut read_dir: impl FnMut(&Path) -> io::Result<Vec<OsString>>,
) -> io::Result<()> {
    let mut current_path = archive_root(path)?;
    let mut io_buf = vec![0u8; IO_BUF_SIZE];
    let mut link_buf: Vec<u8> = Vec::with_capacity(256);
    let mut name_bytes: Vec<u8> = Vec::with_capacity(1024);
    let mut name_spans: Vec<(usize, usize)> = Vec::with_capacity(64);
    let mut parents: Vec<DirFrame> = Vec::with_capacity(16);

    let mut current = open_node_at(CWD, current_path.as_os_str(), &mut link_buf)?;
    out.write_all(&FRAME_MAGIC)?;

    let mut remaining = crate::limits::NAR_ITEMS;
    loop {
        count_node(&mut remaining)?;
        let mut complete = match current {
            OpenedNode::Dir(dir_fd) => {
                if parents.len() >= crate::limits::NAR_DEPTH {
                    return Err(invalid("NAR nesting limit exceeded"));
                }
                out.write_all(&FRAME_OPEN_DIR)?;
                let names = read_dir(&current_path)?;
                let bytes_mark = name_bytes.len();
                let names_start = name_spans.len();
                for name in names {
                    let raw = name.as_bytes();
                    append_name(raw, &mut name_bytes, &mut name_spans)?;
                }
                let names_end = name_spans.len();
                sort_and_dedup_check(&name_bytes, &mut name_spans[names_start..names_end])?;
                parents.push(DirFrame {
                    fd: dir_fd,
                    names_start,
                    names_end,
                    next_idx: names_start,
                    bytes_mark,
                });
                false
            }
            OpenedNode::File {
                fd,
                size,
                executable,
            } => {
                copy_regular_file(fd.as_fd(), size, executable, &mut io_buf, out)?;
                true
            }
            OpenedNode::Symlink => {
                write_symlink_node(out, &link_buf)?;
                true
            }
        };

        loop {
            if complete {
                if parents.is_empty() {
                    out.write_all(&FRAME_CLOSE)?;
                    return Ok(());
                }
                current_path.pop();
                out.write_all(&FRAME_CLOSE_ENTRY)?;
            }
            let frame = parents
                .last_mut()
                .ok_or_else(|| invalid("missing parent directory"))?;
            if frame.next_idx < frame.names_end {
                let (start, end) = name_spans[frame.next_idx];
                frame.next_idx += 1;
                let child_bytes = &name_bytes[start..end];
                let child_cstr = CStr::from_bytes_with_nul(&name_bytes[start..=end])
                    .map_err(|_| invalid("invalid or duplicate NAR entry name"))?;
                write_entry_header(out, child_bytes)?;
                current_path.push(OsStr::from_bytes(child_bytes));
                current = open_node_at(frame.fd.as_fd(), child_cstr, &mut link_buf)?;
                break;
            }
            let finished = parents
                .pop()
                .ok_or_else(|| invalid("missing parent directory"))?;
            name_spans.truncate(finished.names_start);
            name_bytes.truncate(finished.bytes_mark);
            complete = true;
        }
    }
}

/// A depth-first event. Each `Entry` is followed by exactly one node.
/// A regular file's reader ends at its declared size, before any padding.
pub enum Event<'a> {
    Directory,
    Entry(&'a OsStr),
    EndDirectory,
    Regular {
        executable: bool,
        size: u64,
        contents: &'a mut dyn Read,
    },
    Symlink(&'a OsStr),
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

#[inline]
fn read_len<R: Read + ?Sized>(input: &mut R) -> io::Result<u64> {
    let mut buf = [0u8; 8];
    input.read_exact(&mut buf)?;
    Ok(u64::from_le_bytes(buf))
}

#[inline]
fn read_padding<R: Read + ?Sized>(input: &mut R, len: u64) -> io::Result<()> {
    let pad = padding(len);
    if pad == 0 {
        return Ok(());
    }
    let mut buf = [0u8; 8];
    input.read_exact(&mut buf[..pad])?;
    if buf[..pad] != ZEROES[..pad] {
        return Err(invalid("nonzero NAR padding"));
    }
    Ok(())
}

#[inline]
fn expect_frame<R: Read + ?Sized, const N: usize>(
    input: &mut R,
    expected: &[u8; N],
) -> io::Result<()> {
    let mut buf = [0u8; N];
    input.read_exact(&mut buf)?;
    if buf != *expected {
        return Err(invalid("unexpected NAR token"));
    }
    Ok(())
}

fn read_string_into<R: Read + ?Sized>(
    input: &mut R,
    limit: u64,
    buf: &mut Vec<u8>,
) -> io::Result<()> {
    let len = read_len(input)?;
    if len > limit {
        return Err(invalid("oversized NAR field"));
    }
    let len_usize = usize::try_from(len).map_err(|_| invalid("oversized NAR field"))?;
    let pad = padding(len);
    let total = len_usize + pad;
    buf.resize(total, 0);
    input.read_exact(&mut buf[..total])?;
    if buf[len_usize..total] != ZEROES[..pad] {
        return Err(invalid("nonzero NAR padding"));
    }
    buf.truncate(len_usize);
    Ok(())
}

fn token<'a, R: Read + ?Sized>(input: &mut R, buf: &'a mut [u8; 16]) -> io::Result<&'a [u8]> {
    let len = read_len(input)?;
    if len > 13 {
        return Err(invalid("oversized NAR token"));
    }
    let len_usize = usize::try_from(len).map_err(|_| invalid("oversized NAR field"))?;
    let pad = padding(len);
    let total = len_usize + pad;
    input.read_exact(&mut buf[..total])?;
    if buf[len_usize..total] != ZEROES[..pad] {
        return Err(invalid("nonzero NAR padding"));
    }
    Ok(&buf[..len_usize])
}

/// Decode a single archive from `input` and stop immediately after its closing `")"`
/// token without checking for EOF. Suitable for multi-NAR streams (e.g. serve/copy).
///
/// Unread file data is skipped after the callback returns. Metadata is bounded
/// to 4096 bytes per name or target and 1024 nested directories.
pub fn decode_one<R: Read + ?Sized>(
    input: &mut R,
    mut visit: impl FnMut(Event<'_>) -> io::Result<()>,
) -> io::Result<()> {
    expect_frame(input, &FRAME_MAGIC)?;
    // Flat byte stack holding the previous entry name at each active directory level,
    // plus reusable scratch buffers so steady-state decoding performs 0 per-entry allocs.
    let mut prev_bytes: Vec<u8> = Vec::with_capacity(256);
    let mut prev_offsets: Vec<usize> = Vec::with_capacity(16);
    let mut scratch: Vec<u8> = Vec::with_capacity(256);
    let mut drain_buf = [0u8; 4096];

    let mut remaining = crate::limits::NAR_ITEMS;
    loop {
        count_node(&mut remaining)?;
        expect_frame(input, &FRAME_OPEN_TYPE)?;
        let mut tok_buf = [0u8; 16];
        let kind = token(input, &mut tok_buf)?;
        let is_dir = match kind {
            b"regular" => {
                let mut attr_buf = [0u8; 16];
                let executable = match token(input, &mut attr_buf)? {
                    b"executable" => {
                        expect_frame(input, &FRAME_EXEC_CONTENTS)?;
                        true
                    }
                    b"contents" => false,
                    _ => return Err(invalid("expected NAR file contents")),
                };
                let size = read_len(input)?;
                let mut contents = input.take(size);
                visit(Event::Regular {
                    executable,
                    size,
                    contents: &mut contents,
                })?;
                while contents.limit() > 0 {
                    let to_read = usize::try_from(contents.limit())
                        .unwrap_or(usize::MAX)
                        .min(drain_buf.len());
                    match contents.read(&mut drain_buf[..to_read]) {
                        Ok(0) => return Err(io::ErrorKind::UnexpectedEof.into()),
                        Ok(_) => {}
                        Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                        Err(e) => return Err(e),
                    }
                }
                read_padding(input, size)?;
                expect_frame(input, &FRAME_CLOSE)?;
                false
            }
            b"symlink" => {
                expect_frame(input, &FRAME_TARGET)?;
                read_string_into(input, crate::limits::NAR_FIELD_BYTES, &mut scratch)?;
                if scratch.contains(&0) {
                    return Err(invalid("NUL in NAR symlink target"));
                }
                visit(Event::Symlink(OsStr::from_bytes(&scratch)))?;
                expect_frame(input, &FRAME_CLOSE)?;
                false
            }
            b"directory" => {
                if prev_offsets.len() >= crate::limits::NAR_DEPTH {
                    return Err(invalid("NAR nesting limit exceeded"));
                }
                visit(Event::Directory)?;
                prev_offsets.push(prev_bytes.len());
                true
            }
            _ => return Err(invalid("unknown NAR node type")),
        };
        if !is_dir && !prev_offsets.is_empty() {
            expect_frame(input, &FRAME_CLOSE)?;
        }
        loop {
            let Some(&level_start) = prev_offsets.last() else {
                return Ok(());
            };
            let mut next_buf = [0u8; 16];
            match token(input, &mut next_buf)? {
                b"entry" => {
                    expect_frame(input, &FRAME_ENTRY_OPEN_NAME)?;
                    read_string_into(input, crate::limits::NAR_FIELD_BYTES, &mut scratch)?;
                    let previous = &prev_bytes[level_start..];
                    if !valid_name(&scratch) || scratch.as_slice() <= previous {
                        return Err(invalid("invalid or out-of-order NAR entry name"));
                    }
                    assert!(previous < scratch.as_slice());
                    expect_frame(input, &FRAME_ENTRY_NODE)?;
                    visit(Event::Entry(OsStr::from_bytes(&scratch)))?;
                    prev_bytes.truncate(level_start);
                    prev_bytes.extend_from_slice(&scratch);
                    break;
                }
                b")" => {
                    visit(Event::EndDirectory)?;
                    assert_eq!(prev_offsets.pop(), Some(level_start));
                    prev_bytes.truncate(level_start);
                    if !prev_offsets.is_empty() {
                        expect_frame(input, &FRAME_CLOSE)?;
                    }
                }
                _ => return Err(invalid("expected NAR entry or end of directory")),
            }
        }
    }
}

/// Decode exactly one archive and check canonical ordering, framing and EOF.
/// Unread file data is skipped after the callback returns. Metadata is bounded
/// to 4096 bytes per name or target and 1024 nested directories.
pub fn decode<R: Read + ?Sized>(
    input: &mut R,
    visit: impl FnMut(Event<'_>) -> io::Result<()>,
) -> io::Result<()> {
    decode_one(input, visit)?;
    loop {
        match input.read(&mut [0u8; 1]) {
            Ok(0) => return Ok(()),
            Ok(_) => return Err(invalid("trailing bytes after NAR")),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hash::HashAlgorithm;
    use std::fs;
    use std::os::unix::fs::{symlink, PermissionsExt};

    const MAGIC: &[u8] = b"nix-archive-1";

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "nix-rs-nar-{tag}-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn directory_depth_boundary_for_both_decoders() -> io::Result<()> {
        for depth in [crate::limits::NAR_DEPTH, crate::limits::NAR_DEPTH + 1] {
            let mut nar = FRAME_MAGIC.to_vec();
            nar.extend(FRAME_OPEN_DIR);
            for _ in 1..depth {
                write_entry_header(&mut nar, b"x")?;
                nar.extend(FRAME_OPEN_DIR);
            }
            nar.extend(FRAME_CLOSE);
            for _ in 1..depth {
                nar.extend(FRAME_CLOSE_ENTRY);
            }
            for result in [
                decode(&mut &nar[..], |_| Ok(())),
                decode_one(&mut &nar[..], |_| Ok(())),
            ] {
                if depth == crate::limits::NAR_DEPTH {
                    result?;
                } else {
                    assert_eq!(result.unwrap_err().kind(), io::ErrorKind::InvalidData);
                }
            }
        }
        Ok(())
    }

    #[test]
    fn static_token_frames_match_dynamic_framing() {
        assert_eq!(FRAME_MAGIC.as_slice(), archive(&[MAGIC]));
        assert_eq!(FRAME_OPEN_TYPE.as_slice(), archive(&[b"(", b"type"]));
        assert_eq!(
            FRAME_OPEN_DIR.as_slice(),
            archive(&[b"(", b"type", b"directory"])
        );
        assert_eq!(
            FRAME_OPEN_REGULAR.as_slice(),
            archive(&[b"(", b"type", b"regular", b"contents"])
        );
        assert_eq!(
            FRAME_OPEN_REGULAR_EXEC.as_slice(),
            archive(&[b"(", b"type", b"regular", b"executable", b"", b"contents"])
        );
        assert_eq!(
            FRAME_OPEN_SYMLINK.as_slice(),
            archive(&[b"(", b"type", b"symlink", b"target"])
        );
        assert_eq!(
            FRAME_ENTRY_PREFIX.as_slice(),
            archive(&[b"entry", b"(", b"name"])
        );
        assert_eq!(FRAME_ENTRY_OPEN_NAME.as_slice(), archive(&[b"(", b"name"]));
        assert_eq!(FRAME_ENTRY_NODE.as_slice(), archive(&[b"node"]));
        assert_eq!(FRAME_TARGET.as_slice(), archive(&[b"target"]));
        assert_eq!(FRAME_EXEC_CONTENTS.as_slice(), archive(&[b"", b"contents"]));
        assert_eq!(FRAME_CLOSE.as_slice(), archive(&[b")"]));
        assert_eq!(FRAME_CLOSE_ENTRY.as_slice(), archive(&[b")", b")"]));
    }

    #[test]
    fn rejects_unsafe_or_duplicate_selected_names() {
        for names in [
            vec![""],
            vec!["."],
            vec![".."],
            vec!["abs/path"],
            vec!["a\0b"],
            vec!["a", "b", "a"],
        ] {
            let err = encode_with(Path::new("."), &mut io::sink(), |_| {
                Ok(names.iter().map(OsString::from).collect())
            })
            .unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        }
    }

    #[test]
    fn upstream_archive_vectors_and_streamed_events() -> io::Result<()> {
        let root = temp_dir("vectors");
        let digest = |path: &Path| -> io::Result<String> {
            Ok(HashAlgorithm::Sha256.hash_nar(path)?.to_hex())
        };
        // nix nar pack PATH | sha256sum
        assert_eq!(
            digest(&root)?,
            "a50a5ab6d992f5598edd92105059fae9acfc192981e08bd88534c2167e92526a"
        );
        symlink("a", root.join("link"))?;
        symlink("nowhere", root.join("broken"))?;
        assert_eq!(
            digest(&root.join("missing/../link/."))?,
            "b2d471a08d30662f14c0ae1e718b16f9fc1f38de425f47cca0437e9e93bc1f24"
        );
        let file = root.join("a");
        fs::write(&file, b"abc")?;
        fs::set_permissions(&file, fs::Permissions::from_mode(0o641))?;
        assert_eq!(
            digest(&file)?,
            "11a71b4754d812f4aea20161c533bdaa112ac5c853013e65d3aa9640b5735230"
        );
        fs::set_permissions(&file, fs::Permissions::from_mode(0o741))?;
        assert_eq!(
            digest(&root)?,
            "bb028e355d74f04dc107f9ff3cc987da58f167a14d1c5e01a9ed08475180530a"
        );
        fs::create_dir(root.join("dir"))?;
        symlink(
            OsStr::from_bytes(b"\xfe"),
            root.join("dir").join(OsStr::from_bytes(b"\xff")),
        )?;
        let mut archive = Vec::new();
        encode(&root, &mut archive)?;
        fs::remove_dir_all(&root)?;

        let mut events = Vec::new();
        decode(&mut &archive[..], |event| {
            events.push(match event {
                Event::Directory => b"(".to_vec(),
                Event::EndDirectory => b")".to_vec(),
                Event::Entry(name) | Event::Symlink(name) => name.as_bytes().to_vec(),
                Event::Regular {
                    executable,
                    size,
                    contents,
                } => {
                    assert!(executable);
                    assert_eq!(size, 3);
                    let mut first = [0];
                    contents.read_exact(&mut first)?;
                    assert_eq!(first, *b"a"); // decoder must drain the other two bytes
                    b"file".to_vec()
                }
            });
            Ok(())
        })?;
        let expected: &[&[u8]] = &[
            b"(", b"a", b"file", b"broken", b"nowhere", b"dir", b"(", b"\xff", b"\xfe", b")",
            b"link", b"a", b")",
        ];
        assert_eq!(events, expected);
        Ok(())
    }

    fn archive(fields: &[&[u8]]) -> Vec<u8> {
        let mut bytes = Vec::new();
        for field in fields {
            write_string(&mut bytes, field).unwrap();
        }
        bytes
    }

    #[test]
    fn rejects_bad_framing_and_truncation() {
        let mut bytes = archive(&[MAGIC, b"(", b"type", b"regular", b"contents", b"abc", b")"]);
        let valid = |mut data: &[u8]| decode(&mut data, |_| Ok(())).is_ok();
        assert!(valid(&bytes));
        for end in 0..bytes.len() {
            assert!(!valid(&bytes[..end]));
        }
        bytes.push(0);
        assert!(!valid(&bytes));
        bytes.pop();
        bytes[99] = 1; // first padding byte after abc
        assert!(!valid(&bytes));
        assert!(!valid(&u64::MAX.to_le_bytes()));
    }

    #[test]
    fn rejects_unsafe_and_unordered_names() {
        for name in [
            b"".as_slice(),
            b".",
            b"..",
            b"x/y",
            b"x\0",
            b"b",
            b"a",
            b"c",
        ] {
            let bytes = archive(&[
                MAGIC,
                b"(",
                b"type",
                b"directory",
                b"entry",
                b"(",
                b"name",
                b"b",
                b"node",
                b"(",
                b"type",
                b"directory",
                b")",
                b")",
                b"entry",
                b"(",
                b"name",
                name,
                b"node",
                b"(",
                b"type",
                b"directory",
                b")",
                b")",
                b")",
            ]);
            assert_eq!(decode(&mut &bytes[..], |_| Ok(())).is_ok(), name == b"c");
        }
    }

    #[test]
    fn reads_large_bodies_incrementally() -> io::Result<()> {
        let size = 8_u64 << 20;
        let mut header = archive(&[MAGIC, b"(", b"type", b"regular", b"contents"]);
        header.extend_from_slice(&size.to_le_bytes());
        let mut input = io::Cursor::new(header)
            .chain(io::repeat(42).take(size))
            .chain(io::Cursor::new(archive(&[b")"])));
        decode(&mut input, |event| {
            let Event::Regular {
                executable,
                contents,
                ..
            } = event
            else {
                panic!()
            };
            assert!(!executable);
            assert_eq!(io::copy(contents, &mut io::sink())?, size);
            Ok(())
        })
    }

    #[test]
    fn decode_one_supports_concatenated_multi_nar_streams() -> io::Result<()> {
        let nar1 = archive(&[MAGIC, b"(", b"type", b"regular", b"contents", b"one", b")"]);
        let nar2 = archive(&[MAGIC, b"(", b"type", b"symlink", b"target", b"two", b")"]);
        let nar3 = archive(&[MAGIC, b"(", b"type", b"directory", b")"]);

        let mut stream = Vec::new();
        stream.extend_from_slice(&nar1);
        stream.extend_from_slice(&nar2);
        stream.extend_from_slice(&nar3);
        stream.extend_from_slice(b"NEXT_FRAME");

        let mut cursor = io::Cursor::new(stream);
        let mut got = Vec::new();
        for _ in 0..3 {
            decode_one(&mut cursor, |ev| {
                match ev {
                    Event::Regular { contents, .. } => {
                        let mut b = Vec::new();
                        contents.read_to_end(&mut b)?;
                        got.push(b);
                    }
                    Event::Symlink(t) => got.push(t.as_bytes().to_vec()),
                    Event::Directory => got.push(b"dir".to_vec()),
                    _ => {}
                }
                Ok(())
            })?;
        }
        assert_eq!(got, vec![b"one".to_vec(), b"two".to_vec(), b"dir".to_vec()]);
        let mut rest = Vec::new();
        cursor.read_to_end(&mut rest)?;
        assert_eq!(rest, b"NEXT_FRAME");
        Ok(())
    }

    #[test]
    fn decode_retries_eintr_on_trailing_eof_check() -> io::Result<()> {
        struct EintrTailReader {
            data: Vec<u8>,
            pos: usize,
            eintr_left: usize,
            trailing: Option<u8>,
        }
        impl Read for EintrTailReader {
            fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
                if self.pos < self.data.len() {
                    let n = (self.data.len() - self.pos).min(buf.len());
                    buf[..n].copy_from_slice(&self.data[self.pos..self.pos + n]);
                    self.pos += n;
                    return Ok(n);
                }
                if self.eintr_left > 0 {
                    self.eintr_left -= 1;
                    return Err(io::Error::new(io::ErrorKind::Interrupted, "EINTR"));
                }
                if let Some(b) = self.trailing.take() {
                    buf[0] = b;
                    return Ok(1);
                }
                Ok(0)
            }
        }

        let nar = archive(&[MAGIC, b"(", b"type", b"regular", b"contents", b"hi", b")"]);

        // Clean EOF after 2 EINTRs succeeds.
        let mut r_ok = EintrTailReader {
            data: nar.clone(),
            pos: 0,
            eintr_left: 2,
            trailing: None,
        };
        decode(&mut r_ok, |_| Ok(()))?;

        // Trailing byte after 2 EINTRs is still caught.
        let mut r_err = EintrTailReader {
            data: nar,
            pos: 0,
            eintr_left: 2,
            trailing: Some(0x42),
        };
        let err = decode(&mut r_err, |_| Ok(())).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        Ok(())
    }

    #[test]
    fn detects_file_growth_and_shrinkage_during_encode() -> io::Result<()> {
        struct MutatingWriter<F: FnMut()> {
            trigger_on_call: usize,
            calls: usize,
            action: Option<F>,
        }
        impl<F: FnMut()> Write for MutatingWriter<F> {
            fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
                self.calls += 1;
                if self.calls == self.trigger_on_call {
                    if let Some(mut f) = self.action.take() {
                        f();
                    }
                }
                Ok(buf.len())
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }

        let root = temp_dir("grow-shrink");
        let file = root.join("data");

        // 1. File growth after fstat (during regular header write, call #2 after magic).
        fs::write(&file, b"hello")?;
        let file_for_grow = file.clone();
        let mut w_grow = MutatingWriter {
            trigger_on_call: 2,
            calls: 0,
            action: Some(move || {
                let mut f = fs::OpenOptions::new()
                    .append(true)
                    .open(&file_for_grow)
                    .unwrap();
                f.write_all(b"-EXTRA").unwrap();
            }),
        };
        let err = encode(&file, &mut w_grow).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert!(err.to_string().contains("grew"), "{err}");

        // 2. Growth of an initially empty (0-byte) file.
        fs::write(&file, b"")?;
        let file_for_empty_grow = file.clone();
        let mut w_empty_grow = MutatingWriter {
            trigger_on_call: 2,
            calls: 0,
            action: Some(move || {
                fs::write(&file_for_empty_grow, b"x").unwrap();
            }),
        };
        let err = encode(&file, &mut w_empty_grow).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert!(err.to_string().contains("grew"), "{err}");

        // 3. File shrinkage after fstat.
        fs::write(&file, b"hello world")?;
        let file_for_shrink = file.clone();
        let mut w_shrink = MutatingWriter {
            trigger_on_call: 2,
            calls: 0,
            action: Some(move || {
                fs::OpenOptions::new()
                    .write(true)
                    .truncate(true)
                    .open(&file_for_shrink)
                    .unwrap();
            }),
        };
        let err = encode(&file, &mut w_shrink).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof);
        assert!(err.to_string().contains("shrank"), "{err}");

        fs::remove_dir_all(&root)?;
        Ok(())
    }

    #[test]
    fn dirfd_encode_resists_parent_symlink_swap_toctou() -> io::Result<()> {
        let root = temp_dir("toctou");
        let secret = root.join("secret.txt");
        fs::write(&secret, b"TOP-SECRET")?;

        let tree = root.join("tree");
        let sub = tree.join("sub");
        fs::create_dir_all(&sub)?;
        fs::write(sub.join("a.txt"), b"safe-a")?;
        fs::write(sub.join("b.txt"), b"safe-b")?;

        // Even if `tree/sub` is renamed away and replaced with a symlink to `root`
        // AFTER `sub` has been opened as a dirfd, `encode_with` continues opening
        // children via `sub`'s pinned dirfd and never reads `secret.txt`.
        let sub_path = sub.clone();
        let moved_sub = root.join("moved_sub");
        let root_clone = root.clone();
        let mut swapped = false;
        let mut archive = Vec::new();
        encode_with(&tree, &mut archive, |dir| {
            if dir == tree {
                Ok(vec![OsString::from("sub")])
            } else {
                if !swapped {
                    swapped = true;
                    fs::rename(&sub_path, &moved_sub)?;
                    symlink(&root_clone, &sub_path)?;
                }
                Ok(vec![OsString::from("a.txt"), OsString::from("b.txt")])
            }
        })?;

        let mut bodies = Vec::new();
        decode(&mut &archive[..], |ev| {
            if let Event::Regular { contents, .. } = ev {
                let mut b = Vec::new();
                contents.read_to_end(&mut b)?;
                bodies.push(b);
            }
            Ok(())
        })?;
        assert_eq!(bodies, vec![b"safe-a".to_vec(), b"safe-b".to_vec()]);
        fs::remove_dir_all(&root)?;
        Ok(())
    }
}

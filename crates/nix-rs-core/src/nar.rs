//! Streaming Nix Archives. Names and symlink targets are raw Unix bytes.
//! File bodies are copied directly between readers and writers, never staged.

use std::ffi::{OsStr, OsString};
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::PermissionsExt;
use std::path::{Component, Path, PathBuf};

const MAGIC: &[u8] = b"nix-archive-1";
const ZEROES: [u8; 8] = [0; 8];

fn valid_name(name: &[u8]) -> bool {
    !matches!(name, b"" | b"." | b"..") && !name.contains(&b'/') && !name.contains(&0)
}

fn padding(len: u64) -> usize {
    (len.wrapping_neg() & 7) as usize
}

fn write_string(out: &mut dyn Write, bytes: &[u8]) -> io::Result<()> {
    let len = bytes.len() as u64;
    out.write_all(&len.to_le_bytes())?;
    out.write_all(bytes)?;
    out.write_all(&ZEROES[..padding(len)])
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

/// Write one canonical archive, without following the root or nested symlinks.
/// Only the directory names along the active traversal need to be retained.
pub fn encode(path: &Path, out: &mut dyn Write) -> io::Result<()> {
    encode_with(path, out, |dir| {
        fs::read_dir(dir)?
            .map(|entry| entry.map(|e| e.file_name()))
            .collect()
    })
}

/// Encode a selection of the filesystem tree. For each directory, `read_dir`
/// receives its absolute path and returns just the child names to include.
/// The encoder orders them and reads file contents from the working tree.
pub fn encode_with(
    path: &Path,
    out: &mut dyn Write,
    mut read_dir: impl FnMut(&Path) -> io::Result<Vec<OsString>>,
) -> io::Result<()> {
    let mut path = archive_root(path)?;
    let mut parents: Vec<std::vec::IntoIter<OsString>> = Vec::new();
    loop {
        let meta = path.symlink_metadata()?;
        if !meta.is_dir() && !meta.is_file() && !meta.is_symlink() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("unsupported file type at {}", path.display()),
            ));
        }
        if parents.is_empty() {
            write_string(out, MAGIC)?;
        }
        write_string(out, b"(")?;
        write_string(out, b"type")?;
        let mut complete = !meta.is_dir();
        if meta.is_dir() {
            write_string(out, b"directory")?;
            let mut names = read_dir(&path)?;
            names.sort_unstable();
            for (i, name) in names.iter().enumerate() {
                if !valid_name(name.as_bytes()) || (i > 0 && names[i - 1] == *name) {
                    return Err(invalid("invalid or duplicate NAR entry name"));
                }
            }
            parents.push(names.into_iter());
        } else if meta.is_file() {
            let file = File::open(&path)?;
            write_string(out, b"regular")?;
            if meta.permissions().mode() & 0o100 != 0 {
                write_string(out, b"executable")?;
                write_string(out, b"")?;
            }
            write_string(out, b"contents")?;
            let size = meta.len();
            out.write_all(&size.to_le_bytes())?;
            if io::copy(&mut file.take(size), out)? != size {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "file shrank during NAR encoding",
                ));
            }
            out.write_all(&ZEROES[..padding(size)])?;
        } else {
            write_string(out, b"symlink")?;
            write_string(out, b"target")?;
            write_string(out, fs::read_link(&path)?.as_os_str().as_bytes())?;
        }

        // Every completed non-root node also closes its containing entry.
        loop {
            if complete {
                write_string(out, b")")?;
                if parents.is_empty() {
                    return Ok(());
                }
                path.pop();
                write_string(out, b")")?;
            }
            let entries = parents.last_mut().unwrap();
            if let Some(name) = entries.next() {
                write_string(out, b"entry")?;
                write_string(out, b"(")?;
                write_string(out, b"name")?;
                write_string(out, name.as_bytes())?;
                write_string(out, b"node")?;
                path.push(name);
                break;
            }
            parents.pop();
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

fn read_len(input: &mut dyn Read) -> io::Result<u64> {
    let mut buf = [0; 8];
    input.read_exact(&mut buf)?;
    Ok(u64::from_le_bytes(buf))
}

fn read_padding(input: &mut dyn Read, len: u64) -> io::Result<()> {
    let mut buf = [0; 8];
    input.read_exact(&mut buf[..padding(len)])?;
    if buf != ZEROES {
        return Err(invalid("nonzero NAR padding"));
    }
    Ok(())
}

fn read_string(input: &mut dyn Read, limit: u64) -> io::Result<Vec<u8>> {
    let len = read_len(input)?;
    if len > limit {
        return Err(invalid("oversized NAR field"));
    }
    let mut bytes = vec![0; len as usize];
    input.read_exact(&mut bytes)?;
    read_padding(input, len)?;
    Ok(bytes)
}

fn token<'a>(input: &mut dyn Read, buf: &'a mut [u8; 13]) -> io::Result<&'a [u8]> {
    let len = read_len(input)?;
    if len > buf.len() as u64 {
        return Err(invalid("oversized NAR token"));
    }
    let bytes = &mut buf[..len as usize];
    input.read_exact(bytes)?;
    read_padding(input, len)?;
    Ok(bytes)
}

fn expect(input: &mut dyn Read, expected: &[u8]) -> io::Result<()> {
    if token(input, &mut [0; 13])? != expected {
        return Err(invalid("unexpected NAR token"));
    }
    Ok(())
}

/// Decode exactly one archive and check canonical ordering, framing and EOF.
/// Unread file data is skipped after the callback returns. Metadata is bounded
/// to 4096 bytes per name or target and 1024 nested directories.
pub fn decode(
    input: &mut dyn Read,
    mut visit: impl FnMut(Event<'_>) -> io::Result<()>,
) -> io::Result<()> {
    expect(input, MAGIC)?;
    // The last name at each level suffices to detect duplicates and disorder.
    let mut parents: Vec<Vec<u8>> = Vec::new();
    loop {
        expect(input, b"(")?;
        expect(input, b"type")?;
        let mut buf = [0; 13];
        let kind = token(input, &mut buf)?;
        match kind {
            b"regular" => {
                let executable = match token(input, &mut [0; 13])? {
                    b"executable" => {
                        expect(input, b"")?;
                        expect(input, b"contents")?;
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
                io::copy(&mut contents, &mut io::sink())?;
                if contents.limit() != 0 {
                    return Err(io::ErrorKind::UnexpectedEof.into());
                }
                read_padding(input, size)?;
                expect(input, b")")?;
            }
            b"symlink" => {
                expect(input, b"target")?;
                let target = read_string(input, 4096)?;
                if target.contains(&0) {
                    return Err(invalid("NUL in NAR symlink target"));
                }
                visit(Event::Symlink(OsStr::from_bytes(&target)))?;
                expect(input, b")")?;
            }
            b"directory" => {
                if parents.len() == 1024 {
                    return Err(invalid("NAR nesting limit exceeded"));
                }
                visit(Event::Directory)?;
                parents.push(Vec::new());
            }
            _ => return Err(invalid("unknown NAR node type")),
        }
        if kind != b"directory" && !parents.is_empty() {
            expect(input, b")")?;
        }
        loop {
            let Some(previous) = parents.last_mut() else {
                if input.read(&mut [0])? != 0 {
                    return Err(invalid("trailing bytes after NAR"));
                }
                return Ok(());
            };
            match token(input, &mut [0; 13])? {
                b"entry" => {
                    expect(input, b"(")?;
                    expect(input, b"name")?;
                    let name = read_string(input, 4096)?;
                    if !valid_name(&name) || name <= *previous {
                        return Err(invalid("invalid or out-of-order NAR entry name"));
                    }
                    expect(input, b"node")?;
                    visit(Event::Entry(OsStr::from_bytes(&name)))?;
                    *previous = name;
                    break;
                }
                b")" => {
                    visit(Event::EndDirectory)?;
                    parents.pop();
                    if !parents.is_empty() {
                        expect(input, b")")?;
                    }
                }
                _ => return Err(invalid("expected NAR entry or end of directory")),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hash::HashAlgorithm;
    use std::os::unix::fs::symlink;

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
        let root = std::env::temp_dir().join(format!("nix-rs-nar-{}", std::process::id()));
        fs::create_dir(&root)?;
        let digest = |path: &Path| -> io::Result<String> {
            Ok(HashAlgorithm::Sha256
                .hash_with(|out| encode(path, out))?
                .to_hex())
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
}

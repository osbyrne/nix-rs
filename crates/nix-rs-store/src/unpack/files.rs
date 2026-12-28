use super::{Deduplication, BLOCK};
use lru::LruCache;
use ring::digest::{self, Context, SHA256};
use std::fs::{self, File, Permissions};
use std::hash::{DefaultHasher, Hash, Hasher};
use std::io::{self, Read, Write};
use std::num::NonZeroUsize;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::mpsc::{sync_channel, Receiver, SyncSender};

pub(super) struct FileJob {
    path: PathBuf,
    executable: bool,
    first: Vec<u8>,
    rest: Option<Receiver<Vec<u8>>>,
}

impl FileJob {
    pub(super) fn queue(
        writers: &[SyncSender<Self>],
        path: &Path,
        executable: bool,
        size: u64,
        contents: &mut dyn Read,
    ) -> io::Result<()> {
        let mut first = vec![0; size.min(BLOCK as u64) as usize];
        contents.read_exact(&mut first)?;
        let mut remaining = size - first.len() as u64;
        // Identical files always reach the same worker. This hash is only
        // for routing. Sharing requires a full SHA-256 and matching mode.
        let mut route = DefaultHasher::new();
        size.hash(&mut route);
        first[..first.len().min(256)].hash(&mut route);
        let writer = &writers[route.finish() as usize % writers.len()];
        let (tx, rest) = if remaining > 0 {
            let (tx, rx) = sync_channel(2);
            (Some(tx), Some(rx))
        } else {
            (None, None)
        };
        let job = Self {
            path: path.to_owned(),
            executable,
            first,
            rest,
        };
        writer.send(job).map_err(|_| io::ErrorKind::BrokenPipe)?;
        if let Some(tx) = tx {
            while remaining > 0 {
                let mut chunk = vec![0; remaining.min(BLOCK as u64) as usize];
                contents.read_exact(&mut chunk)?;
                remaining -= chunk.len() as u64;
                tx.send(chunk).map_err(|_| io::ErrorKind::BrokenPipe)?;
            }
        }
        Ok(())
    }
}

fn write_file(path: &Path, executable: bool, bytes: &[u8]) -> io::Result<File> {
    let mut file = File::create_new(path)?;
    file.write_all(bytes)?;
    file.set_permissions(Permissions::from_mode(if executable {
        0o555
    } else {
        0o444
    }))?;
    Ok(file)
}

pub(super) fn write_files(jobs: Receiver<FileJob>, dedup: Deduplication) -> io::Result<()> {
    let mut seen = LruCache::<([u8; 32], bool), PathBuf>::new(NonZeroUsize::new(4096).unwrap());
    for FileJob {
        path,
        executable,
        first,
        rest,
    } in jobs
    {
        if dedup == Deduplication::None {
            let mut file = write_file(&path, executable, &first)?;
            for chunk in rest.into_iter().flatten() {
                file.write_all(&chunk)?;
            }
            continue;
        }

        // Small files need no disk write on a hit. For larger files write
        // directly into place, then coalesce only once the digest is known.
        let streamed = rest.is_some();
        let hash = if let Some(chunks) = rest {
            let mut file = write_file(&path, executable, &first)?;
            let mut hash = Context::new(&SHA256);
            hash.update(&first);
            for chunk in chunks {
                file.write_all(&chunk)?;
                hash.update(&chunk);
            }
            hash.finish()
        } else {
            digest::digest(&SHA256, &first)
        };
        let key = (hash.as_ref().try_into().unwrap(), executable);
        let Some(source) = seen.get(&key) else {
            if !streamed {
                write_file(&path, executable, &first)?;
            }
            seen.put(key, path);
            continue;
        };

        if streamed {
            fs::remove_file(&path)?;
        }
        let shared = match dedup {
            Deduplication::Hardlink => fs::hard_link(source, &path),
            Deduplication::Reflink => reflink(source, &path),
            Deduplication::None => unreachable!(),
        };
        if shared.is_err() {
            if streamed {
                let mut file = write_file(&path, executable, &[])?;
                io::copy(&mut File::open(source)?, &mut file)?;
            } else {
                write_file(&path, executable, &first)?;
            }
        }
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn reflink(source: &Path, path: &Path) -> io::Result<()> {
    let input = File::open(source)?;
    let output = File::create_new(path)?;
    if let Err(err) = rustix::fs::ioctl_ficlone(&output, &input) {
        fs::remove_file(path)?;
        return Err(err.into());
    }
    output.set_permissions(input.metadata()?.permissions())
}

#[cfg(target_os = "macos")]
fn reflink(source: &Path, path: &Path) -> io::Result<()> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    let src = CString::new(source.as_os_str().as_bytes())?;
    let dst = CString::new(path.as_os_str().as_bytes())?;
    // SAFETY: both C strings are NUL-terminated and live through the call.
    if unsafe { libc::clonefile(src.as_ptr(), dst.as_ptr(), 0) } == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

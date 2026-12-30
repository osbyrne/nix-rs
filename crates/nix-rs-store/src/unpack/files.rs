use super::{BufPool, Deduplication, BLOCK};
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
        pool: &BufPool,
    ) -> io::Result<()> {
        let first_len = usize::try_from(size).unwrap_or(usize::MAX).min(BLOCK);
        let mut first = if first_len == 0 {
            Vec::new()
        } else {
            pool.take(first_len)
        };
        if first_len > 0 {
            contents.read_exact(&mut first)?;
        }
        let mut remaining = size - first.len() as u64;
        // Identical files always reach the same worker. This hash is only
        // for routing. Sharing requires a full SHA-256 and matching mode.
        let mut route = DefaultHasher::new();
        size.hash(&mut route);
        first[..first.len().min(256)].hash(&mut route);
        let writer = &writers[route.finish() as usize % writers.len()];
        let (tx, rest) = if remaining > 0 {
            let (tx, rx) = sync_channel(crate::limits::FILE_BLOCK_QUEUE);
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
                let take_len = usize::try_from(remaining).unwrap_or(usize::MAX).min(BLOCK);
                let mut chunk = pool.take(take_len);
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

/// Returns true if an error from `Deduplication::Reflink` indicates the
/// underlying filesystem does not support reflinks/clones, allowing the worker
/// to permanently disable further reflink probes for the remainder of the import.
fn is_reflink_unsupported(err: &io::Error) -> bool {
    if err.kind() == io::ErrorKind::Unsupported {
        return true;
    }
    if let Some(raw) = err.raw_os_error() {
        let errno = rustix::io::Errno::from_raw_os_error(raw);
        if matches!(
            errno,
            rustix::io::Errno::OPNOTSUPP
                | rustix::io::Errno::NOTTY
                | rustix::io::Errno::XDEV
                | rustix::io::Errno::INVAL
                | rustix::io::Errno::NOSYS
        ) {
            return true;
        }
    }
    false
}

pub(super) fn write_files(
    jobs: Receiver<FileJob>,
    dedup: Deduplication,
    scratch: &Path,
    pool: &BufPool,
) -> io::Result<()> {
    let mut seen = LruCache::<
        ([u8; 32], bool),
        PathBuf,
        std::hash::BuildHasherDefault<rustc_hash::FxHasher>,
    >::with_hasher(
        NonZeroUsize::new(crate::limits::DEDUP_ENTRIES)
            .ok_or_else(|| io::Error::other("invalid dedup capacity"))?,
        Default::default(),
    );
    let mut reflink_supported = true;

    for FileJob {
        path,
        executable,
        first,
        rest,
    } in jobs
    {
        let effective_dedup = if dedup == Deduplication::Reflink && !reflink_supported {
            Deduplication::None
        } else {
            dedup
        };

        if effective_dedup == Deduplication::None {
            let mut file = write_file(&path, executable, &first)?;
            pool.recycle(first);
            for chunk in rest.into_iter().flatten() {
                file.write_all(&chunk)?;
                pool.recycle(chunk);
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
            pool.recycle(first);
            for chunk in chunks {
                file.write_all(&chunk)?;
                hash.update(&chunk);
                pool.recycle(chunk);
            }
            hash.finish()
        } else {
            let h = digest::digest(&SHA256, &first);
            let key = (h.as_ref().try_into().map_err(io::Error::other)?, executable);
            let Some(source) = seen.get(&key) else {
                write_file(&path, executable, &first)?;
                pool.recycle(first);
                seen.put(key, path);
                continue;
            };
            if let Err(err) = effective_dedup.try_share(source, &path) {
                if effective_dedup == Deduplication::Reflink && is_reflink_unsupported(&err) {
                    reflink_supported = false;
                }
                write_file(&path, executable, &first)?;
            }
            pool.recycle(first);
            continue;
        };

        let key = (
            hash.as_ref().try_into().map_err(io::Error::other)?,
            executable,
        );
        let Some(source) = seen.get(&key) else {
            seen.put(key, path);
            continue;
        };

        if streamed {
            // clonefile requires a nonexistent destination. Keep the streamed
            // file as the fallback rather than deleting and re-copying it.
            match effective_dedup.try_share(source, scratch) {
                Ok(()) => fs::rename(scratch, &path)?,
                Err(err) => {
                    if effective_dedup == Deduplication::Reflink && is_reflink_unsupported(&err) {
                        reflink_supported = false;
                    }
                }
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::MetadataExt;

    #[test]
    fn failed_clone_keeps_the_streamed_duplicate() -> io::Result<()> {
        let dir = tempfile::tempdir()?;
        let scratch = dir.path().join("busy");
        fs::write(&scratch, "occupied")?;
        let pool = BufPool::new();
        let (tx, rx) = sync_channel(crate::limits::FILE_BLOCK_QUEUE);
        let bytes = vec![42; BLOCK + 1];
        for name in ["first", "second"] {
            FileJob::queue(
                std::slice::from_ref(&tx),
                &dir.path().join(name),
                true,
                bytes.len() as u64,
                &mut bytes.as_slice(),
                &pool,
            )?;
        }
        drop(tx);
        write_files(rx, Deduplication::Reflink, &scratch, &pool)?;
        let second = dir.path().join("second");
        assert_eq!(fs::read(&second)?, bytes);
        assert_eq!(second.metadata()?.mode() & 0o777, 0o555);
        assert_eq!(fs::read(scratch)?, b"occupied");
        Ok(())
    }
}

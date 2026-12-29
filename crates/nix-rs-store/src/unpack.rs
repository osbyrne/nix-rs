//! Verified, streaming binary cache imports. The unpacker owns the output
//! tree until the decoder, NAR parser, hash checks and all disk jobs succeed.

mod files;
mod share;

use crate::NarInfo;
use files::{write_files, FileJob};
use nix_rs_core::nar::{self, Event};
use ring::digest::{Context, SHA256};
use rustix::fs::{renameat_with, RenameFlags, CWD};
use std::fs;
use std::io::{self, BufReader, Read};
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::mpsc::{sync_channel, Receiver, SyncSender};
use std::thread;

const BLOCK: usize = 128 * 1024;

/// Sharing policy for equal regular files with the same executable bit.
/// Sharing is confined to this import. Unsupported operations fall back to
/// independent files.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Deduplication {
    None,
    Hardlink,
    /// Copy-on-write via APFS clonefile on macOS or FICLONE on Linux.
    #[default]
    Reflink,
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

/// Unpack a binary cache response into an existing, trusted physical store
/// directory, using the base name from verified metadata. Never replaces an
/// existing object. The caller handles store DB registration and references.
///
/// This is a blocking operation. On an async runtime use a blocking worker
/// and a reader with an appropriate transport timeout.
pub fn unpack_nar(
    input: impl Read + Send,
    info: &NarInfo,
    store_dir: &Path,
    dedup: Deduplication,
) -> io::Result<PathBuf> {
    if info.nar_hash.algorithm() != "sha256" {
        return Err(invalid("expected a SHA-256 NarHash"));
    }
    let destination = store_dir.join(info.path.base_name());
    let stage = tempfile::Builder::new()
        .prefix(".nar-")
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir_in(store_dir)?;
    let root = stage.path().join("root");

    thread::scope(|scope| {
        let (tx, rx) = sync_channel(4);
        let decoder =
            thread::Builder::new().spawn_scoped(scope, move || decompress(input, info, tx))?;
        let mut reader = Blocks {
            rx,
            current: Vec::new(),
            offset: 0,
            hash: Context::new(&SHA256),
        };
        let result = restore(&mut reader, &root, dedup);
        // Release a producer blocked on a full queue after a parse/disk error.
        drop(reader.rx);
        decoder
            .join()
            .map_err(|_| io::Error::other("NAR decoder panicked"))??;
        result?;
        if reader.hash.finish().as_ref() != info.nar_hash.as_bytes() {
            return Err(invalid("NarHash mismatch"));
        }
        Ok::<_, io::Error>(())
    })?;

    renameat_with(CWD, &root, CWD, &destination, RenameFlags::NOREPLACE)?;
    Ok(destination)
}

// Account for compressed bytes below the codecs' input buffering. The
// optionally supplied transport hash never substitutes for the signed hash.
struct Transport<R> {
    inner: R,
    size: u64,
    hash: Option<Context>,
}

impl<R: Read> Read for Transport<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(buf)?;
        self.size += n as u64;
        if let Some(hash) = &mut self.hash {
            hash.update(&buf[..n]);
        }
        Ok(n)
    }
}

fn decompress(input: impl Read, info: &NarInfo, tx: SyncSender<Vec<u8>>) -> io::Result<()> {
    let mut transport = Transport {
        inner: input,
        size: 0,
        hash: match info.file_hash.as_ref().map(|h| h.algorithm()) {
            Some("sha256") => Some(Context::new(&SHA256)),
            Some(_) => return Err(invalid("expected a SHA-256 FileHash")),
            None => None,
        },
    };
    let input = BufReader::with_capacity(BLOCK, &mut transport);
    let mut decoder: Box<dyn Read + '_> = match info.compression.as_str() {
        "zstd" => {
            let mut decoder = zstd::Decoder::with_buffer(input)?;
            decoder.window_log_max(27)?;
            Box::new(decoder)
        }
        "xz" => {
            let stream = liblzma::stream::Stream::new_stream_decoder(
                128 << 20,
                liblzma::stream::CONCATENATED,
            )?;
            Box::new(liblzma::bufread::XzDecoder::new_stream(input, stream))
        }
        "none" => Box::new(input),
        _ => return Err(invalid("unsupported NAR compression")),
    };

    // Read through the codec trailer even after NarSize bytes. A truncated
    // checksum or trailing compressed garbage must fail the import.
    let mut remaining = info.nar_size;
    while remaining > 0 {
        let mut block = vec![0; remaining.min(BLOCK as u64) as usize];
        decoder.read_exact(&mut block)?;
        remaining -= block.len() as u64;
        if tx.send(block).is_err() {
            return Ok(()); // the consumer has already failed
        }
    }
    if decoder.read(&mut [0])? != 0 {
        return Err(invalid("NAR exceeds NarSize"));
    }
    drop(decoder);
    if info.file_size.is_some_and(|size| size != transport.size) {
        return Err(invalid("FileSize mismatch"));
    }
    if let (Some(hash), Some(expected)) = (transport.hash, &info.file_hash) {
        if hash.finish().as_ref() != expected.as_bytes() {
            return Err(invalid("FileHash mismatch"));
        }
    }
    Ok(())
}

// Hash whole blocks once, including all tokens, lengths and padding, even
// though the NAR event decoder may read just one byte at a time.
struct Blocks {
    rx: Receiver<Vec<u8>>,
    current: Vec<u8>,
    offset: usize,
    hash: Context,
}

impl Read for Blocks {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.offset == self.current.len() && !buf.is_empty() {
            let Ok(block) = self.rx.recv() else {
                return Ok(0);
            };
            self.hash.update(&block);
            self.current = block;
            self.offset = 0;
        }
        let n = (&self.current[self.offset..]).read(buf)?;
        self.offset += n;
        Ok(n)
    }
}

fn restore(input: &mut dyn Read, root: &Path, dedup: Deduplication) -> io::Result<()> {
    thread::scope(|scope| {
        let (a, rx_a) = sync_channel(8);
        let (b, rx_b) = sync_channel(8);
        // A private clone destination per worker, outside the NAR namespace.
        let stage = root.parent().expect("restore root is inside a staging directory");
        let first = thread::Builder::new()
            .spawn_scoped(scope, move || write_files(rx_a, dedup, &stage.join("share-a")))?;
        let second = thread::Builder::new()
            .spawn_scoped(scope, move || write_files(rx_b, dedup, &stage.join("share-b")))?;
        let writers = [a, b];
        let mut path = root.to_path_buf();
        let result = nar::decode(input, |event| {
            match event {
                Event::Directory => {
                    fs::create_dir(&path)?;
                    return Ok(());
                }
                Event::Entry(name) => {
                    path.push(name);
                    return Ok(());
                }
                Event::EndDirectory => {}
                Event::Symlink(target) => symlink(target, &path)?,
                Event::Regular {
                    executable,
                    size,
                    contents,
                } => {
                    FileJob::queue(&writers, &path, executable, size, contents)?;
                }
            }
            path.pop();
            Ok(())
        });
        drop(writers);
        for writer in [first, second] {
            writer
                .join()
                .map_err(|_| io::Error::other("NAR writer panicked"))??;
        }
        result
    })
}

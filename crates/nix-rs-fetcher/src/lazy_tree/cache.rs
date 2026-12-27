//! Publish uncompressed NARs to a local Nix binary cache, metadata last.

use nix_rs_core::{
    hash::HashAlgorithm, make_fixed_output_path, nar, FileIngestionMethod, Hash, StorePath,
    DEFAULT_STORE_DIR,
};
use std::fs::{self, File};
use std::io::{self, BufWriter, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

#[derive(Clone, Copy, Eq, PartialEq)]
pub(super) struct Archive {
    pub hash: Hash,
    size: u64,
}

struct Tee<'a> {
    output: &'a mut dyn Write,
    digest: &'a mut dyn Write,
    size: &'a mut u64,
}

impl Write for Tee<'_> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.output.write_all(bytes)?;
        self.digest.write_all(bytes)?;
        *self.size += bytes.len() as u64;
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.output.flush()
    }
}

impl Archive {
    pub(super) fn stream(path: &Path, output: &mut dyn Write) -> io::Result<Self> {
        let mut size = 0;
        let hash = HashAlgorithm::Sha256.hash_with(|digest| {
            let mut writer = BufWriter::new(Tee {
                output,
                digest,
                size: &mut size,
            });
            nar::encode(path, &mut writer)?;
            writer.flush()
        })?;
        Ok(Self { hash, size })
    }

    fn url(&self) -> String {
        format!("nar/{}.nar", self.hash.to_base32())
    }

    fn narinfo(&self, path: &StorePath) -> String {
        let hash = self.hash.to_base32();
        let size = self.size;
        let url = self.url();
        format!(
            "StorePath: {path}\n\
                 URL: {url}\n\
                 Compression: none\n\
                 FileHash: sha256:{hash}\n\
                 FileSize: {size}\n\
                 NarHash: sha256:{hash}\n\
                 NarSize: {size}\n\
                 References: \n\
                 CA: fixed:r:sha256:{hash}\n"
        )
    }

    fn present(&self, dir: &Path) -> io::Result<bool> {
        match dir.join(self.url()).symlink_metadata() {
            Ok(meta) if meta.is_file() && meta.len() == self.size => Ok(true),
            Ok(_) => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid cached NAR",
            )),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
            Err(e) => Err(e),
        }
    }
}

// Link a completed file into place without replacing another writer's result.
struct Pending {
    path: PathBuf,
    file: File,
}

impl Pending {
    fn new(dir: &Path) -> io::Result<Self> {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        loop {
            let id = NEXT.fetch_add(1, Ordering::Relaxed);
            let path = dir.join(format!(".lazy-{}-{id}", std::process::id()));
            match File::create_new(&path) {
                Ok(file) => return Ok(Self { path, file }),
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(e),
            }
        }
    }

    fn publish(&self, dest: &Path) -> io::Result<()> {
        match fs::hard_link(&self.path, dest) {
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => Ok(()),
            result => result,
        }
    }
}

impl Drop for Pending {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

fn publish_metadata(path: &Path, data: &str) -> io::Result<()> {
    if !path.try_exists()? {
        let mut tmp = Pending::new(path.parent().unwrap())?;
        tmp.file.write_all(data.as_bytes())?;
        tmp.publish(path)?;
    }
    let meta = path.symlink_metadata()?;
    if !meta.is_file() || meta.len() != data.len() as u64 || fs::read(path)? != data.as_bytes() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "conflicting cache metadata",
        ));
    }
    Ok(())
}

pub(super) fn ingest(
    dir: &Path,
    source: &Path,
    name: &str,
    cached: Option<Archive>,
) -> io::Result<(StorePath, Archive)> {
    let store_path = |hash: &Hash| {
        make_fixed_output_path(
            DEFAULT_STORE_DIR,
            name,
            FileIngestionMethod::Recursive,
            hash,
        )
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))
    };
    // Validate the name before doing any work on a potentially large source.
    store_path(&Hash::Sha256([0; 32]))?;
    publish_metadata(
        &dir.join("nix-cache-info"),
        &format!("StoreDir: {DEFAULT_STORE_DIR}\n"),
    )?;
    let nar_dir = dir.join("nar");
    fs::create_dir_all(&nar_dir)?;
    if !nar_dir.symlink_metadata()?.is_dir() {
        return Err(io::ErrorKind::NotADirectory.into());
    }
    let archive = match cached {
        Some(archive) if archive.present(dir)? => archive,
        _ => {
            let mut tmp = Pending::new(&nar_dir)?;
            let archive = Archive::stream(source, &mut tmp.file)?;
            if cached.is_some_and(|prior| prior != archive) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "source changed during evaluation",
                ));
            }
            tmp.publish(&dir.join(archive.url()))?;
            if !archive.present(dir)? {
                return Err(io::ErrorKind::NotFound.into());
            }
            archive
        }
    };
    let path = store_path(&archive.hash)?;
    publish_metadata(
        &dir.join(format!("{}.narinfo", path.hash_part())),
        &archive.narinfo(&path),
    )?;
    Ok((path, archive))
}

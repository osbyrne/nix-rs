//! Shared by the NAR writers and CAS materializer after content and mode match.

use super::Deduplication;
use std::fs::{self, File};
use std::io;
use std::path::Path;

impl Deduplication {
    /// Create a new directory entry exclusively. Callers retain the original
    /// data for filesystems that cannot share it.
    pub(crate) fn try_share(self, source: &Path, destination: &Path) -> io::Result<()> {
        match self {
            Self::Hardlink => fs::hard_link(source, destination),
            Self::Reflink => reflink(&File::open(source)?, destination),
            Self::None => Err(io::ErrorKind::Unsupported.into()),
        }
    }
}

#[cfg(target_os = "macos")]
fn reflink(input: &File, destination: &Path) -> io::Result<()> {
    use rustix::fs::{fclonefileat, CloneFlags, CWD};

    // APFS creates the independent inode atomically, including the source
    // mode. Keep ownership local even if the importer runs as root.
    fclonefileat(input, CWD, destination, CloneFlags::NOOWNERCOPY).map_err(Into::into)
}

#[cfg(target_os = "linux")]
fn reflink(input: &File, destination: &Path) -> io::Result<()> {
    let mode = input.metadata()?.permissions();
    let output = File::create_new(destination)?;
    let result = rustix::fs::ioctl_ficlone(&output, input)
        .map_err(io::Error::from)
        .and_then(|()| output.set_permissions(mode));
    if result.is_err() {
        fs::remove_file(destination)?;
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    #[test]
    fn sharing_never_replaces_an_existing_destination() -> io::Result<()> {
        let dir = tempfile::tempdir()?;
        let source = dir.path().join("source");
        let dest = dir.path().join("dest");
        fs::write(&source, "input")?;
        fs::write(&dest, "original")?;
        for policy in [Deduplication::Hardlink, Deduplication::Reflink] {
            assert!(policy.try_share(&source, &dest).is_err());
            assert_eq!(fs::read(&dest)?, b"original");
        }
        Ok(())
    }

    #[test]
    fn clone_preserves_mode_and_isolates_writes_on_supported_volumes() -> io::Result<()> {
        let dir = tempfile::tempdir()?;
        let source = dir.path().join("source");
        let dest = dir.path().join("dest");
        fs::write(&source, b"immutable")?;
        fs::set_permissions(&source, fs::Permissions::from_mode(0o555))?;
        match Deduplication::Reflink.try_share(&source, &dest) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::Unsupported => return Ok(()),
            #[cfg(target_os = "linux")]
            Err(e) if e.raw_os_error() == Some(rustix::io::Errno::NOTTY.raw_os_error()) => {
                return Ok(());
            }
            Err(e) => return Err(e),
        }
        assert_ne!(source.metadata()?.ino(), dest.metadata()?.ino());
        assert_eq!(dest.metadata()?.mode() & 0o777, 0o555);
        assert_eq!(fs::read(&dest)?, b"immutable");
        fs::set_permissions(&dest, fs::Permissions::from_mode(0o644))?;
        fs::write(&dest, b"private")?;
        assert_eq!(fs::read(&source)?, b"immutable");
        assert_eq!(source.metadata()?.mode() & 0o777, 0o555);
        Ok(())
    }
}

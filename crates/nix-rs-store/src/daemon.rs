//! Foreground multi-user store service over the Nix serve protocol.
//! The store root and write policy are fixed by the operator at startup.
pub use crate::ssh_serve::PathQuery;
use crate::ssh_serve::{serve_session, ServeClient, ServeStore};
use crate::DEFAULT_STATE_DIR;
use rustix::process::geteuid;
use std::env;
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufReader, BufWriter};
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::net::{SocketAddr, UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::{mpsc, Arc, Mutex};
use std::thread;
use std::time::Duration;

const WORKERS: usize = 16;
const TIMEOUT: Duration = Duration::from_secs(30);

pub type Client = ServeClient<BufReader<UnixStream>, BufWriter<UnixStream>>;

pub fn configured_socket() -> Option<PathBuf> {
    env::var_os("NIX_RS_DAEMON_SOCKET")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
}

pub fn default_socket() -> PathBuf {
    configured_socket().unwrap_or_else(|| {
        env::var_os("NIX_STATE_DIR")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(DEFAULT_STATE_DIR))
            .join("nix-rs-daemon/socket")
    })
}

pub fn connect(socket: &Path) -> Result<Client, String> {
    let stream = UnixStream::connect(socket)
        .map_err(|e| format!("connecting to nix-rs daemon at '{}': {e}", socket.display()))?;
    configure(&stream).map_err(|e| e.to_string())?;
    let read = stream.try_clone().map_err(|e| e.to_string())?;
    ServeClient::handshake(BufReader::new(read), BufWriter::new(stream))
}

fn configure(stream: &UnixStream) -> io::Result<()> {
    stream.set_read_timeout(Some(TIMEOUT))?;
    stream.set_write_timeout(Some(TIMEOUT))
}

// Serialize stale-socket recovery across restarts. Never remove an active
// listener, a symlink, another user's socket or a non-socket file.
fn bind(path: &Path) -> io::Result<(UnixListener, File)> {
    SocketAddr::from_pathname(path)?;
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o750)
        .create(parent)?;
    let dir = parent.symlink_metadata()?;
    if !dir.is_dir() || dir.uid() != geteuid().as_raw() || dir.mode() & 0o022 != 0 {
        return Err(io::Error::other(
            "socket directory must be owned by the daemon user and writable only by that user",
        ));
    }
    let mut name = path.as_os_str().to_owned();
    name.push(".lock");
    let lock = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .custom_flags(rustix::fs::OFlags::NOFOLLOW.bits() as i32)
        .mode(0o600)
        .open(name)?;
    lock.try_lock()
        .map_err(|e| io::Error::other(format!("daemon socket locked: {e}")))?;
    match path.symlink_metadata() {
        Ok(meta) if meta.file_type().is_socket() && meta.uid() == geteuid().as_raw() => {
            match UnixStream::connect(path) {
                Err(e) if e.kind() == io::ErrorKind::ConnectionRefused => fs::remove_file(path)?,
                _ => return Err(io::Error::from(io::ErrorKind::AddrInUse)),
            }
        }
        Ok(_) => return Err(io::Error::from(io::ErrorKind::AlreadyExists)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    // Set permissions before making the socket visible to clients, regardless
    // of the service manager's umask. hard_link refuses to replace a file.
    let private = tempfile::Builder::new()
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir_in(parent)?;
    let staged = private.path().join("s");
    let listener = UnixListener::bind(&staged)?;
    fs::set_permissions(&staged, fs::Permissions::from_mode(0o660))?;
    fs::hard_link(staged, path)?;
    Ok((listener, lock))
}

fn session(stream: UnixStream, store: &ServeStore, write: bool) -> Result<(), String> {
    configure(&stream).map_err(|e| e.to_string())?;
    #[cfg(target_os = "linux")]
    let write = write
        && rustix::net::sockopt::socket_peercred(&stream)
            .map_err(|e| e.to_string())?
            .uid
            == geteuid();
    serve_session(
        store,
        write,
        &mut BufReader::new(&stream),
        &mut BufWriter::new(&stream),
    )
}

/// Serve up to 16 simultaneous clients with bounded queuing. Idle peers time
/// out. A malformed request ends only its own session.
pub fn run(socket: &Path, root: Option<&Path>, store_dir: &str, write: bool) -> Result<(), String> {
    if write && !cfg!(target_os = "linux") {
        return Err("--write requires Linux peer credentials".into());
    }
    let store = Arc::new(ServeStore::open(root, store_dir, write)?);
    let (listener, _lock) =
        bind(socket).map_err(|e| format!("binding daemon socket '{}': {e}", socket.display()))?;
    let (send, receive) = mpsc::sync_channel(WORKERS);
    let receive = Arc::new(Mutex::new(receive));
    for _ in 0..WORKERS {
        let receive = Arc::clone(&receive);
        let store = Arc::clone(&store);
        thread::Builder::new()
            .spawn(move || loop {
                let next = receive.lock().unwrap().recv();
                let Ok(stream) = next else { break };
                if let Err(e) = session(stream, &store, write) {
                    eprintln!("nix-rs daemon: {e}");
                }
            })
            .map_err(|e| format!("starting daemon worker: {e}"))?;
    }
    for stream in listener.incoming() {
        match stream {
            Ok(stream) => send.send(stream).map_err(|_| "daemon workers stopped")?,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(format!("accepting daemon client: {e}")),
        }
    }
    Ok(())
}

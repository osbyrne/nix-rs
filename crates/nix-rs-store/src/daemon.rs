//! Foreground multi-user store service over the Nix serve protocol.
//! The store root and write policy are fixed by the operator at startup.
//! Enforces both per-I/O timeouts and total per-session wall-clock deadlines
//! so slow-loris peers cannot pin worker threads indefinitely.

pub use crate::ssh_serve::PathQuery;
use crate::ssh_serve::{serve_session_with_limits, ServeClient, ServeLimits, ServeStore};
use crate::DEFAULT_STATE_DIR;
use rustix::process::geteuid;
use std::env;
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufReader, BufWriter, Read, Write};
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::net::{SocketAddr, UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::{mpsc, Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

const DEFAULT_WORKERS: usize = 16;
const DEFAULT_IO_TIMEOUT: Duration = Duration::from_secs(30);
const DEFAULT_SESSION_TIMEOUT: Duration = Duration::from_secs(300);

pub type Client = ServeClient<BufReader<UnixStream>, BufWriter<UnixStream>>;

/// Configuration for the foreground `nix-rs daemon` Unix socket server.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DaemonConfig {
    /// Fixed number of worker threads handling concurrent client sessions.
    pub workers: usize,
    /// Per-syscall read/write timeout.
    pub io_timeout: Duration,
    /// Hard wall-clock deadline for an entire client session (defends against
    /// slow-loris peers trickling bytes faster than `io_timeout`).
    pub session_timeout: Duration,
    /// Wire-protocol and NAR decoding bounds applied to each session.
    pub limits: ServeLimits,
}

impl Default for DaemonConfig {
    fn default() -> Self {
        Self {
            workers: DEFAULT_WORKERS,
            io_timeout: DEFAULT_IO_TIMEOUT,
            session_timeout: DEFAULT_SESSION_TIMEOUT,
            limits: ServeLimits::default(),
        }
    }
}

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
    configure(&stream, DEFAULT_IO_TIMEOUT).map_err(|e| e.to_string())?;
    let read = stream.try_clone().map_err(|e| e.to_string())?;
    ServeClient::handshake(BufReader::new(read), BufWriter::new(stream))
}

fn configure(stream: &UnixStream, timeout: Duration) -> io::Result<()> {
    stream.set_read_timeout(Some(timeout))?;
    stream.set_write_timeout(Some(timeout))
}

/// Wrapper around `&UnixStream` that enforces a hard total session deadline on
/// every `read` and `write`, shrinking socket timeouts as the deadline nears.
struct DeadlineStream<'a> {
    stream: &'a UnixStream,
    io_timeout: Duration,
    deadline: Instant,
}

impl<'a> DeadlineStream<'a> {
    fn new(stream: &'a UnixStream, io_timeout: Duration, deadline: Instant) -> Self {
        Self {
            stream,
            io_timeout,
            deadline,
        }
    }

    fn remaining_timeout(&self) -> io::Result<Duration> {
        let now = Instant::now();
        if now >= self.deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "daemon session exceeded total timeout",
            ));
        }
        let rem = self.deadline.saturating_duration_since(now);
        Ok(rem.min(self.io_timeout).max(Duration::from_millis(1)))
    }
}

impl Read for DeadlineStream<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let timeout = self.remaining_timeout()?;
        self.stream.set_read_timeout(Some(timeout))?;
        let mut s = self.stream;
        let res = s.read(buf);
        if Instant::now() >= self.deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "daemon session exceeded total timeout",
            ));
        }
        res
    }
}

impl Write for DeadlineStream<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let timeout = self.remaining_timeout()?;
        self.stream.set_write_timeout(Some(timeout))?;
        let mut s = self.stream;
        let res = s.write(buf);
        if Instant::now() >= self.deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "daemon session exceeded total timeout",
            ));
        }
        res
    }

    fn flush(&mut self) -> io::Result<()> {
        let _ = self.remaining_timeout()?;
        let mut s = self.stream;
        s.flush()
    }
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

fn session(
    stream: UnixStream,
    store: &ServeStore,
    write: bool,
    config: &DaemonConfig,
) -> Result<(), String> {
    configure(&stream, config.io_timeout).map_err(|e| e.to_string())?;
    #[cfg(target_os = "linux")]
    let write = write
        && rustix::net::sockopt::socket_peercred(&stream)
            .map_err(|e| e.to_string())?
            .uid
            == geteuid();
    let deadline = Instant::now() + config.session_timeout;
    let mut reader = BufReader::new(DeadlineStream::new(&stream, config.io_timeout, deadline));
    let mut writer = BufWriter::new(DeadlineStream::new(&stream, config.io_timeout, deadline));
    serve_session_with_limits(store, write, &config.limits, &mut reader, &mut writer)
}

/// Serve up to 16 simultaneous clients with bounded queuing, per-I/O timeouts,
/// and total session deadlines. A malformed request ends only its own session.
pub fn run(socket: &Path, root: Option<&Path>, store_dir: &str, write: bool) -> Result<(), String> {
    run_with_config(socket, root, store_dir, write, DaemonConfig::default())
}

/// Run the foreground daemon with explicit [`DaemonConfig`] (timeouts, worker
/// count, and wire limits).
pub fn run_with_config(
    socket: &Path,
    root: Option<&Path>,
    store_dir: &str,
    write: bool,
    config: DaemonConfig,
) -> Result<(), String> {
    if write && !cfg!(target_os = "linux") {
        return Err("--write requires Linux peer credentials".into());
    }
    let workers = config.workers.clamp(1, crate::limits::DAEMON_WORKERS);
    let store = Arc::new(ServeStore::open(root, store_dir, write)?);
    let (listener, _lock) =
        bind(socket).map_err(|e| format!("binding daemon socket '{}': {e}", socket.display()))?;
    let (send, receive) = mpsc::sync_channel(workers);
    let receive = Arc::new(Mutex::new(receive));
    for _ in 0..workers {
        let receive = Arc::clone(&receive);
        let store = Arc::clone(&store);
        thread::Builder::new()
            .spawn(move || loop {
                let next = receive
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .recv();
                let Ok(stream) = next else { break };
                if let Err(e) = session(stream, &store, write, &config) {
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ssh_serve::{SERVE_MAGIC_1, SERVE_PROTOCOL_VERSION};
    use nix_rs_core::DEFAULT_STORE_DIR;

    #[test]
    fn slow_loris_peer_terminated_by_total_session_timeout() {
        let tmp = tempfile::tempdir().unwrap();
        let store = ServeStore::open(Some(tmp.path()), DEFAULT_STORE_DIR, false).unwrap();
        let (server_end, mut client_end) = UnixStream::pair().unwrap();

        let cfg = DaemonConfig {
            workers: 1,
            io_timeout: Duration::from_secs(5),
            session_timeout: Duration::from_millis(120),
            limits: ServeLimits::default(),
        };

        let handle = thread::spawn(move || session(server_end, &store, false, &cfg));

        // Trickle handshake bytes every 25 ms — well below `io_timeout` (5s),
        // so only the total `session_timeout` (120ms) can cut off the peer.
        let mut payload = Vec::new();
        payload.extend_from_slice(&SERVE_MAGIC_1.to_le_bytes());
        payload.extend_from_slice(&SERVE_PROTOCOL_VERSION.to_le_bytes());
        for byte in payload {
            if client_end.write_all(&[byte]).is_err() {
                break;
            }
            thread::sleep(Duration::from_millis(25));
        }

        let err = handle.join().unwrap().unwrap_err();
        assert!(
            err.contains("total timeout") || err.contains("timed out") || err.contains("TimedOut"),
            "expected session timeout error, got: {err}"
        );
    }
}

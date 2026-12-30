//! Audited safe wrapper around POSIX `getrusage(2)` for CPU and peak RSS telemetry.

/// Snapshot of process user + system CPU time and peak resident set size.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResourceUsage {
    /// Total user + system CPU time in microseconds.
    pub cpu_us: i64,
    /// Peak resident set size in KiB.
    pub peak_rss_kib: i64,
}

/// Query resource usage for the current process (`RUSAGE_SELF`) and its
/// waited-for child processes (`RUSAGE_CHILDREN`).
pub fn self_and_children_usage() -> Option<(ResourceUsage, ResourceUsage)> {
    Some((query(libc::RUSAGE_SELF)?, query(libc::RUSAGE_CHILDREN)?))
}

fn query(who: libc::c_int) -> Option<ResourceUsage> {
    let mut usage = std::mem::MaybeUninit::<libc::rusage>::zeroed();
    // SAFETY: `who` is a valid `RUSAGE_*` constant (`RUSAGE_SELF` or
    // `RUSAGE_CHILDREN`), `usage` points to a properly aligned writable
    // `libc::rusage` struct, and `assume_init()` is only called when
    // `getrusage` returns `0` (indicating full initialization).
    let usage = unsafe {
        if libc::getrusage(who, usage.as_mut_ptr()) != 0 {
            return None;
        }
        usage.assume_init()
    };
    #[allow(clippy::unnecessary_cast)] // timeval widths differ on Darwin and 32-bit Linux.
    let micros = |t: libc::timeval| (t.tv_sec as i64) * 1_000_000 + t.tv_usec as i64;
    let cpu_us = micros(usage.ru_utime) + micros(usage.ru_stime);
    let peak_rss_kib = usage.ru_maxrss as i64;
    #[cfg(target_os = "macos")]
    let peak_rss_kib = peak_rss_kib / 1024;
    Some(ResourceUsage {
        cpu_us,
        peak_rss_kib,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn queries_self_and_children_usage() {
        let (self_u, children_u) = self_and_children_usage().expect("getrusage should succeed");
        assert!(self_u.cpu_us >= 0);
        assert!(self_u.peak_rss_kib >= 0);
        assert!(children_u.cpu_us >= 0);
        assert!(children_u.peak_rss_kib >= 0);
    }
}

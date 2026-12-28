//! Compare native output with the bootstrap process as it is produced.

use crate::native;
use std::ffi::OsString;
use std::io::{self, BufRead, BufReader, Write};
use std::path::Path;
use std::process::{Command, Stdio};

struct Verifier<R, W> {
    reference: R,
    output: W,
    offset: u64,
    mismatch: bool,
}

impl<R: BufRead, W: Write> Write for Verifier<R, W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let expected = self.reference.fill_buf()?;
        let n = expected.len().min(buf.len());
        if n == 0 || expected[..n] != buf[..n] {
            self.mismatch = true;
            return Err(io::Error::other("shadow stdout mismatch"));
        }
        self.output.write_all(&buf[..n])?;
        self.reference.consume(n);
        self.offset += n as u64;
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.output.flush()
    }
}

pub fn verify(
    command: native::Command,
    nix: &Path,
    args: &[OsString],
    out: &mut dyn Write,
) -> Result<(), String> {
    let mut child = Command::new(nix)
        .args(args)
        // The native reader relays --stdin installables to the reference.
        .stdin(if matches!(
            command,
            native::Command::DerivationShow | native::Command::PathInfo | native::Command::Copy
        ) {
            Stdio::piped()
        } else {
            Stdio::inherit()
        })
        .stdout(Stdio::piped())
        .spawn()
        .map_err(|e| format!("failed to start shadow bootstrap: {e}"))?;
    let mut verifier = Verifier {
        reference: BufReader::new(child.stdout.take().unwrap()),
        output: out,
        offset: 0,
        mismatch: false,
    };
    let result = command.run(args, &mut verifier, false, child.stdin.take());
    // Check for extra reference bytes even if native execution failed. Close the
    // pipe before waiting so a mismatching producer cannot block on a full pipe.
    let eof = verifier.reference.fill_buf().map(|bytes| bytes.is_empty());
    drop(verifier.reference);
    let status = child
        .wait()
        .map_err(|e| format!("shadow bootstrap wait: {e}"))?;
    if verifier.mismatch || !eof.map_err(|e| e.to_string())? {
        return Err(format!(
            "shadow stdout mismatch at or after byte {}",
            verifier.offset
        ));
    }
    let code = i32::from(result.is_err());
    if status.code() != Some(code) {
        return Err(format!(
            "shadow exit mismatch: native {code}, bootstrap {status}"
        ));
    }
    result
}

// The verifier is the only parent of a single bootstrap child. Their wall
// times overlap, so compare CPU time and peak resident memory after wait().
pub fn resource_fields() -> Option<String> {
    let (native, bootstrap) = nix_rs_build::rusage::self_and_children_usage()?;
    Some(format!(
        ",\"cpu_delta_us\":{},\"peak_rss_delta_kib\":{}",
        native.cpu_us - bootstrap.cpu_us,
        native.peak_rss_kib - bootstrap.peak_rss_kib
    ))
}

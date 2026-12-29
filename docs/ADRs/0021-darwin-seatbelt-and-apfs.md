# ADR 0021 — macOS Seatbelt and APFS file cloning

## Context

On Apple Silicon, builders share the host filesystem namespace. Until P7-01,
macOS used the disabled sandbox by default. NAR import and CAS materialization
each had a separate implementation of the same clone operation.

## Decision

Native macOS builds default to `SandboxMode::DarwinSeatbelt`. The scheduler runs
`/usr/bin/sandbox-exec -f PROFILE BUILDER ARGS...` with a scrubbed environment.
It passes the absolute builder and its arguments directly to the launcher.
The profile lives in the private job directory outside writable build paths.
A file keeps large input closures out of the argument list. Failure to create,
load or apply the profile fails the build. The launcher is a
[deprecated macOS utility](https://man.freebsd.org/cgi/man.cgi?manpath=macOS+13.6.5&query=sandbox-exec&sektion=1),
so its availability is a runtime dependency. Only an explicit opt-out such
as `--no-sandbox` selects `Disabled`. Linux retains its namespace default.

The version 1 profile denies operations by default.

- The builder can fork, signal processes in its sandbox and read selected
  system libraries, runtime data and devices. Automatic shell discovery
  permits the system shell and its macOS implementations.
- Each physical input closure entry gets read and execution access.
  Directories use subtree rules. Files and symlinks use literal rules.
  Resolving only the parent avoids granting a symlink's destination.
  Ancestors get metadata access. The builder name grants no extra access.
- The private build directory and individual declared staged outputs are
  writable. The staging parent remains protected. Explicit sandbox mappings
  honor the caller's read-only flag and require identical absolute source
  and target paths. Dynamic paths must be representable as UTF-8. Quoting
  escapes backslashes and double quotes and rejects control characters.
- IP networking, DNS and trust service access are enabled only for fixed
  outputs when the scheduler permits networking. The CLI disables this
  permission with `--offline`. Setuid and setgid writes remain denied.

The staged runner shares log capture, process groups, cancellation, timeouts,
`passAsFile`, structured attributes and cleanup with explicit unsandboxed builds.
After success the scheduler verifies and registers outputs as on Linux. Exclusive
publication uses the Darwin equivalent of `RENAME_NOREPLACE`, `RENAME_EXCL`.

## Consequences

Seatbelt supplies access control in the host namespace. It cannot bind-mount
another store at `/nix/store` or provide a virtual `/build`. Builders should use
`NIX_BUILD_TOP`, `TMPDIR` and output variables. Paths embedded in arguments,
scripts and binaries must already resolve on the host. The runner does not
rewrite references to temporary paths embedded in output contents. This limits
relocated stores and packages that embed their build-time output prefix.

The default reflink policy shares the same safe Rust implementation for NAR and
CAS files of matching content and executable mode. macOS uses the descriptor
form of [clonefile](https://raw.githubusercontent.com/apple-oss-distributions/xnu/main/bsd/man/man2/clonefile.2)
with `CLONE_NOOWNERCOPY`. Linux uses `FICLONE`. Both preserve independent
inodes. Hardlinks remain opt-in. A streamed duplicate stays in place until a
worker successfully creates a shared entry outside the NAR tree and renames
it over the duplicate. Failed sharing keeps the original bytes. Small files
and CAS entries fall back to writing their data normally.

## Verification

The profile and launch arguments are unit-tested on both platforms. On macOS,
`forge test -p nix-rs-build` also launches ordinary and fixed-output builds and
checks protected host files, read-only inputs, logs, publication and teardown.
Run `forge test -p nix-rs-store --lib unpack::` with `TMPDIR` on APFS to exercise
clone creation, independent writes, mode preservation and failure recovery.
Cross-compilation alone cannot validate kernel enforcement or APFS behavior.

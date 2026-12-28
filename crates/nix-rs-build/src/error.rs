//! Error types for derivation DAG scheduling, Linux sandboxing, and output verification.

use nix_rs_core::StorePath;
use std::fmt;
use std::io;
use std::time::Duration;

/// Result alias for build operations.
pub type BuildResult<T> = Result<T, BuildError>;

/// Errors produced during derivation loading, DAG scheduling, sandbox execution,
/// or output verification.
#[derive(Debug)]
pub enum BuildError {
    Io {
        context: String,
        source: io::Error,
    },
    DerivationLoad {
        path: StorePath,
        reason: String,
    },
    CycleDetected {
        cycle: Vec<StorePath>,
    },
    UnsupportedDerivation {
        drv_path: StorePath,
        reason: String,
    },
    MissingInput {
        drv_path: StorePath,
        input: StorePath,
    },
    SandboxSetup {
        drv_path: StorePath,
        reason: String,
    },
    BuilderFailed {
        drv_path: StorePath,
        exit_code: Option<i32>,
        signal: Option<i32>,
        log: String,
    },
    TimedOut {
        drv_path: StorePath,
        timeout: Duration,
        silent: bool,
        log: String,
    },
    MissingOutput {
        drv_path: StorePath,
        output: String,
        path: StorePath,
    },
    InvalidOutput {
        drv_path: StorePath,
        output: String,
        reason: String,
    },
    OutputHashMismatch {
        drv_path: StorePath,
        output: String,
        expected: String,
        actual: String,
    },
    DisallowedReference {
        drv_path: StorePath,
        output: String,
        reference: StorePath,
    },
    Store(String),
    Cancelled {
        drv_path: StorePath,
    },
    Multiple(Vec<(StorePath, BuildError)>),
}

impl BuildError {
    pub fn io(context: impl Into<String>, source: io::Error) -> Self {
        Self::Io {
            context: context.into(),
            source,
        }
    }
}

impl fmt::Display for BuildError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io { context, source } => write!(f, "{context}: {source}"),
            Self::DerivationLoad { path, reason } => {
                write!(f, "failed to load derivation '{path}': {reason}")
            }
            Self::CycleDetected { cycle } => {
                let chain: Vec<&str> = cycle.iter().map(StorePath::as_str).collect();
                write!(f, "cyclic derivation dependency detected: {}", chain.join(" -> "))
            }
            Self::UnsupportedDerivation { drv_path, reason } => {
                write!(f, "unsupported derivation '{drv_path}': {reason}")
            }
            Self::MissingInput { drv_path, input } => {
                write!(
                    f,
                    "derivation '{drv_path}' requires missing input store path '{input}'"
                )
            }
            Self::SandboxSetup { drv_path, reason } => {
                write!(f, "sandbox setup failed for '{drv_path}': {reason}")
            }
            Self::BuilderFailed {
                drv_path,
                exit_code,
                signal,
                log,
            } => {
                match (exit_code, signal) {
                    (Some(code), _) => {
                        write!(f, "builder for '{drv_path}' failed with exit code {code}")
                    }
                    (_, Some(sig)) => {
                        write!(f, "builder for '{drv_path}' killed by signal {sig}")
                    }
                    (None, None) => write!(f, "builder for '{drv_path}' failed"),
                }?;
                if !log.is_empty() {
                    let tail = last_lines(log, 20);
                    write!(f, "\nlast build log lines:\n{tail}")?;
                }
                Ok(())
            }
            Self::TimedOut {
                drv_path,
                timeout,
                silent,
                log,
            } => {
                if *silent {
                    write!(
                        f,
                        "builder for '{drv_path}' timed out after {}ms of silence",
                        timeout.as_millis()
                    )?;
                } else {
                    write!(
                        f,
                        "builder for '{drv_path}' timed out after {}ms",
                        timeout.as_millis()
                    )?;
                }
                if !log.is_empty() {
                    let tail = last_lines(log, 10);
                    write!(f, "\nlast build log lines:\n{tail}")?;
                }
                Ok(())
            }
            Self::MissingOutput {
                drv_path,
                output,
                path,
            } => write!(
                f,
                "builder for '{drv_path}' failed to produce output '{output}' at '{path}'"
            ),
            Self::InvalidOutput {
                drv_path,
                output,
                reason,
            } => write!(
                f,
                "invalid output '{output}' produced by '{drv_path}': {reason}"
            ),
            Self::OutputHashMismatch {
                drv_path,
                output,
                expected,
                actual,
            } => write!(
                f,
                "hash mismatch in fixed-output derivation '{drv_path}' output '{output}':\n  specified: {expected}\n  got:       {actual}"
            ),
            Self::DisallowedReference {
                drv_path,
                output,
                reference,
            } => write!(
                f,
                "output '{output}' of '{drv_path}' is not allowed to refer to '{reference}'"
            ),
            Self::Store(msg) => write!(f, "store error: {msg}"),
            Self::Cancelled { drv_path } => write!(f, "build of '{drv_path}' was cancelled"),
            Self::Multiple(errors) => {
                writeln!(f, "{} derivation build(s) failed:", errors.len())?;
                for (drv, err) in errors {
                    writeln!(f, "  - {drv}: {err}")?;
                }
                Ok(())
            }
        }
    }
}

impl std::error::Error for BuildError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io { source, .. } => Some(source),
            _ => None,
        }
    }
}

fn last_lines(text: &str, max_lines: usize) -> String {
    let lines: Vec<&str> = text.lines().collect();
    let start = lines.len().saturating_sub(max_lines);
    lines[start..].join("\n")
}

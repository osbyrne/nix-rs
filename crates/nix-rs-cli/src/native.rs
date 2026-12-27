//! The native subset of the hash and nar command groups.

use std::ffi::OsString;
use std::fs::File;
use std::io::{self, Write};
use std::path::Path;

use nix_rs_core::{hash::HashAlgorithm, nar, FileIngestionMethod};

#[derive(Clone, Copy, PartialEq)]
pub enum Command {
    HashFile,
    HashPath,
    Pack,
}

#[derive(Clone, Copy)]
enum Format {
    Sri,
    Base16,
    Base32,
    Base64,
}

impl Command {
    pub fn identify(args: &[OsString]) -> Option<Self> {
        let group = super::command_index(args)?;
        let tail = &args[group + 1..];
        let op = super::command_index(tail)?;
        match (args[group].to_str()?, tail[op].to_str()?) {
            ("hash", "file") => Some(Self::HashFile),
            ("hash", "path") => Some(Self::HashPath),
            ("nar", "pack" | "dump-path") => Some(Self::Pack),
            _ => None,
        }
    }

    pub fn run(self, args: &[OsString], out: &mut dyn Write) -> Result<(), String> {
        let mut algo = HashAlgorithm::Sha256;
        let mut format = Format::Sri;
        let mut method = if self == Self::HashFile {
            FileIngestionMethod::Flat
        } else {
            FileIngestionMethod::Recursive
        };
        let mut paths = Vec::new();
        let mut words = 0;
        let mut args = args.iter();
        while let Some(arg) = args.next() {
            if arg == "--" {
                paths.extend(args.map(Path::new));
                break;
            }
            if !arg.as_encoded_bytes().starts_with(b"-") {
                if words < 2 {
                    words += 1; // group and operation, already identified
                } else {
                    paths.push(Path::new(arg));
                }
                continue;
            }
            let flag = arg.to_str().ok_or("invalid flag")?;
            let mut value = || {
                args.next()
                    .and_then(|v| v.to_str())
                    .ok_or_else(|| format!("missing value for {flag}"))
            };
            match flag {
                "--help" => {
                    let usage = match self {
                        Self::HashFile => "hash file [--type sha256|sha512] [--sri|--base16|--base32|--base64] paths...",
                        Self::HashPath => "hash path [--algo sha256|sha512] [--mode nar|flat] [--format sri|base16|nix32|base64] paths...",
                        Self::Pack => "nar pack|dump-path path",
                    };
                    return writeln!(out, "Usage: nix-rs {usage}").map_err(|e| e.to_string());
                }
                "--version" => {
                    return writeln!(out, "nix-rs {}", super::VERSION).map_err(|e| e.to_string())
                }
                "--type" if self != Self::Pack => algo = algorithm(value()?)?,
                "--algo" if self == Self::HashPath => algo = algorithm(value()?)?,
                "--mode" if self == Self::HashPath => {
                    method = match value()? {
                        "nar" => FileIngestionMethod::Recursive,
                        "flat" => FileIngestionMethod::Flat,
                        other => return Err(format!("unknown ingestion method '{other}'")),
                    }
                }
                "--format" if self == Self::HashPath => {
                    format = match value()? {
                        "sri" => Format::Sri,
                        "base16" => Format::Base16,
                        "nix32" | "base32" => Format::Base32,
                        "base64" => Format::Base64,
                        other => return Err(format!("unknown hash format '{other}'")),
                    }
                }
                "--sri" if self != Self::Pack => format = Format::Sri,
                "--base16" if self != Self::Pack => format = Format::Base16,
                "--base32" if self != Self::Pack => format = Format::Base32,
                "--base64" if self != Self::Pack => format = Format::Base64,
                _ => {
                    let count = super::global_arity(flag)
                        .ok_or_else(|| format!("unrecognised flag '{flag}'"))?;
                    for _ in 0..count {
                        value()?;
                    }
                }
            }
        }

        if self == Self::Pack {
            let [path] = paths.as_slice() else {
                return Err("nar pack expects exactly one path".into());
            };
            return nar::encode(path, out).map_err(|e| format!("{}: {e}", path.display()));
        }
        for path in paths {
            let hash = algo
                .hash_with(|sink| match method {
                    FileIngestionMethod::Flat => io::copy(&mut File::open(path)?, sink).map(|_| ()),
                    FileIngestionMethod::Recursive => nar::encode(path, sink),
                })
                .map_err(|e| format!("{}: {e}", path.display()))?;
            let text = match format {
                Format::Sri => hash.to_sri(),
                Format::Base16 => hash.to_hex(),
                Format::Base32 => hash.to_base32(),
                Format::Base64 => hash.to_base64(),
            };
            writeln!(out, "{text}").map_err(|e| e.to_string())?;
        }
        Ok(())
    }
}

fn algorithm(name: &str) -> Result<HashAlgorithm, String> {
    match name {
        "sha256" => Ok(HashAlgorithm::Sha256),
        "sha512" => Ok(HashAlgorithm::Sha512),
        _ => Err(format!(
            "unsupported hash algorithm '{name}' (expected sha256 or sha512)"
        )),
    }
}

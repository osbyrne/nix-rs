//! Command identification and option parsing for local operations.

use std::ffi::OsString;
use std::fs::File;
use std::io::{self, Write};
use std::path::Path;

use nix_rs_core::{hash::HashAlgorithm, nar, FileIngestionMethod};

pub enum Command {
    Build,
    Copy,
    Daemon,
    Develop,
    Eval(Result<Box<super::eval::Expression>, String>),
    HashFile,
    HashPath,
    Pack,
    DerivationShow,
    FlakeMetadata,
    Flake(super::flake::Op),
    PathInfo,
    PrintDevEnv,
    Run,
    Shell,
    StoreGc,
}

#[derive(Clone, Copy)]
enum Format {
    Sri,
    Base16,
    Base32,
    Base64,
}

impl Command {
    pub fn identify(args: &[OsString], mode: nix_rs_core::DispatchMode) -> Option<Self> {
        let group = super::command_index(args)?;
        if args[group] == "daemon" {
            return Some(Self::Daemon);
        }
        if args[group] == "eval" {
            return super::eval::identify(args, group, mode);
        }
        if args[group] == "print-dev-env" {
            return super::dev::identify(args, group, super::dev::Mode::PrintDevEnv, mode);
        }
        if args[group] == "develop" {
            return super::dev::identify(args, group, super::dev::Mode::Develop, mode);
        }
        if args[group] == "build" {
            return super::build::identify(args, group, mode);
        }
        if args[group] == "shell" {
            return super::shell::identify(args, group, mode);
        }
        if args[group] == "run" {
            return super::run::identify(args, group, mode);
        }
        if args[group] == "copy" {
            return super::copy::identify(args, group, mode);
        }
        if args[group].to_str()? == "path-info" {
            return Some(Self::PathInfo);
        }
        let tail = &args[group + 1..];
        let op = super::command_index(tail)?;
        match (args[group].to_str()?, tail[op].to_str()?) {
            ("store", "gc") => super::gc::identify(args, group, mode),
            ("flake", "show") => Some(Self::Flake(super::flake::Op::Show)),
            ("flake", "check") => Some(Self::Flake(super::flake::Op::Check)),
            ("flake", "metadata") if args.iter().any(|a| a == "--json") => {
                Some(Self::FlakeMetadata)
            }
            ("derivation", "show") => Some(Self::DerivationShow),
            ("hash", "file") => Some(Self::HashFile),
            ("hash", "path") => Some(Self::HashPath),
            ("nar", "pack" | "dump-path") => Some(Self::Pack),
            _ => None,
        }
    }

    pub fn run(
        self,
        args: &[OsString],
        out: &mut dyn Write,
        terminal: bool,
        shadow_stdin: Option<std::process::ChildStdin>,
    ) -> Result<(), String> {
        if matches!(self, Self::Daemon) {
            return super::daemon::run(args);
        }
        if matches!(self, Self::Build) {
            return super::build::run(args, out);
        }
        if matches!(self, Self::Copy) {
            return super::copy::run(args, out, shadow_stdin);
        }
        if matches!(self, Self::StoreGc) {
            return super::gc::run(args, out);
        }
        if matches!(self, Self::Shell) {
            let code = super::shell::run_shell(args)?;
            return if code == 0 {
                Ok(())
            } else {
                Err(format!("shell exited with status {code}"))
            };
        }
        if matches!(self, Self::Run) {
            let code = super::run::run_app(args)?;
            return if code == 0 {
                Ok(())
            } else {
                Err(format!("run exited with status {code}"))
            };
        }
        if matches!(self, Self::PrintDevEnv) {
            return super::dev::run_print_dev_env(args, out, terminal);
        }
        if matches!(self, Self::Develop) {
            let code = super::dev::run_develop(args)?;
            return if code == 0 {
                Ok(())
            } else {
                Err(format!("develop exited with status {code}"))
            };
        }
        if let Self::Eval(expr) = self {
            return expr?.run(out);
        }
        if let Self::Flake(op) = self {
            return super::flake::run(op, args, out);
        }
        if matches!(self, Self::FlakeMetadata) {
            return super::metadata::run(args, out, terminal);
        }
        if matches!(self, Self::PathInfo) {
            return super::path_info::run(args, out, terminal, shadow_stdin);
        }
        let show = matches!(self, Self::DerivationShow);
        let hash = matches!(self, Self::HashFile | Self::HashPath);
        let mut recursive = false;
        let mut stdin = false;
        let mut pretty = show && terminal;
        let mut algo = HashAlgorithm::Sha256;
        let mut format = Format::Sri;
        let mut method = if matches!(self, Self::HashFile) {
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
                        Self::Build
                        | Self::Daemon
                        | Self::Copy
                        | Self::Develop
                        | Self::Eval(_)
                        | Self::Flake(_)
                        | Self::FlakeMetadata
                        | Self::PathInfo
                        | Self::PrintDevEnv
                        | Self::Run
                        | Self::Shell
                        | Self::StoreGc => {
                            unreachable!()
                        }
                        Self::HashFile => "hash file [--type sha256|sha512] [--sri|--base16|--base32|--base64] paths...",
                        Self::HashPath => "hash path [--algo sha256|sha512] [--mode nar|flat] [--format sri|base16|nix32|base64] paths...",
                        Self::DerivationShow => "derivation show [-r|--recursive] [--pretty|--no-pretty] [--stdin] paths...",
                        Self::Pack => "nar pack|dump-path path",
                    };
                    return writeln!(out, "Usage: nix-rs {usage}").map_err(|e| e.to_string());
                }
                "--version" => {
                    return writeln!(out, "nix-rs {}", super::VERSION).map_err(|e| e.to_string())
                }
                "-r" | "--recursive" if show => recursive = true,
                "--stdin" if show => stdin = true,
                "--pretty" | "--no-pretty" if show => pretty = flag == "--pretty",
                "--store" | "--eval-store" if show => {
                    return Err(format!("{flag} is unsupported for local derivations"))
                }
                "--type" if hash => algo = algorithm(value()?)?,
                "--algo" if matches!(self, Self::HashPath) => algo = algorithm(value()?)?,
                "--mode" if matches!(self, Self::HashPath) => {
                    method = match value()? {
                        "nar" => FileIngestionMethod::Recursive,
                        "flat" => FileIngestionMethod::Flat,
                        other => return Err(format!("unknown ingestion method '{other}'")),
                    }
                }
                "--format" if matches!(self, Self::HashPath) => {
                    format = match value()? {
                        "sri" => Format::Sri,
                        "base16" => Format::Base16,
                        "nix32" | "base32" => Format::Base32,
                        "base64" => Format::Base64,
                        other => return Err(format!("unknown hash format '{other}'")),
                    }
                }
                "--sri" if hash => format = Format::Sri,
                "--base16" if hash => format = Format::Base16,
                "--base32" if hash => format = Format::Base32,
                "--base64" if hash => format = Format::Base64,
                _ => {
                    let count = super::global_arity(flag)
                        .ok_or_else(|| format!("unrecognised flag '{flag}'"))?;
                    for _ in 0..count {
                        value()?;
                    }
                }
            }
        }

        if show {
            let mut paths: Vec<_> = paths.into_iter().map(Path::to_owned).collect();
            if stdin {
                let text = io::read_to_string(io::stdin()).map_err(|e| e.to_string())?;
                if let Some(mut pipe) = shadow_stdin {
                    pipe.write_all(text.as_bytes()).map_err(|e| e.to_string())?;
                }
                paths.extend(text.split_whitespace().map(std::path::PathBuf::from));
            } else if paths.is_empty() {
                return Err("derivation show expects a local .drv path or --stdin".into());
            }
            return super::derivation::show(paths, recursive, pretty, out);
        }
        if matches!(self, Self::Pack) {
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

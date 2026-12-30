//! Single-pass command routing. Only passthrough and shadow receive the original argv.
use crate::{flags::*, flake::Op, path_info, RouterConfig};
use nix_rs_build::{attrs::is_valid_bash_ident, SandboxPathMapping};
use nix_rs_core::{hash::HashAlgorithm, nar, DispatchMode, FileIngestionMethod, Subsystem};
use nix_rs_eval::{Output, SearchPathEntry};
use nix_rs_store::{daemon, GcConfig, StoreEndpoint};
use std::{
    ffi::OsString,
    fs::File,
    io::{self, Write},
    path::{Path, PathBuf},
    process::{ChildStdin, ExitCode},
};

// One decision per process. Keeping the parsed command inline avoids an allocation.
#[allow(clippy::large_enum_variant)]
pub enum DispatchDecision {
    Native(ParsedCommand),
    Passthrough(String),
    EarlyExit(ExitCode),
}

pub enum ParsedCommand {
    Build(BuildOptions),
    Copy(BuildOptions, CopyFlags),
    Develop(BuildOptions, DevFlags),
    PrintDevEnv(BuildOptions, DevFlags),
    Shell(BuildOptions, EnvFilterFlags, Option<Vec<OsString>>),
    Run(BuildOptions, EnvFilterFlags, Vec<OsString>),
    Eval(EvalFlags, Output),
    Flake(Op, EvalFlags, Output, String, bool, bool, bool),
    Metadata(String, bool, Option<bool>, String),
    PathInfo(path_info::Options),
    StoreGc(GcConfig, bool),
    Daemon(PathBuf, StoreEndpoint, bool),
    Serve(StoreEndpoint, bool),
    DerivationShow(Vec<PathBuf>, bool, bool, bool, nix_rs_store::StoreLayout),
    Hash(Vec<PathBuf>, HashAlgorithm, FileIngestionMethod, Format),
    Pack(PathBuf),
}

#[derive(Clone, Copy)]
pub enum Format {
    Sri,
    Base16,
    Base32,
    Base64,
}

#[derive(Default)]
pub struct Route<'a> {
    pub name: &'a str,
    pub op: &'a str,
}

impl Route<'_> {
    pub fn subsystem(&self) -> Option<Subsystem> {
        Some(match self.name {
            "hash" => Subsystem::Hash,
            "nar" => Subsystem::Nar,
            "derivation" => Subsystem::Derivation,
            "flake" => Subsystem::Fetcher,
            "daemon" | "path-info" | "store" | "copy" => Subsystem::Store,
            "eval" | "search" | "print-dev-env" | "develop" => Subsystem::Eval,
            "build" | "shell" | "run" => Subsystem::Build,
            _ => return None,
        })
    }
    pub fn mode(&self, cfg: &RouterConfig) -> DispatchMode {
        if matches!(self.name, "daemon" | "internal") {
            DispatchMode::Native
        } else {
            self.subsystem()
                .map_or(DispatchMode::Passthrough, |s| cfg.mode_for(s))
        }
    }
    fn help(&self) {
        let usage = match self.name {
            "eval" => "[--raw|--json] [--impure] [-I DIR] (--expr EXPR|-f FILE|FLAKE#ATTR)",
            "build" => "[--store STORE] [-j N] [--no-link|-o PATH] [--print-out-paths] [--json] [INSTALLABLE[^OUTPUTS]...]",
            "shell" => "[-i] [-k VAR] [-u VAR] [INSTALLABLE...] [-c COMMAND ARGS...]",
            "run" => "[-i] [-k VAR] [-u VAR] [INSTALLABLE] [-- ARGS...]",
            "copy" => "[--from STORE] [--to STORE] [--derivation] [--stdin|--all|INSTALLABLE...]",
            "develop" => "[--profile PATH] [-i] [-k VAR] [-u VAR] [--phase NAME] [INSTALLABLE] [-c COMMAND ARGS...]",
            "print-dev-env" => "[--json] [--profile PATH] [--redirect FROM TO] [INSTALLABLE]",
            "internal" => "[status --json|version|serve --store STORE --write]",
            "daemon" => "[--socket PATH] [--store LOCAL_STORE] [--write]",
            "store" => "[--dry-run|--max SIZE] [--store STORE] [--json]",
            "flake" => "[--json] [FLAKE]",
            "path-info" => "[--json] [--json-format 1|2|3] [-rsSh] [--sigs] [--all|--stdin|PATHS...]",
            "hash" => "[--type sha256|sha512] [--sri|--base16|--base32|--base64] PATHS...",
            "nar" => "PATH",
            "derivation" => "[-r] [--pretty] [--stdin] PATHS...",
            _ => "[GLOBAL OPTIONS] COMMAND [OPTIONS] [--] [ARGS...]",
        };
        let command = format!("{} {}", self.name, self.op);
        if self.name.is_empty() {
            println!("Usage: nix-rs {usage}\nCommands include build, copy, daemon, derivation, develop, eval, flake, hash, nar, path-info, print-dev-env, run, shell and store.");
            return;
        }
        println!("Usage: nix-rs {} {usage}", command.trim());
    }
}

// Global flags are consumed identically before, between and after command words.
fn global_arity(flag: &str) -> Option<usize> {
    Some(match flag {
        "--option" => 2,
        "--store"
        | "--eval-store"
        | "--system"
        | "-I"
        | "--include"
        | "--extra-experimental-features"
        | "--experimental-features"
        | "--log-format"
        | "--tarball-ttl"
        | "--substituters"
        | "--extra-substituters"
        | "--trusted-public-keys"
        | "--extra-trusted-public-keys"
        | "-j"
        | "--max-jobs"
        | "--cores"
        | "--timeout"
        | "--max-build-time"
        | "--max-silent-time"
        | "--sandbox-path"
        | "--connect-timeout"
        | "--builders"
        | "--extra-sandbox-paths" => 1,
        "--offline"
        | "--refresh"
        | "--quiet"
        | "--verbose"
        | "-v"
        | "--debug"
        | "-L"
        | "--print-build-logs"
        | "--no-warn-dirty"
        | "--warn-dirty"
        | "--show-trace"
        | "--accept-flake-config"
        | "--no-accept-flake-config"
        | "--no-eval-cache"
        | "--eval-cache"
        | "--impure"
        | "--no-update-lock-file"
        | "--no-write-lock-file"
        | "--no-registries"
        | "--no-use-registries"
        | "--no-substitute"
        | "--substitute"
        | "--no-sandbox"
        | "--sandbox"
        | "--keep-failed"
        | "--keep-going"
        | "--lazy-trees"
        | "--no-lazy-trees"
        | "--help"
        | "--version" => 0,
        _ => return None,
    })
}

fn command_arity(name: &str, flag: &str) -> Option<usize> {
    let install = matches!(
        name,
        "build" | "develop" | "print-dev-env" | "shell" | "run" | "copy"
    );
    Some(match (name, flag) {
        (_, "--arg" | "--argstr") if install => 2,
        ("develop" | "print-dev-env", "--redirect") => 2,
        (_, "--expr" | "--file" | "-f" | "--apply") if install || name == "eval" => 1,
        ("shell" | "develop" | "run", "-k" | "--keep" | "-u" | "--unset")
        | ("develop" | "print-dev-env", "--profile")
        | ("develop", "--phase")
        | ("copy", "--from" | "--to")
        | ("build", "-o" | "--out-link")
        | ("store", "--max")
        | ("daemon", "--socket")
        | ("path-info", "--json-format")
        | ("hash", "--type" | "--algo" | "--mode" | "--format") => 1,
        ("build", "-k" | "--check" | "--rebuild" | "--no-link" | "--print-out-paths")
        | (
            "copy",
            "--no-check-sigs"
            | "--check-sigs"
            | "--no-recursive"
            | "-s"
            | "--substitute-on-destination"
            | "--derivation",
        )
        | ("copy" | "path-info", "--all")
        | ("copy" | "path-info" | "derivation", "--stdin")
        | ("shell" | "develop" | "run", "-i" | "--ignore-environment")
        | (
            "develop",
            "--build" | "--check" | "--install" | "--installcheck" | "--configure" | "--unpack",
        )
        | ("store", "--dry-run" | "--keep-derivations" | "--keep-outputs")
        | ("internal", "--serve" | "--write" | "--json")
        | ("daemon", "--write")
        | ("eval", "--raw")
        | ("flake", "--all-systems" | "--legacy" | "--no-build")
        | (
            "path-info",
            "-s" | "--size" | "-S" | "--closure-size" | "-h" | "--human-readable" | "--sigs",
        )
        | ("path-info" | "derivation", "-r" | "--recursive")
        | ("build" | "eval" | "flake" | "print-dev-env" | "path-info" | "store", "--json")
        | (
            "flake" | "eval" | "path-info" | "derivation" | "print-dev-env",
            "--pretty" | "--no-pretty",
        )
        | ("hash", "--sri" | "--base16" | "--base32" | "--base64") => 0,
        ("path-info", s) if s.starts_with('-') && s[1..].chars().all(|c| "rsShvL".contains(c)) => 0,
        _ => return None,
    })
}

impl<'a> Route<'a> {
    pub fn parse(
        &mut self,
        argv: &'a [OsString],
        cfg: &RouterConfig,
        terminal: bool,
    ) -> Result<DispatchDecision, String> {
        use DispatchDecision::*;
        use ParsedCommand::*;
        let mut build = BuildOptions::new();
        let mut dev = DevFlags {
            pretty: terminal,
            ..Default::default()
        };
        let mut copy = CopyFlags::default();
        let mut info = path_info::Options::default();
        let mut gc = GcConfig::default();
        let mut socket = None;
        let mut write = false;
        let mut output = Output::Nix;
        let mut pretty = None;
        let mut lazy = None;
        let mut all_systems = false;
        let mut legacy = false;
        let mut algo = HashAlgorithm::Sha256;
        let mut format = Format::Sri;
        let mut method = None;
        let mut paths = Vec::new();
        let mut app_args = Vec::new();
        let mut options = true;
        let mut args = argv.iter();
        while let Some(raw) = args.next() {
            if !options || !raw.as_encoded_bytes().starts_with(b"-") || raw == "-" {
                if self.name.is_empty() {
                    self.name = raw.to_str().ok_or("invalid command")?;
                } else if self.op.is_empty()
                    && matches!(
                        self.name,
                        "internal" | "store" | "flake" | "derivation" | "hash" | "nar"
                    )
                {
                    self.op = raw.to_str().ok_or("invalid subcommand")?;
                } else if matches!(self.name, "hash" | "nar" | "derivation") {
                    paths.push(PathBuf::from(raw));
                } else if self.name == "run" && !build.targets.is_empty() {
                    app_args.push(raw.clone());
                } else {
                    build
                        .targets
                        .push(raw.to_str().ok_or("expected UTF-8 installable")?.to_owned());
                }
                continue;
            }
            if raw == "--" {
                if self.name == "run" {
                    app_args.extend(args.cloned());
                    break;
                }
                options = false;
                continue;
            }
            let raw = raw.to_str().ok_or("invalid option")?;
            let (flag, inline) = raw
                .split_once('=')
                .filter(|_| raw.starts_with("--"))
                .map_or((raw, None), |(k, v)| (k, Some(v)));
            if matches!(self.name, "shell" | "develop") && matches!(flag, "-c" | "--command") {
                let cmd: Vec<_> = inline
                    .map(OsString::from)
                    .into_iter()
                    .chain(args.cloned())
                    .collect();
                if cmd.is_empty() {
                    return Err(format!("missing command after {flag}"));
                }
                dev.command = Some(cmd);
                break;
            }
            let Some(arity) = global_arity(flag).or_else(|| command_arity(self.name, flag)) else {
                let reason = format!("unsupported {} flag '{flag}'", self.name);
                if matches!(
                    self.name,
                    "internal" | "derivation" | "hash" | "nar" | "path-info" | "eval" | "daemon"
                ) {
                    return Err(reason);
                }
                return Ok(Passthrough(reason));
            };
            if inline.is_some() && arity == 0 {
                return Err(format!("{flag} takes no value"));
            }
            let mut inline = inline;
            let mut value = || {
                if let Some(v) = inline.take() {
                    return Ok(v);
                }
                args.next()
                    .ok_or_else(|| format!("missing value for {flag}"))?
                    .to_str()
                    .ok_or_else(|| format!("expected UTF-8 value for {flag}"))
            };
            let a = if arity > 0 { value()? } else { "" };
            let b = if arity > 1 { value()? } else { "" };
            match flag {
                "--help" => {
                    self.help();
                    return Ok(EarlyExit(ExitCode::SUCCESS));
                }
                "--version" => {
                    println!("nix-rs {}", crate::VERSION);
                    return Ok(EarlyExit(ExitCode::SUCCESS));
                }
                "--store" | "--eval-store" | "--from" | "--to" => {
                    let ep = match endpoint(a) {
                        Ok(ep) => ep,
                        Err(e) if self.name == "internal" => return Err(e),
                        Err(e) => return Ok(Passthrough(e)),
                    };
                    match flag {
                        "--store" if matches!(a, "auto" | "") => build.stores.store = None,
                        "--from" => copy.from = Some(ep),
                        "--to" => copy.to = Some(ep),
                        "--eval-store" => build.stores.eval_store = Some(ep),
                        _ => build.stores.store = Some(ep),
                    }
                }
                "--option" => match a {
                    "bash-prompt" => dev.prompt = Some(b.into()),
                    "bash-prompt-prefix" => dev.prefix = Some(b.into()),
                    "bash-prompt-suffix" => dev.suffix = Some(b.into()),
                    "lazy-trees" => {
                        lazy = Some(match b {
                            "true" | "1" | "yes" => true,
                            "false" | "0" | "no" => false,
                            _ => return Err("invalid lazy-trees setting".into()),
                        })
                    }
                    "require-sigs" => copy.no_check_sigs = matches!(b, "false" | "0" | "no"),
                    "keep-outputs" => gc.keep_outputs = matches!(b, "true" | "1" | "yes"),
                    "keep-derivations" => gc.keep_derivations = matches!(b, "true" | "1" | "yes"),
                    _ => build.setting(a, b)?,
                },
                "--system"
                | "--max-jobs"
                | "--cores"
                | "--timeout"
                | "--max-build-time"
                | "--max-silent-time"
                | "--substituters"
                | "--extra-substituters"
                | "--trusted-public-keys"
                | "--extra-trusted-public-keys" => build.setting(&flag[2..], a)?,
                "-j" => build.setting("max-jobs", a)?,
                "--sandbox-path" | "--extra-sandbox-paths" => {
                    let paths = if flag == "--sandbox-path" {
                        vec![a]
                    } else {
                        a.split_ascii_whitespace().collect()
                    };
                    for path in paths {
                        let (target, source) = path.split_once('=').unwrap_or((path, path));
                        build.scheduler.sandbox_paths.push(SandboxPathMapping {
                            target: target.into(),
                            source: source.into(),
                            read_only: true,
                        });
                    }
                }
                "--no-sandbox" | "--sandbox" => build.scheduler.no_sandbox = flag == "--no-sandbox",
                "--no-substitute" | "--substitute" => {
                    build.subs.no_substitute = flag == "--no-substitute"
                }
                "--keep-failed" => build.scheduler.keep_failed = true,
                "-L" | "--print-build-logs" => build.scheduler.print_build_logs = true,
                "--keep-going" => build.scheduler.keep_going = true,
                "-k" if self.name == "build" => build.scheduler.keep_going = true,
                "--check" | "--rebuild" if self.name == "build" => {
                    build.scheduler.force_rebuild = true
                }
                "--no-link" => build.no_link = true,
                "-o" | "--out-link" => build.out_link = a.into(),
                "--print-out-paths" => build.print_out_paths = true,
                "--impure" => build.eval.impure = true,
                "--offline" => build.eval.offline = true,
                "--refresh" => build.eval.refresh = true,
                "--no-eval-cache" | "--eval-cache" => {
                    build.eval.no_eval_cache = flag == "--no-eval-cache"
                }
                "--no-update-lock-file" => build.eval.no_update_lock = true,
                "--expr" | "-f" | "--file" => {
                    if build.eval.uses_expression() {
                        return Err("specify just one --expr or --file".into());
                    }
                    if flag == "--expr" {
                        build.eval.expr = Some(a.into());
                    } else {
                        build.eval.file = Some(a.into());
                    }
                }
                "--apply" => build.eval.apply = Some(a.into()),
                "-I" | "--include" => build.eval.includes.push(SearchPathEntry::parse_include(a)),
                "--arg" => build.eval.args_nix.push((a.into(), b.into())),
                "--argstr" => build.eval.args_str.push((a.into(), b.into())),
                "--json" | "--raw" => {
                    let mode = if flag == "--json" {
                        Output::Json
                    } else {
                        Output::Raw
                    };
                    if output != Output::Nix && output != mode {
                        return Err("--json conflicts with --raw".into());
                    }
                    output = mode;
                    build.json = mode == Output::Json;
                }
                "--pretty" | "--no-pretty" => pretty = Some(flag == "--pretty"),
                "--lazy-trees" | "--no-lazy-trees" => lazy = Some(flag == "--lazy-trees"),
                "--all-systems" => all_systems = true,
                "--legacy" => legacy = true,
                "--profile" => dev.profile = Some(a.into()),
                "--redirect" => dev.redirects.push((a.into(), b.into())),
                "-i" | "--ignore-environment" => dev.env.ignore_env = true,
                "-k" | "--keep" => dev.env.keep_vars.push(a.into()),
                "-u" | "--unset" => dev.env.unset_vars.push(a.into()),
                "--phase" => {
                    if !is_valid_bash_ident(a) {
                        return Err("invalid --phase: expected a Bash identifier".into());
                    }
                    dev.phase = Some(a.into());
                }
                "--installcheck" => dev.phase = Some("installCheckPhase".into()),
                "--unpack" | "--configure" | "--build" | "--check" | "--install" => {
                    dev.phase = Some(format!("{}Phase", &flag[2..]))
                }
                "--no-check-sigs" | "--check-sigs" => {
                    copy.no_check_sigs = flag == "--no-check-sigs"
                }
                "--no-recursive" => copy.no_recursive = true,
                "--derivation" => copy.derivation = true,
                "-s" | "--substitute-on-destination" if self.name == "copy" => {
                    copy.substitute_on_destination = true
                }
                "--all" => info.all = true,
                "--stdin" => info.stdin = true,
                "--json-format" => info.json_format = path_info::JsonFormat::parse(a)?,
                "--sigs" => info.show_sigs = true,
                "--recursive" | "-r" => info.recursive = true,
                "--size" => info.show_size = true,
                "--closure-size" => info.show_closure_size = true,
                "--human-readable" => info.human_readable = true,
                "--dry-run" => gc.dry_run = true,
                "--max" => gc.max_freed = Some(nix_rs_store::parse_size(a)?),
                "--keep-derivations" => gc.keep_derivations = true,
                "--keep-outputs" => gc.keep_outputs = true,
                "--socket" => socket = Some(PathBuf::from(a)),
                "--write" => write = true,
                "--type" | "--algo" => algo = algorithm(a)?,
                "--mode" => {
                    method = Some(match a {
                        "nar" => FileIngestionMethod::Recursive,
                        "flat" => FileIngestionMethod::Flat,
                        _ => return Err(format!("unknown ingestion method '{a}'")),
                    })
                }
                "--format" | "--sri" | "--base16" | "--base32" | "--base64" => {
                    format = match if flag == "--format" { a } else { &flag[2..] } {
                        "sri" => Format::Sri,
                        "base16" => Format::Base16,
                        "base32" | "nix32" => Format::Base32,
                        "base64" => Format::Base64,
                        _ => return Err(format!("unknown hash format '{a}'")),
                    }
                }
                s if self.name == "path-info" && !s.starts_with("--") => {
                    info.recursive |= s.contains('r');
                    info.show_size |= s.contains('s');
                    info.show_closure_size |= s.contains('S');
                    info.human_readable |= s.contains('h');
                }
                _ => {}
            }
        }
        if self.name == "internal" {
            if !build.targets.is_empty() {
                return Err("unexpected positional argument".into());
            }
            return Ok(match self.op {
                "" | "status" => EarlyExit(crate::internal_status(build.json, cfg)),
                "version" => {
                    println!("nix-rs {}", crate::VERSION);
                    EarlyExit(ExitCode::SUCCESS)
                }
                "serve" => Native(Serve(
                    build.stores.store.unwrap_or(endpoint("local")?),
                    write,
                )),
                other => {
                    return Err(format!(
                        "unknown subcommand '{other}' (expected status, version or serve)"
                    ))
                }
            });
        }
        if self.mode(cfg) == DispatchMode::Passthrough {
            return Ok(Passthrough(format!(
                "unsupported native command '{}'",
                self.name
            )));
        }
        let local = matches!(build.stores.store, None | Some(StoreEndpoint::Local { .. }));
        if !local && !matches!(self.name, "copy" | "path-info" | "daemon" | "hash" | "nar") {
            return Ok(Passthrough(
                "use --store local or --store /absolute/root for native realization".into(),
            ));
        }
        if let Some(ep @ StoreEndpoint::Local { .. }) =
            copy.from.as_ref().or(build.stores.store.as_ref())
        {
            build.eval.layout = layout(ep)?;
        }
        if let Some(ep) = &build.stores.eval_store {
            let eval_layout = layout(ep)?;
            if eval_layout.store_dir != build.eval.layout.store_dir {
                return Err(
                    "--eval-store and --store must have the same logical store directory".into(),
                );
            }
            build.eval.layout = eval_layout;
        }
        if !build.eval.uses_expression()
            && matches!(
                self.name,
                "build" | "run" | "shell" | "develop" | "print-dev-env" | "copy" | "eval"
            )
        {
            for target in &build.targets {
                if !crate::flake::explicit(target)
                    && !crate::build::looks_like_drv_installable(target)
                    && !(self.name == "copy" && !target.contains('#'))
                    && !Path::new(target).exists()
                {
                    return Ok(Passthrough(format!("registry installable '{target}' requires an explicit path or URL such as .#name")));
                }
            }
        }
        let one = || match build.targets.as_slice() {
            [] => Ok(".".to_owned()),
            [s] => Ok(s.clone()),
            _ => Err("expected at most one installable".to_owned()),
        };
        let terminal_pretty = pretty.unwrap_or(terminal);
        Ok(Native(match (self.name, self.op) {
            ("build", _) => Build(build),
            ("copy", _) => {
                copy.all = info.all;
                copy.stdin = info.stdin;
                Copy(build, copy)
            }
            ("shell", _) => Shell(build, dev.env, dev.command),
            ("run", _) => Run(build, dev.env, app_args),
            ("develop" | "print-dev-env", _) => {
                if build.targets.len() > 1 {
                    return Err("expected at most one installable".into());
                }
                if dev.phase.is_some() && dev.command.is_some() {
                    return Err("--phase conflicts with --command".into());
                }
                dev.pretty = terminal_pretty;
                if self.name == "develop" {
                    Develop(build, dev)
                } else {
                    PrintDevEnv(build, dev)
                }
            }
            ("eval", _) if build.eval.uses_expression() => {
                if !build.targets.is_empty() {
                    return Err("unexpected eval installable with --expr or --file".into());
                }
                Eval(build.eval, output)
            }
            ("eval", _) if build.targets.is_empty() => {
                return Ok(Passthrough(
                    "eval needs --expr, --file or an explicit flake".into(),
                ))
            }
            ("flake", "metadata") if build.json => {
                Metadata(one()?, terminal_pretty, lazy, build.eval.layout.store_dir)
            }
            ("eval", _) | ("flake", "show" | "check") => {
                let op = match self.op {
                    "show" => Op::Show,
                    "check" => Op::Check,
                    _ => Op::Eval,
                };
                Flake(
                    op,
                    build.eval,
                    output,
                    one()?,
                    pretty.unwrap_or(false),
                    all_systems,
                    legacy,
                )
            }
            ("path-info", _) => {
                info.json = build.json;
                info.pretty = terminal_pretty;
                info.paths = build.targets;
                info.store = build.stores.store;
                PathInfo(info)
            }
            ("store", "gc") | ("daemon", _) => {
                if !build.targets.is_empty() {
                    return Err("unexpected positional argument".into());
                }
                let store = build.stores.store.unwrap_or(endpoint("local")?);
                if self.name == "daemon" {
                    Daemon(socket.unwrap_or_else(daemon::default_socket), store, write)
                } else {
                    if gc.dry_run && gc.max_freed.is_some() {
                        return Err("--max cannot be combined with --dry-run".into());
                    }
                    let l = layout(&store)?;
                    gc.store_dir = l.store_dir;
                    gc.state_dir = l.state_dir;
                    gc.physical_store_dir = l.physical_store_dir;
                    StoreGc(gc, build.json)
                }
            }
            ("derivation", "show") => DerivationShow(
                paths,
                info.recursive,
                terminal_pretty,
                info.stdin,
                build.eval.layout,
            ),
            ("hash", "path" | "file") => Hash(
                paths,
                algo,
                method.unwrap_or(if self.op == "file" {
                    FileIngestionMethod::Flat
                } else {
                    FileIngestionMethod::Recursive
                }),
                format,
            ),
            ("nar", "pack" | "dump-path") => {
                if paths.len() != 1 {
                    return Err("nar pack expects exactly one path".into());
                }
                Pack(paths.remove(0))
            }
            _ => {
                return Ok(Passthrough(format!(
                    "unsupported operation '{} {}'",
                    self.name, self.op
                )))
            }
        }))
    }
}

impl ParsedCommand {
    pub fn run(
        self,
        out: &mut dyn Write,
        shadow: bool,
        stdin: Option<ChildStdin>,
    ) -> Result<i32, String> {
        use ParsedCommand::*;
        match self {
            Shell(build, env, cmd) => {
                return crate::shell::run_shell(build, env, cmd, shadow.then_some(out))
            }
            Run(build, env, args) => {
                return crate::run::run_app(build, env, args, shadow.then_some(out))
            }
            Develop(build, dev) => {
                return crate::dev::run_develop(build, dev, shadow.then_some(out))
            }
            PrintDevEnv(build, dev) => crate::dev::run_print_dev_env(build, dev, out)?,
            Build(opts) => crate::build::run(opts, out)?,
            Copy(opts, copy) => crate::copy::run(opts, copy, stdin)?,
            Serve(store, write) => {
                let StoreEndpoint::Local { root, store_dir } = store else {
                    return Err("internal serve requires a local store".into());
                };
                let mut reader = io::BufReader::new(io::stdin().lock());
                nix_rs_store::serve_local_store(
                    root.as_deref(),
                    &store_dir,
                    write,
                    &mut reader,
                    &mut io::BufWriter::new(io::stdout().lock()),
                )?;
            }
            Daemon(socket, store, write) => {
                let StoreEndpoint::Local { root, store_dir } = store else {
                    return Err("daemon requires a local store".into());
                };
                daemon::run(&socket, root.as_deref(), &store_dir, write)?;
            }
            Eval(opts, output) => crate::eval::run(opts, output, out)?,
            Flake(op, opts, output, arg, pretty, all, legacy) => crate::flake::run(
                op,
                opts,
                output,
                &arg,
                crate::flake::DisplayOptions {
                    pretty,
                    all,
                    legacy,
                },
                out,
            )?,
            Metadata(arg, pretty, lazy, dir) => {
                crate::metadata::run(&arg, pretty, lazy, &dir, out)?
            }
            PathInfo(info) => crate::path_info::run(info, out, stdin)?,
            StoreGc(cfg, json) => crate::gc::run(cfg, json, out)?,
            DerivationShow(mut paths, recursive, pretty, read, layout) => {
                if read {
                    paths.extend(read_paths(stdin)?.into_iter().map(PathBuf::from));
                } else if paths.is_empty() {
                    return Err("derivation show expects a local .drv path or --stdin".into());
                }
                crate::derivation::show(paths, recursive, pretty, &layout, out)?;
            }
            Pack(path) => {
                nar::encode(&path, out).map_err(|e| format!("{}: {e}", path.display()))?
            }
            Hash(paths, algo, method, format) => {
                for path in &paths {
                    let hash = match method {
                        FileIngestionMethod::Flat => algo
                            .hash_with(|sink| io::copy(&mut File::open(path)?, sink).map(|_| ())),
                        FileIngestionMethod::Recursive => algo.hash_nar(path),
                    }
                    .map_err(|e| format!("{}: {e}", path.display()))?;
                    let text = match format {
                        Format::Sri => hash.to_sri(),
                        Format::Base16 => hash.to_hex(),
                        Format::Base32 => hash.to_base32(),
                        Format::Base64 => hash.to_base64(),
                    };
                    writeln!(out, "{text}").map_err(|e| e.to_string())?;
                }
            }
        }
        Ok(0)
    }
}

pub fn read_paths(pipe: Option<ChildStdin>) -> Result<Vec<String>, String> {
    let text = io::read_to_string(io::stdin()).map_err(|e| e.to_string())?;
    if let Some(mut pipe) = pipe {
        pipe.write_all(text.as_bytes()).map_err(|e| e.to_string())?;
    }
    Ok(text.split_whitespace().map(str::to_owned).collect())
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

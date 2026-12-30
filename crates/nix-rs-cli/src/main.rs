#![forbid(unsafe_code)]

mod build;
mod copy;
mod daemon;
mod derivation;
mod dev;
mod eval;
mod flake;
mod gc;
mod metadata;
mod native;
mod path_info;
mod run;
mod shadow;
mod shell;

use std::collections::HashMap;
use std::env;
use std::ffi::OsString;
use std::fs::OpenOptions;
use std::io::{self, BufWriter, IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};
use std::time::Instant;

use nix_rs_core::{no_bootstrap, DispatchMode, Subsystem};

const VERSION: &str = env!("CARGO_PKG_VERSION");

struct RouterConfig {
    modes: HashMap<Subsystem, DispatchMode>,
    telemetry: bool,
    telemetry_log: Option<PathBuf>,
}

impl RouterConfig {
    fn from_env() -> Self {
        let mut modes = HashMap::new();
        for sub in Subsystem::ALL {
            let default = match sub {
                Subsystem::Hash
                | Subsystem::Nar
                | Subsystem::Derivation
                | Subsystem::Store
                | Subsystem::Eval => DispatchMode::Native,
                _ => DispatchMode::Passthrough,
            };
            modes.insert(sub, default);
        }

        if let Ok(raw) = env::var("NIX_RS_SHADOW") {
            for item in raw.split(',') {
                if let Some(sub) = Subsystem::parse(item) {
                    modes.insert(sub, DispatchMode::ShadowVerify);
                }
            }
        }

        if let Ok(raw) = env::var("NIX_RS_NATIVE") {
            for item in raw.split(',') {
                if let Some(sub) = Subsystem::parse(item) {
                    modes.insert(sub, DispatchMode::Native);
                }
            }
        }

        // A shadow comparison also executes upstream Nix. Standalone mode
        // takes precedence over both per-subsystem overrides.
        if no_bootstrap() {
            modes.values_mut().for_each(|mode| *mode = DispatchMode::Native);
        }

        let telemetry = matches!(
            env::var("NIX_RS_TELEMETRY").as_deref(),
            Ok("1") | Ok("true") | Ok("yes")
        );
        let telemetry_log = env::var_os("NIX_RS_TELEMETRY_LOG").map(PathBuf::from);

        Self {
            modes,
            telemetry,
            telemetry_log,
        }
    }

    fn mode_for(&self, sub: Subsystem) -> DispatchMode {
        self.modes
            .get(&sub)
            .copied()
            .unwrap_or(DispatchMode::Passthrough)
    }
}

// These global Nix options do not affect local file or archive bytes.
fn global_arity(arg: &str) -> Option<usize> {
    match arg {
        "--option" => Some(2),
        "--extra-experimental-features"
        | "--experimental-features"
        | "--store"
        | "--eval-store"
        | "--log-format"
        | "-I"
        | "--include"
        | "--tarball-ttl"
        | "--substituters"
        | "--extra-substituters"
        | "--trusted-public-keys"
        | "--extra-trusted-public-keys" => Some(1),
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
        | "--eval-cache" => Some(0),
        _ => None,
    }
}

fn command_index(args: &[OsString]) -> Option<usize> {
    let mut i = 0;
    while i < args.len() {
        let arg = args[i].to_str()?;
        if arg == "--" {
            return None;
        }
        if !arg.starts_with('-') {
            return Some(i);
        }
        i += 1 + global_arity(arg).unwrap_or(0);
    }
    None
}

fn first_subcommand(args: &[OsString]) -> Option<&str> {
    args[command_index(args)?].to_str()
}

fn classify_subcommand(args: &[OsString]) -> Option<Subsystem> {
    let first_cmd = first_subcommand(args)?;
    match first_cmd {
        "hash" => Some(Subsystem::Hash),
        "nar" => Some(Subsystem::Nar),
        "derivation" => Some(Subsystem::Derivation),
        "flake" => Some(Subsystem::Fetcher),
        "daemon" | "path-info" | "store" | "copy" => Some(Subsystem::Store),
        "eval" | "search" | "print-dev-env" | "develop" => Some(Subsystem::Eval),
        "build" | "shell" | "run" => Some(Subsystem::Build),
        _ => None,
    }
}

fn resolve_bootstrap_nix() -> Result<PathBuf, String> {
    if no_bootstrap() {
        return Err("NIX_RS_NO_BOOTSTRAP=1 forbids bootstrap Nix".into());
    }
    if let Some(explicit) = env::var_os("NIX_RS_BOOTSTRAP_NIX") {
        let p = PathBuf::from(explicit);
        if p.is_file() {
            return Ok(p);
        }
        return Err(format!(
            "NIX_RS_BOOTSTRAP_NIX points to non-existent file: {}",
            p.display()
        ));
    }

    let self_canon = env::current_exe().ok().and_then(|p| p.canonicalize().ok());

    if let Some(path_var) = env::var_os("PATH") {
        for dir in env::split_paths(&path_var) {
            let candidate = dir.join("nix");
            if !candidate.is_file() {
                continue;
            }
            let cand_canon = candidate.canonicalize().ok();
            if self_canon.is_some() && cand_canon == self_canon {
                // Skip self to prevent infinite recursion when symlinked as `nix`.
                continue;
            }
            return Ok(candidate);
        }
    }

    for fallback in [
        "/run/current-system/sw/bin/nix",
        "/nix/var/nix/profiles/default/bin/nix",
        "/usr/local/bin/nix",
    ] {
        let p = Path::new(fallback);
        if p.is_file() {
            return Ok(p.to_path_buf());
        }
    }

    Err("Unable to locate upstream bootstrap `nix` binary; set NIX_RS_BOOTSTRAP_NIX".into())
}

fn bootstrap_nix_version(nix_path: &Path) -> String {
    Command::new(nix_path)
        .arg("--version")
        .output()
        .ok()
        .and_then(|out| String::from_utf8(out.stdout).ok())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "unknown".to_string())
}

fn handle_internal(args: &[OsString], cfg: &RouterConfig) -> ExitCode {
    let sub = args.first().and_then(|s| s.to_str()).unwrap_or("status");
    let as_json = args.iter().any(|a| a == "--json");

    match sub {
        "version" => {
            println!("nix-rs {VERSION}");
            ExitCode::SUCCESS
        }
        "status" => {
            let nix_res = resolve_bootstrap_nix();
            let (nix_path_str, nix_ver) = match &nix_res {
                Ok(p) => (p.display().to_string(), bootstrap_nix_version(p)),
                Err(_) if no_bootstrap() => ("disabled".into(), "disabled".into()),
                Err(e) => (format!("ERROR: {e}"), "missing".to_string()),
            };

            if as_json {
                let mut subs_json = Vec::new();
                for s in Subsystem::ALL {
                    subs_json.push(format!(
                        "\"{}\":\"{}\"",
                        s.as_str(),
                        cfg.mode_for(s).as_str()
                    ));
                }
                println!(
                    "{{\"version\":\"{}\",\"bootstrap_nix\":\"{}\",\"bootstrap_version\":\"{}\",\"subsystems\":{{{}}}}}",
                    json_escape(VERSION),
                    json_escape(&nix_path_str),
                    json_escape(&nix_ver),
                    subs_json.join(",")
                );
            } else {
                println!("nix-rs {VERSION}");
                println!("bootstrap_nix:     {nix_path_str}");
                println!("bootstrap_version: {nix_ver}");
                println!("subsystems:");
                for s in Subsystem::ALL {
                    println!("  {:<12} {}", s.as_str(), cfg.mode_for(s).as_str());
                }
            }
            ExitCode::SUCCESS
        }
        "serve" => handle_internal_serve(&args[1..]),
        other => {
            eprintln!(
                "nix-rs internal: unknown subcommand '{other}' (expected: status, version, serve)"
            );
            ExitCode::from(2)
        }
    }
}

fn handle_internal_serve(args: &[OsString]) -> ExitCode {
    let mut store_spec: Option<String> = None;
    let mut allow_write = false;
    let mut i = 0;
    while i < args.len() {
        let Some(s) = args[i].to_str() else {
            eprintln!("nix-rs internal serve: invalid UTF-8 argument");
            return ExitCode::from(2);
        };
        match s {
            "--write" => allow_write = true,
            "--store" => {
                i += 1;
                let Some(val) = args.get(i).and_then(|v| v.to_str()) else {
                    eprintln!("nix-rs internal serve: missing value for --store");
                    return ExitCode::from(2);
                };
                store_spec = Some(val.to_owned());
            }
            "--serve" => {}
            other => {
                eprintln!("nix-rs internal serve: unknown flag '{other}'");
                return ExitCode::from(2);
            }
        }
        i += 1;
    }

    let default_store_dir = env::var("NIX_STORE_DIR")
        .ok()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| nix_rs_core::DEFAULT_STORE_DIR.to_owned());

    let (root, store_dir) = match store_spec.as_deref() {
        None | Some("" | "auto" | "local") => (None, default_store_dir),
        Some(spec) => match nix_rs_store::StoreEndpoint::parse(spec, &default_store_dir) {
            Ok(nix_rs_store::StoreEndpoint::Local { root, store_dir }) => (root, store_dir),
            Ok(_) => {
                eprintln!("nix-rs internal serve: --store must be a local store");
                return ExitCode::from(2);
            }
            Err(e) => {
                eprintln!("nix-rs internal serve: {e}");
                return ExitCode::from(2);
            }
        },
    };

    let mut reader = io::BufReader::new(io::stdin().lock());
    let mut writer = io::BufWriter::new(io::stdout().lock());
    match nix_rs_store::serve_local_store(
        root.as_deref(),
        &store_dir,
        allow_write,
        &mut reader,
        &mut writer,
    ) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("nix-rs internal serve error: {e}");
            ExitCode::FAILURE
        }
    }
}

fn json_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c => out.push(c),
        }
    }
    out
}

fn emit_telemetry(
    cfg: &RouterConfig,
    subcommand: &str,
    subsystem: Option<Subsystem>,
    mode: DispatchMode,
    duration_ms: u128,
    exit_code: i32,
) {
    if !cfg.telemetry {
        return;
    }
    let resources = if mode == DispatchMode::ShadowVerify {
        shadow::resource_fields().unwrap_or_default()
    } else {
        String::new()
    };
    let line = format!(
        "{{\"tool\":\"nix-rs\",\"version\":\"{}\",\"subcommand\":\"{}\",\"subsystem\":\"{}\",\"mode\":\"{}\",\"duration_ms\":{},\"exit_code\":{}{resources}}}\n",
        json_escape(VERSION),
        json_escape(subcommand),
        subsystem.map(Subsystem::as_str).unwrap_or("other"),
        mode.as_str(),
        duration_ms,
        exit_code
    );

    if let Some(path) = &cfg.telemetry_log {
        if let Ok(mut f) = OpenOptions::new().create(true).append(true).open(path) {
            let _ = f.write_all(line.as_bytes());
            return;
        }
    }
    eprint!("{line}");
}

fn run_passthrough(nix_path: &Path, args: &[OsString]) -> Result<i32, String> {
    let status = Command::new(nix_path).args(args).status().map_err(|e| {
        format!(
            "failed to execute bootstrap nix ({}): {e}",
            nix_path.display()
        )
    })?;
    Ok(status.code().unwrap_or(1))
}

fn atomic_symlink(target: &Path, link: &Path) -> Result<(), String> {
    let parent = link.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or(Path::new("."));
    let dir = tempfile::Builder::new().prefix(".nix-rs-link-").tempdir_in(parent).map_err(|e| e.to_string())?;
    let temp = dir.path().join("link");
    std::os::unix::fs::symlink(target,&temp).and_then(|_| std::fs::rename(&temp, link))
        .map_err(|e| format!("updating symlink '{}': {e}",link.display()))
}

fn main() -> ExitCode {
    let args: Vec<OsString> = env::args_os().skip(1).collect();
    let cfg = RouterConfig::from_env();

    if args.first().and_then(|s| s.to_str()) == Some("internal") {
        return handle_internal(&args[1..], &cfg);
    }

    if no_bootstrap() && args.len() == 1 && args[0] == "--version" {
        println!("nix-rs {VERSION}");
        return ExitCode::SUCCESS;
    }

    let subsystem = classify_subcommand(&args);
    let start = Instant::now();
    // A long-running listener cannot be shadowed against a second daemon.
    let requested = if first_subcommand(&args) == Some("daemon") {
        DispatchMode::Native
    } else {
        subsystem.map_or(DispatchMode::Passthrough, |sub| cfg.mode_for(sub))
    };
    let native = native::Command::identify(&args, requested);
    // Unimplemented operations (e.g. hash convert, nar ls) remain passthrough.
    let mode = if native.is_some() {
        requested
    } else {
        DispatchMode::Passthrough
    };
    let subcommand = first_subcommand(&args).unwrap_or("none");
    let result = match (native, mode) {
        (Some(native::Command::Develop), DispatchMode::Native | DispatchMode::ShadowVerify) => {
            // Interactive/scripted `develop` inherits stdio directly and returns
            // the child process's exact exit code without holding stdout's lock.
            dev::run_develop(&args)
        }
        (Some(native::Command::Shell), DispatchMode::Native | DispatchMode::ShadowVerify) => {
            shell::run_shell(&args)
        }
        (Some(native::Command::Run), DispatchMode::Native | DispatchMode::ShadowVerify) => {
            run::run_app(&args)
        }
        (Some(cmd), DispatchMode::Native | DispatchMode::ShadowVerify) => {
            let mut out = BufWriter::with_capacity(64 * 1024, io::stdout().lock());
            let result = if mode == DispatchMode::Native {
                cmd.run(&args, &mut out, io::stdout().is_terminal(), None)
            } else {
                resolve_bootstrap_nix().and_then(|nix| shadow::verify(cmd, &nix, &args, &mut out))
            };
            result
                .and(out.flush().map_err(|e| e.to_string()))
                .map(|_| 0)
        }
        _ if no_bootstrap() => Err(format!(
            "unsupported native invocation for '{subcommand}': NIX_RS_NO_BOOTSTRAP=1 forbids fallback to bootstrap Nix"
        )),
        _ => resolve_bootstrap_nix().and_then(|nix| run_passthrough(&nix, &args)),
    };
    let exit_code = match result {
        Ok(code) => code,
        Err(err) => {
            eprintln!("nix-rs error: {err}");
            1
        }
    };

    emit_telemetry(
        &cfg,
        subcommand,
        subsystem,
        mode,
        start.elapsed().as_millis(),
        exit_code,
    );

    ExitCode::from(u8::try_from(exit_code.clamp(0, 255)).unwrap_or(1))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_known_subcommands() {
        assert_eq!(
            classify_subcommand(&[
                "--extra-experimental-features".into(),
                "flakes".into(),
                "eval".into()
            ]),
            Some(Subsystem::Eval)
        );
        assert_eq!(
            classify_subcommand(&["hash".into(), "path".into(), ".".into()]),
            Some(Subsystem::Hash)
        );
        assert_eq!(
            classify_subcommand(&["derivation".into(), "show".into()]),
            Some(Subsystem::Derivation)
        );
        assert_eq!(
            classify_subcommand(&["path-info".into(), "/nix/store/foo".into()]),
            Some(Subsystem::Store)
        );
        assert_eq!(
            classify_subcommand(&["--no-warn-dirty".into(), "print-dev-env".into(), ".".into()]),
            Some(Subsystem::Eval)
        );
        assert_eq!(
            classify_subcommand(&["develop".into(), ".".into(), "-c".into(), "true".into()]),
            Some(Subsystem::Eval)
        );
    }

    #[test]
    fn escapes_json_strings() {
        assert_eq!(json_escape("a\"b\\c\nd"), "a\\\"b\\\\c\\nd");
    }
}

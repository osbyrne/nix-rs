use std::collections::HashMap;
use std::env;
use std::fs::OpenOptions;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};
use std::time::Instant;

use nix_rs_core::{DispatchMode, Subsystem};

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
            modes.insert(sub, DispatchMode::Passthrough);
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

fn first_subcommand(args: &[String]) -> Option<&str> {
    let mut i = 0;
    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "--" {
            return None;
        }
        if arg == "--option" {
            i += 3;
            continue;
        }
        if matches!(
            arg,
            "--extra-experimental-features"
                | "--experimental-features"
                | "--store"
                | "--eval-store"
                | "--log-format"
                | "-I"
                | "--include"
        ) {
            i += 2;
            continue;
        }
        if arg.starts_with('-') {
            i += 1;
            continue;
        }
        return Some(arg);
    }
    None
}

fn classify_subcommand(args: &[String]) -> Option<Subsystem> {
    let first_cmd = first_subcommand(args)?;
    match first_cmd {
        "hash" => Some(Subsystem::Hash),
        "nar" => Some(Subsystem::Nar),
        "derivation" => Some(Subsystem::Derivation),
        "flake" => Some(Subsystem::Fetcher),
        "path-info" | "store" | "copy" => Some(Subsystem::Store),
        "eval" | "search" => Some(Subsystem::Eval),
        "build" | "develop" | "shell" | "run" => Some(Subsystem::Build),
        _ => None,
    }
}

fn resolve_bootstrap_nix() -> Result<PathBuf, String> {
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

    let self_canon = env::current_exe()
        .ok()
        .and_then(|p| p.canonicalize().ok());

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

fn handle_internal(args: &[String], cfg: &RouterConfig) -> ExitCode {
    let sub = args.first().map(String::as_str).unwrap_or("status");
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
        other => {
            eprintln!("nix-rs internal: unknown subcommand '{other}' (expected: status, version)");
            ExitCode::from(2)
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
    let line = format!(
        "{{\"tool\":\"nix-rs\",\"version\":\"{}\",\"subcommand\":\"{}\",\"subsystem\":\"{}\",\"mode\":\"{}\",\"duration_ms\":{},\"exit_code\":{}}}\n",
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

fn run_passthrough(nix_path: &Path, args: &[String]) -> Result<i32, String> {
    let status = Command::new(nix_path)
        .args(args)
        .status()
        .map_err(|e| format!("failed to execute bootstrap nix ({}): {e}", nix_path.display()))?;
    Ok(status.code().unwrap_or(1))
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    let cfg = RouterConfig::from_env();

    if args.first().map(String::as_str) == Some("internal") {
        return handle_internal(&args[1..], &cfg);
    }

    let subsystem = classify_subcommand(&args);
    let mode = subsystem
        .map(|s| cfg.mode_for(s))
        .unwrap_or(DispatchMode::Passthrough);

    let nix_path = match resolve_bootstrap_nix() {
        Ok(p) => p,
        Err(err) => {
            eprintln!("nix-rs error: {err}");
            return ExitCode::from(1);
        }
    };

    let start = Instant::now();
    let subcommand = first_subcommand(&args).unwrap_or("none");

    // In v0.0.1, all subsystems route via Passthrough until native crates implement them.
    let exit_code = match run_passthrough(&nix_path, &args) {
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
            classify_subcommand(&["--extra-experimental-features".into(), "flakes".into(), "eval".into()]),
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
    }

    #[test]
    fn escapes_json_strings() {
        assert_eq!(json_escape("a\"b\\c\nd"), "a\\\"b\\\\c\\nd");
    }
}

#![forbid(unsafe_code)]

mod limits;

mod build;
mod copy;
mod derivation;
mod dev;
mod eval;
mod flags;
mod flake;
mod gc;
mod installable;
mod metadata;
mod native;
mod path_info;
mod run;
mod shadow;
mod shell;

use rustc_hash::FxHashMap;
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
    modes: FxHashMap<Subsystem, DispatchMode>,
    telemetry: bool,
    telemetry_log: Option<PathBuf>,
}

impl RouterConfig {
    fn from_env() -> Self {
        let mut modes = FxHashMap::default();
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
            modes
                .values_mut()
                .for_each(|mode| *mode = DispatchMode::Native);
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

fn internal_status(as_json: bool, cfg: &RouterConfig) -> ExitCode {
    let nix_res = resolve_bootstrap_nix();
    let (nix_path_str, nix_ver) = match &nix_res {
        Ok(p) => (p.display().to_string(), bootstrap_nix_version(p)),
        Err(_) if no_bootstrap() => ("disabled".into(), "disabled".into()),
        Err(e) => (format!("ERROR: {e}"), "missing".to_string()),
    };

    if as_json {
        let subs: serde_json::Map<_, _> = Subsystem::ALL
            .into_iter()
            .map(|s| {
                (
                    s.as_str().to_owned(),
                    serde_json::json!(cfg.mode_for(s).as_str()),
                )
            })
            .collect();
        println!(
            "{}",
            serde_json::json!({"version":VERSION,"bootstrap_nix":nix_path_str,"bootstrap_version":nix_ver,"subsystems":subs})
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
    let mut record = serde_json::json!({"tool":"nix-rs","version":VERSION,"subcommand":subcommand,"subsystem":subsystem.map(Subsystem::as_str).unwrap_or("other"),"mode":mode.as_str(),"duration_ms":duration_ms,"exit_code":exit_code});
    if mode == DispatchMode::ShadowVerify {
        if let Some((native, bootstrap)) = nix_rs_build::rusage::self_and_children_usage() {
            record["cpu_delta_us"] = serde_json::json!(native.cpu_us - bootstrap.cpu_us);
            record["peak_rss_delta_kib"] =
                serde_json::json!(native.peak_rss_kib - bootstrap.peak_rss_kib);
        }
    }
    let line = format!("{record}\n");
    if let Some(path) = &cfg.telemetry_log {
        match OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
            .and_then(|mut f| f.write_all(line.as_bytes()))
        {
            Ok(()) => return,
            Err(e) => eprintln!("warning: writing telemetry: {e}"),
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
    Ok(exit_status(status))
}

fn atomic_symlink(target: &Path, link: &Path) -> Result<(), String> {
    let parent = link
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let dir = tempfile::Builder::new()
        .prefix(".nix-rs-link-")
        .tempdir_in(parent)
        .map_err(|e| e.to_string())?;
    let temp = dir.path().join("link");
    std::os::unix::fs::symlink(target, &temp)
        .and_then(|_| std::fs::rename(&temp, link))
        .map_err(|e| format!("updating symlink '{}': {e}", link.display()))
}

fn exit_status(status: std::process::ExitStatus) -> i32 {
    use std::os::unix::process::ExitStatusExt;
    status
        .code()
        .unwrap_or_else(|| 128 + status.signal().unwrap_or(0))
}

fn run_child(cmd: &mut Command, capture: Option<&mut dyn Write>) -> Result<i32, String> {
    let program = cmd.get_program().to_string_lossy().into_owned();
    let run = || -> io::Result<i32> {
        if let Some(out) = capture {
            let mut child = cmd.stdout(std::process::Stdio::piped()).spawn()?;
            let mut stdout = child
                .stdout
                .take()
                .ok_or_else(|| std::io::Error::other("missing piped bootstrap stdout"))?;
            let copied = io::copy(&mut stdout, out);
            drop(stdout);
            if copied.is_err() {
                let _ = child.kill();
            }
            let status = child.wait()?;
            copied?;
            Ok(exit_status(status))
        } else {
            cmd.status().map(exit_status)
        }
    };
    run().map_err(|e| format!("executing '{program}': {e}"))
}

fn main() -> ExitCode {
    let args: Vec<OsString> = env::args_os().skip(1).collect();
    let cfg = RouterConfig::from_env();

    use native::DispatchDecision::*;
    let start = Instant::now();
    let mut route = native::Route::default();
    let decision = route.parse(&args, &cfg, io::stdout().is_terminal());
    let subsystem = route.subsystem();
    let subcommand = route.name;
    let mut mode = route.mode(&cfg);
    let result = match decision {
        Err(err) if subcommand == "internal" => {
            eprintln!("nix-rs internal: {err}");
            return ExitCode::from(2);
        }
        Err(err) if no_bootstrap() => Err(format!(
            "{err}. Run nix-rs {subcommand} --help for native options (NIX_RS_NO_BOOTSTRAP=1)."
        )),
        Err(err) => Err(err),
        Ok(EarlyExit(code)) => return code,
        Ok(Passthrough(reason)) => {
            mode = DispatchMode::Passthrough;
            if no_bootstrap() {
                Err(format!("{reason}. NIX_RS_NO_BOOTSTRAP=1 forbids fallback. Use nix-rs --help or unset NIX_RS_NO_BOOTSTRAP to permit bootstrap Nix."))
            } else {
                resolve_bootstrap_nix().and_then(|nix| run_passthrough(&nix, &args))
            }
        }
        Ok(Native(cmd)) => {
            let mut out = BufWriter::with_capacity(64 * 1024, io::stdout());
            let result = if mode == DispatchMode::ShadowVerify {
                resolve_bootstrap_nix().and_then(|nix| shadow::verify(cmd, &nix, &args, &mut out))
            } else {
                cmd.run(&mut out, false, None)
            };
            result.and_then(|code| out.flush().map(|_| code).map_err(|e| e.to_string()))
        }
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

    fn classify_subcommand(args: &[OsString]) -> Option<Subsystem> {
        let mut route = native::Route::default();
        let _ = route.parse(args, &RouterConfig::from_env(), false);
        route.subsystem()
    }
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
        assert_eq!(
            serde_json::json!("a\"b\\c\nd").to_string(),
            r#""a\"b\\c\nd""#
        );
    }
}

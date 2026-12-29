//! Native `nix-rs store gc` implementation backed by `nix_rs_store::gc`.

use crate::native::Command as NativeCommand;
use nix_rs_core::{DispatchMode, DEFAULT_STORE_DIR};
use nix_rs_store::{collect_garbage, parse_size, GcConfig};
use serde_json::json;
use std::env;
use std::ffi::OsString;
use std::io::Write;
use std::path::{Path, PathBuf};

/// Identify whether a `store gc` invocation should be handled natively.
pub fn identify(args: &[OsString], cmd_idx: usize, mode: DispatchMode) -> Option<NativeCommand> {
    if mode == DispatchMode::Passthrough {
        return None;
    }

    let mut g = 0;
    while g < cmd_idx {
        let Some(flag) = args[g].to_str() else {
            return None;
        };
        if flag == "--store" {
            let val = args.get(g + 1).and_then(|s| s.to_str()).unwrap_or("");
            if !is_local_store_spec(val) {
                return None;
            }
            g += 2;
        } else {
            g += 1 + crate::global_arity(flag).unwrap_or(0);
        }
    }

    let tail = &args[cmd_idx + 1..];
    let mut i = 0;
    while i < tail.len() {
        let Some(s) = tail[i].to_str() else {
            return None;
        };
        if s == "--store" {
            let val = tail.get(i + 1).and_then(|v| v.to_str()).unwrap_or("");
            if !is_local_store_spec(val) {
                return None;
            }
            i += 2;
            continue;
        }
        i += 1;
    }

    Some(NativeCommand::StoreGc)
}

fn is_local_store_spec(spec: &str) -> bool {
    spec.is_empty()
        || spec == "auto"
        || spec == "local"
        || spec == "daemon"
        || spec.starts_with("local?")
        || spec.starts_with('/')
}

struct GcCliOptions {
    store_spec: Option<String>,
    dry_run: bool,
    max_freed: Option<u64>,
    keep_derivations: bool,
    keep_outputs: bool,
    json: bool,
}

fn parse_options(args: &[OsString], out: &mut dyn Write) -> Result<Option<GcCliOptions>, String> {
    let mut store_spec = None;
    let mut dry_run = false;
    let mut max_freed = None;
    let mut keep_derivations = false;
    let mut keep_outputs = false;
    let mut json = false;

    let mut words = 0usize;
    let mut iter = args.iter();

    while let Some(arg) = iter.next() {
        let s = arg.to_str().ok_or("invalid UTF-8 argument")?;
        if !s.starts_with('-') {
            if words < 2 {
                words += 1; // "store" and "gc"
                continue;
            }
            return Err(format!("unexpected positional argument '{s}' to store gc"));
        }

        let mut next_val = |flag: &str| {
            iter.next()
                .and_then(|v| v.to_str())
                .map(str::to_owned)
                .ok_or_else(|| format!("missing value for {flag}"))
        };

        match s {
            "--help" => {
                writeln!(
                    out,
                    "Usage: nix-rs store gc [--dry-run] [--max SIZE] [--store local?root=DIR] \
                     [--keep-derivations] [--keep-outputs] [--json]"
                )
                .map_err(|e| e.to_string())?;
                return Ok(None);
            }
            "--version" => {
                writeln!(out, "nix-rs {}", crate::VERSION).map_err(|e| e.to_string())?;
                return Ok(None);
            }
            "--dry-run" => dry_run = true,
            "--max" => {
                let raw = next_val(s)?;
                max_freed = Some(parse_size(&raw)?);
            }
            "--store" => store_spec = Some(next_val(s)?),
            "--keep-derivations" => keep_derivations = true,
            "--keep-outputs" => keep_outputs = true,
            "--json" => json = true,
            "--option" => {
                let key = next_val(s)?;
                let val = next_val(s)?;
                match key.as_str() {
                    "keep-derivations" => {
                        keep_derivations = matches!(val.as_str(), "true" | "1" | "yes")
                    }
                    "keep-outputs" => {
                        keep_outputs = matches!(val.as_str(), "true" | "1" | "yes")
                    }
                    _ => {}
                }
            }
            _ => {
                let arity = crate::global_arity(s)
                    .ok_or_else(|| format!("unrecognised store gc flag '{s}'"))?;
                for _ in 0..arity {
                    let _ = next_val(s)?;
                }
            }
        }
    }

    if dry_run && max_freed.is_some() {
        return Err("--max cannot be combined with --dry-run".into());
    }

    Ok(Some(GcCliOptions {
        store_spec,
        dry_run,
        max_freed,
        keep_derivations,
        keep_outputs,
        json,
    }))
}

fn build_gc_config(opts: &GcCliOptions) -> Result<GcConfig, String> {
    let default_store_dir = env::var("NIX_STORE_DIR")
        .ok()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| DEFAULT_STORE_DIR.to_owned());

    let mut cfg = match opts.store_spec.as_deref() {
        Some("daemon") => return Err("daemon GC is unsupported; specify a local store".into()),
        None | Some("" | "auto" | "local") => GcConfig::from_env(),
        Some(other) => {
            if let Some(query) = other.strip_prefix("local?") {
                let mut root: Option<PathBuf> = None;
                let mut store_dir: Option<String> = None;
                for pair in query.split('&') {
                    if pair.is_empty() {
                        continue;
                    }
                    let (k, v) = pair
                        .split_once('=')
                        .ok_or_else(|| format!("invalid store query parameter '{pair}'"))?;
                    match k {
                        "root" => root = Some(PathBuf::from(v)),
                        "store" => store_dir = Some(v.to_owned()),
                        _ => {
                            return Err(format!(
                                "unsupported store query parameter '{k}' in '{other}'"
                            ));
                        }
                    }
                }
                match root {
                    Some(r) => GcConfig::with_root(&r, store_dir),
                    None => {
                        let mut c = GcConfig::from_env();
                        if let Some(sd) = store_dir {
                            c.store_dir = sd.clone();
                            c.physical_store_dir = PathBuf::from(sd);
                        }
                        c
                    }
                }
            } else if other.starts_with('/') {
                GcConfig::with_root(Path::new(other), Some(default_store_dir))
            } else {
                return Err(format!(
                    "unsupported --store '{other}' for native store gc"
                ));
            }
        }
    };

    cfg.dry_run = opts.dry_run;
    cfg.max_freed = opts.max_freed;
    cfg.keep_derivations = opts.keep_derivations;
    cfg.keep_outputs = opts.keep_outputs;
    Ok(cfg)
}

/// Execute native `nix-rs store gc`.
pub fn run(args: &[OsString], out: &mut dyn Write) -> Result<(), String> {
    let Some(opts) = parse_options(args, out)? else {
        return Ok(());
    };
    let cfg = build_gc_config(&opts)?;
    let report = collect_garbage(&cfg).map_err(|e| e.to_string())?;

    if opts.json {
        let payload = json!({
            "dryRun": report.dry_run,
            "roots": report.roots.iter().map(|p| p.as_str()).collect::<Vec<_>>(),
            "livePathCount": report.live_paths.len(),
            "deletedPaths": report.deleted_paths.iter().map(|p| p.as_str()).collect::<Vec<_>>(),
            "bytesFreed": report.bytes_freed,
        });
        serde_json::to_writer(&mut *out, &payload).map_err(|e| e.to_string())?;
        writeln!(out).map_err(|e| e.to_string())?;
        return Ok(());
    }

    let mib = (report.bytes_freed as f64) / (1024.0 * 1024.0);
    if report.dry_run {
        for p in &report.deleted_paths {
            eprintln!("would delete '{p}'");
        }
        eprintln!(
            "{} store paths would be deleted, {mib:.2} MiB would be freed",
            report.deleted_paths.len()
        );
    } else {
        for p in &report.deleted_paths {
            eprintln!("deleting '{p}'");
        }
        eprintln!(
            "{} store paths deleted, {mib:.2} MiB freed",
            report.deleted_paths.len()
        );
    }

    Ok(())
}

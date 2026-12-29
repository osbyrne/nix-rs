//! Native `nix-rs path-info` implementation backed by `nix-rs-store`'s
//! read-only WAL-friendly SQLite reader or the nix-rs Unix service.

use nix_rs_core::StorePath;
use nix_rs_store::daemon::{self, PathQuery};
use nix_rs_store::{
    compute_closure_sizes, follow_links_to_store_path, topo_sort_paths, LocalStoreReader,
    StoreConfig, ValidPathInfo,
};
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::ChildStdin;

#[derive(Clone, Copy, Eq, PartialEq)]
enum JsonFormat {
    V1 = 1,
    V2 = 2,
    V3 = 3,
}

impl JsonFormat {
    fn parse(raw: &str) -> Result<Self, String> {
        match raw {
            "1" => Ok(Self::V1),
            "2" => Ok(Self::V2),
            "3" => Ok(Self::V3),
            other => Err(format!(
                "unsupported --json-format '{other}' (expected 1, 2, or 3)"
            )),
        }
    }
}

struct Options {
    json: bool,
    json_format: JsonFormat,
    pretty: bool,
    recursive: bool,
    show_size: bool,
    show_closure_size: bool,
    show_sigs: bool,
    human_readable: bool,
    all: bool,
    stdin: bool,
    store_spec: Option<String>,
    paths: Vec<String>,
}

fn parse_store_config(spec: Option<&str>) -> Result<StoreConfig, String> {
    let Some(spec) = spec else {
        return Ok(StoreConfig::from_env());
    };
    match spec {
        "" | "auto" | "local" => Ok(StoreConfig::from_env()),
        other => {
            if let Some(query) = other.strip_prefix("local?") {
                let mut root: Option<PathBuf> = None;
                let mut store_dir: Option<String> = None;
                for pair in query.split('&') {
                    if pair.is_empty() {
                        continue;
                    }
                    let (k, v) = pair
                        .split_once('=')
                        .ok_or_else(|| format!("invalid store parameter '{pair}'"))?;
                    match k {
                        "root" => root = Some(PathBuf::from(v)),
                        "store" => store_dir = Some(v.to_owned()),
                        "read-only" => {}
                        _ => {
                            return Err(format!(
                                "unsupported store query parameter '{k}' in '{other}'"
                            ));
                        }
                    }
                }
                let mut cfg = match root {
                    Some(r) => StoreConfig::with_root(&r, store_dir),
                    None => {
                        let mut c = StoreConfig::from_env();
                        if let Some(dir) = store_dir {
                            c.store_dir = dir;
                        }
                        c
                    }
                };
                if cfg.store_dir.is_empty() {
                    cfg.store_dir = nix_rs_core::DEFAULT_STORE_DIR.to_owned();
                }
                Ok(cfg)
            } else if other.starts_with('/') {
                Ok(StoreConfig::with_root(Path::new(other), None))
            } else {
                Err(format!(
                    "unsupported --store '{other}' for native local path-info"
                ))
            }
        }
    }
}

fn parse_options(args: &[OsString], terminal: bool) -> Result<Option<Options>, String> {
    let mut json = false;
    let mut json_format = JsonFormat::V1;
    let mut pretty = terminal;
    let mut recursive = false;
    let mut show_size = false;
    let mut show_closure_size = false;
    let mut show_sigs = false;
    let mut human_readable = false;
    let mut all = false;
    let mut stdin = false;
    let mut store_spec: Option<String> = None;
    let mut paths = Vec::new();

    let mut seen_cmd = false;
    let mut after_double_dash = false;
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        let s = arg.to_str().ok_or("invalid UTF-8 argument")?;
        if after_double_dash {
            paths.push(s.to_owned());
            continue;
        }
        if s == "--" {
            after_double_dash = true;
            continue;
        }
        if !s.starts_with('-') {
            if !seen_cmd {
                seen_cmd = true; // "path-info" itself
            } else {
                paths.push(s.to_owned());
            }
            continue;
        }

        let mut next_val = |flag: &str| {
            iter.next()
                .and_then(|v| v.to_str())
                .ok_or_else(|| format!("missing value for {flag}"))
        };

        match s {
            "--help" => return Ok(None),
            "--version" => {
                // Handled specially by caller via empty sentinel? Return via Err?
                // Instead handle in run() directly by checking version flag below.
                return Err("__VERSION__".into());
            }
            "--json" => json = true,
            "--json-format" => json_format = JsonFormat::parse(next_val(s)?)?,
            "--pretty" => pretty = true,
            "--no-pretty" => pretty = false,
            "-r" | "--recursive" => recursive = true,
            "-s" | "--size" => show_size = true,
            "-S" | "--closure-size" => show_closure_size = true,
            "-h" | "--human-readable" => human_readable = true,
            "--sigs" => show_sigs = true,
            "--all" => all = true,
            "--stdin" => stdin = true,
            "--store" => store_spec = Some(next_val(s)?.to_owned()),
            "--eval-store" => {
                let _ = next_val(s)?;
            }
            // Handle bundled short flags like `-rS`, `-sSh`, `-rsSh`.
            short if short.len() > 2 && short.starts_with('-') && !short.starts_with("--") => {
                for ch in short[1..].chars() {
                    match ch {
                        'r' => recursive = true,
                        's' => show_size = true,
                        'S' => show_closure_size = true,
                        'h' => human_readable = true,
                        'v' | 'L' => {}
                        _ => return Err(format!("unrecognised flag '-{ch}' in '{short}'")),
                    }
                }
            }
            _ => {
                let count = crate::global_arity(s)
                    .ok_or_else(|| format!("unsupported path-info flag '{s}'"))?;
                for _ in 0..count {
                    next_val(s)?;
                }
            }
        }
    }

    Ok(Some(Options {
        json,
        json_format,
        pretty,
        recursive,
        show_size,
        show_closure_size,
        show_sigs,
        human_readable,
        all,
        stdin,
        store_spec,
        paths,
    }))
}

pub fn run(
    args: &[OsString],
    out: &mut dyn Write,
    terminal: bool,
    shadow_stdin: Option<ChildStdin>,
) -> Result<(), String> {
    let mut opts = match parse_options(args, terminal) {
        Ok(Some(o)) => o,
        Ok(None) => {
            return writeln!(
                out,
                "Usage: nix-rs path-info [--json] [--json-format 1|2|3] [--pretty|--no-pretty] \
                 [-r|--recursive] [-s|--size] [-S|--closure-size] [-h|--human-readable] \
                 [--sigs] [--all] [--stdin] [--store STORE] [paths...]"
            )
            .map_err(|e| e.to_string());
        }
        Err(ref s) if s == "__VERSION__" => {
            return writeln!(out, "nix-rs {}", crate::VERSION).map_err(|e| e.to_string());
        }
        Err(e) => return Err(e),
    };

    if opts.stdin {
        let text = io::read_to_string(io::stdin()).map_err(|e| e.to_string())?;
        if let Some(mut pipe) = shadow_stdin {
            pipe.write_all(text.as_bytes()).map_err(|e| e.to_string())?;
        }
        opts.paths
            .extend(text.split_whitespace().map(str::to_owned));
    } else {
        drop(shadow_stdin);
    }

    if opts.all && !opts.paths.is_empty() {
        return Err("--all cannot be combined with explicit store paths".into());
    }
    if !opts.all && opts.paths.is_empty() && !opts.stdin {
        return Err(
            "native path-info expects store paths, --all, or --stdin (flake installables are unsupported)"
                .into(),
        );
    }

    let spec = opts.store_spec.as_deref();
    enum Source {
        Local(LocalStoreReader),
        Daemon(daemon::Client),
    }
    let mut source = match crate::daemon::path_info_socket(spec) {
        Some(socket) => Source::Daemon(daemon::connect(&socket)?),
        None => Source::Local(
            LocalStoreReader::open(parse_store_config(spec)?).map_err(|e| e.to_string())?,
        ),
    };
    let store_dir = match &mut source {
        Source::Daemon(client) => client.daemon_store_dir()?,
        Source::Local(reader) => reader.store_dir().to_owned(),
    };

    // Resolve all CLI path arguments into validated StorePaths.
    let mut requested = Vec::with_capacity(opts.paths.len());
    let mut seen_req = BTreeSet::new();
    for raw in &opts.paths {
        let sp = resolve_arg(&store_dir, raw)?;
        if seen_req.insert(sp.clone()) {
            requested.push(sp);
        }
    }

    let query = if opts.all {
        PathQuery::All
    } else if opts.recursive || opts.show_closure_size {
        PathQuery::Closure
    } else {
        PathQuery::Paths
    };
    let infos = match source {
        Source::Daemon(mut client) => client.daemon_path_infos(&store_dir, query, &requested)?,
        Source::Local(reader) => query.execute(&reader, &requested)?,
    };
    let (target_infos, closure_graph) = if opts.show_closure_size && !opts.recursive && !opts.all {
        let mut selected = BTreeMap::new();
        for p in &requested {
            if let Some(info) = infos.get(p) {
                selected.insert(p.clone(), info.clone());
            }
        }
        (selected, Some(infos))
    } else {
        (infos, None)
    };

    let graph_ref = closure_graph.as_ref().unwrap_or(&target_infos);

    // Compute closure sizes if requested.
    let closure_sizes = if opts.show_closure_size {
        let targets: Vec<StorePath> = target_infos.keys().cloned().collect();
        compute_closure_sizes(&targets, graph_ref)
    } else {
        BTreeMap::new()
    };

    if opts.json {
        write_json(
            &opts,
            &store_dir,
            &requested,
            &target_infos,
            &closure_sizes,
            out,
        )
    } else {
        // In non-JSON mode, any invalid requested path is an error.
        if !opts.all {
            for p in &requested {
                if !target_infos.contains_key(p) {
                    return Err(format!("path '{}' is not valid", p.as_str()));
                }
            }
        }
        write_plain(&opts, &target_infos, &closure_sizes, out)
    }
}

fn resolve_arg(store_dir: &str, raw: &str) -> Result<StorePath, String> {
    if raw.contains('#') {
        return Err(format!(
            "flake installable '{raw}' is unsupported by native path-info; pass a store path"
        ));
    }
    if let Ok(sp) = StorePath::parse_in(store_dir, raw) {
        return Ok(sp);
    }
    follow_links_to_store_path(store_dir, Path::new(raw))
}

fn write_plain(
    opts: &Options,
    infos: &BTreeMap<StorePath, ValidPathInfo>,
    closure_sizes: &BTreeMap<StorePath, u64>,
    out: &mut dyn Write,
) -> Result<(), String> {
    let ordered = topo_sort_paths(infos);
    let extra_cols = opts.show_size || opts.show_closure_size || opts.show_sigs;
    let max_len = if extra_cols {
        ordered.iter().map(|p| p.as_str().len()).max().unwrap_or(0)
    } else {
        0
    };

    for path in &ordered {
        let info = &infos[path];
        if !extra_cols {
            writeln!(out, "{}", path.as_str()).map_err(|e| e.to_string())?;
            continue;
        }
        write!(out, "{:<width$}", path.as_str(), width = max_len).map_err(|e| e.to_string())?;
        if opts.show_size {
            if opts.human_readable {
                write!(out, "\t{}", format_human_size(info.nar_size))
            } else {
                write!(out, "\t{:>11}", info.nar_size)
            }
            .map_err(|e| e.to_string())?;
        }
        if opts.show_closure_size {
            let cs = closure_sizes.get(path).copied().unwrap_or(info.nar_size);
            if opts.human_readable {
                write!(out, "\t{}", format_human_size(cs))
            } else {
                write!(out, "\t{:>11}", cs)
            }
            .map_err(|e| e.to_string())?;
        }
        if opts.show_sigs {
            let mut parts: Vec<String> = Vec::new();
            if info.ultimate {
                parts.push("ultimate".to_owned());
            }
            if let Some(ca) = &info.ca {
                parts.push(format!("ca:{}", ca.as_raw()));
            }
            for sig in &info.signatures {
                parts.push(sig.clone());
            }
            write!(out, "\t{}", parts.join(" ")).map_err(|e| e.to_string())?;
        }
        writeln!(out).map_err(|e| e.to_string())?;
    }
    Ok(())
}

fn write_json(
    opts: &Options,
    store_dir: &str,
    requested: &[StorePath],
    infos: &BTreeMap<StorePath, ValidPathInfo>,
    closure_sizes: &BTreeMap<StorePath, u64>,
    out: &mut dyn Write,
) -> Result<(), String> {
    let mut entries = Map::new();

    for (path, info) in infos {
        let key = match opts.json_format {
            JsonFormat::V1 => path.as_str().to_owned(),
            JsonFormat::V2 | JsonFormat::V3 => path.base_name().to_owned(),
        };
        let cs = if opts.show_closure_size {
            Some(closure_sizes.get(path).copied().unwrap_or(info.nar_size))
        } else {
            None
        };
        entries.insert(key, info_to_json(info, store_dir, opts.json_format, cs)?);
    }

    // Missing requested paths are emitted as `null` in JSON mode.
    if !opts.all {
        for path in requested {
            if !infos.contains_key(path) {
                let key = match opts.json_format {
                    JsonFormat::V1 => path.as_str().to_owned(),
                    JsonFormat::V2 | JsonFormat::V3 => path.base_name().to_owned(),
                };
                entries.insert(key, Value::Null);
            }
        }
    }

    let root = match opts.json_format {
        JsonFormat::V1 => Value::Object(entries),
        JsonFormat::V2 | JsonFormat::V3 => json!({
            "info": Value::Object(entries),
            "storeDir": store_dir,
            "version": opts.json_format as u32,
        }),
    };

    if opts.pretty {
        serde_json::to_writer_pretty(&mut *out, &root)
    } else {
        serde_json::to_writer(&mut *out, &root)
    }
    .map_err(|e| e.to_string())?;
    writeln!(out).map_err(|e| e.to_string())
}

fn info_to_json(
    info: &ValidPathInfo,
    store_dir: &str,
    format: JsonFormat,
    closure_size: Option<u64>,
) -> Result<Value, String> {
    let mut map = Map::new();

    let ca_val = match &info.ca {
        None => Value::Null,
        Some(ca) => match format {
            JsonFormat::V1 => Value::String(ca.as_raw().to_owned()),
            JsonFormat::V2 | JsonFormat::V3 => json!({
                "hash": ca.hash().to_sri(),
                "method": ca.method(),
            }),
        },
    };
    map.insert("ca".into(), ca_val);

    if let Some(cs) = closure_size {
        map.insert("closureSize".into(), json!(cs));
    }

    let deriver_val = match &info.deriver {
        None => Value::Null,
        Some(d) => match format {
            JsonFormat::V1 => Value::String(d.as_str().to_owned()),
            JsonFormat::V2 | JsonFormat::V3 => Value::String(d.base_name().to_owned()),
        },
    };
    map.insert("deriver".into(), deriver_val);

    map.insert("narHash".into(), Value::String(info.nar_hash.to_sri()));
    map.insert("narSize".into(), json!(info.nar_size));

    if info.has_provenance_field {
        let prov_val = match &info.provenance {
            None => Value::Null,
            Some(raw) => serde_json::from_str(raw)
                .map_err(|e| format!("invalid provenance JSON for {}: {e}", info.path))?,
        };
        map.insert("provenance".into(), prov_val);
    }

    let refs: Vec<Value> = info
        .references
        .iter()
        .map(|r| match format {
            JsonFormat::V1 => Value::String(r.as_str().to_owned()),
            JsonFormat::V2 | JsonFormat::V3 => Value::String(r.base_name().to_owned()),
        })
        .collect();
    map.insert("references".into(), Value::Array(refs));
    map.insert("registrationTime".into(), json!(info.registration_time));

    let sigs: Vec<Value> = info
        .signatures
        .iter()
        .map(|s| match format {
            JsonFormat::V1 | JsonFormat::V2 => Value::String(s.clone()),
            JsonFormat::V3 => {
                let (key_name, sig) = ValidPathInfo::split_signature(s).unwrap_or((s, ""));
                json!({
                    "keyName": key_name,
                    "sig": sig,
                })
            }
        })
        .collect();
    map.insert("signatures".into(), Value::Array(sigs));
    map.insert("storeDir".into(), Value::String(store_dir.to_owned()));
    map.insert("ultimate".into(), Value::Bool(info.ultimate));
    map.insert("version".into(), json!(format as u32));

    Ok(Value::Object(map))
}

/// Format byte counts identically to Nix's `renderSize(bytes, /*align=*/true)`.
fn format_human_size(bytes: u64) -> String {
    const UNITS: [&str; 6] = ["KiB", "MiB", "GiB", "TiB", "PiB", "EiB"];
    let mut val = (bytes as f64) / 1024.0;
    let mut unit = 0;
    while val >= 1024.0 && unit + 1 < UNITS.len() {
        val /= 1024.0;
        unit += 1;
    }
    format!("{val:6.1} {}", UNITS[unit])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn human_size_matches_upstream_nix() {
        assert_eq!(format_human_size(96), "   0.1 KiB");
        assert_eq!(format_human_size(200), "   0.2 KiB");
        assert_eq!(format_human_size(952), "   0.9 KiB");
        assert_eq!(format_human_size(984), "   1.0 KiB");
        assert_eq!(format_human_size(1056), "   1.0 KiB");
        assert_eq!(format_human_size(10_152), "   9.9 KiB");
        assert_eq!(format_human_size(62_520), "  61.1 KiB");
        assert_eq!(format_human_size(1_024_080), "1000.1 KiB");
        assert_eq!(format_human_size(1_047_448), "1022.9 KiB");
        assert_eq!(format_human_size(1_052_568), "   1.0 MiB");
        assert_eq!(format_human_size(193_221_032), " 184.3 MiB");
        assert_eq!(format_human_size(1_112_307_736), "   1.0 GiB");
    }
}

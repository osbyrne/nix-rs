use nix_rs_store::{collect_garbage, GcConfig};
use serde_json::json;
use std::io::Write;

pub fn run(cfg: GcConfig, json: bool, out: &mut dyn Write) -> Result<(), String> {
    let report = collect_garbage(&cfg).map_err(|e| e.to_string())?;

    if json {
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

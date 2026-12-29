use nix_rs_store::{daemon, StoreConfig, StoreEndpoint};
use std::ffi::OsString;
use std::path::PathBuf;

pub fn path_info_socket(spec: Option<&str>) -> Option<PathBuf> {
    match spec {
        Some("daemon") => Some(daemon::default_socket()),
        None | Some("" | "auto") => daemon::configured_socket(),
        Some(uri) => uri.strip_prefix("unix://").map(PathBuf::from),
    }
}

pub fn run(args: &[OsString]) -> Result<(), String> {
    let mut socket = daemon::default_socket();
    let mut write = false;
    let mut store = "local";
    let mut seen_command = false;
    let mut args = args.iter();
    while let Some(arg) = args.next() {
        let flag = arg.to_str().ok_or("invalid daemon flag")?;
        match flag {
            "daemon" if !seen_command => seen_command = true,
            "--help" => {
                println!("Usage: nix-rs daemon [--socket PATH] [--store LOCAL_STORE] [--write]\n\
                          Serve store queries and NARs in the foreground. --write permits imports from the daemon UID on Linux.");
                return Ok(());
            }
            "--socket" => socket = args.next().ok_or("missing --socket path")?.into(),
            "--store" => {
                store = args
                    .next()
                    .and_then(|v| v.to_str())
                    .ok_or("missing --store value")?
            }
            "--write" => write = true,
            _ => return Err(format!("unsupported daemon option '{flag}'")),
        }
    }
    let StoreEndpoint::Local { root, store_dir } =
        StoreEndpoint::parse(store, &StoreConfig::from_env().store_dir)?
    else {
        return Err("daemon requires a local store".into());
    };
    daemon::run(&socket, root.as_deref(), &store_dir, write)
}

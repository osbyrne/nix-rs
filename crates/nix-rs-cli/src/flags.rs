//! Typed options shared by the installable commands.
use nix_rs_build::SandboxPathMapping;
use nix_rs_eval::{host_system, parse_nix_path, EvalConfig, Output, SearchPathEntry};
use nix_rs_store::{StoreEndpoint, StoreLayout};
use std::{
    env,
    ffi::OsString,
    path::{Path, PathBuf},
    process::Command,
    time::Duration,
};

#[derive(Default)]
pub struct EvalFlags {
    pub layout: StoreLayout,
    pub system: String,
    pub file: Option<PathBuf>,
    pub expr: Option<String>,
    pub apply: Option<String>,
    pub args_nix: Vec<(String, String)>,
    pub args_str: Vec<(String, String)>,
    pub includes: Vec<SearchPathEntry>,
    pub impure: bool,
    pub offline: bool,
    pub no_update_lock: bool,
    pub refresh: bool,
    pub no_eval_cache: bool,
}

impl EvalFlags {
    pub fn from_expression(&self) -> bool {
        self.file.is_some() || self.expr.is_some()
    }
    pub fn config(&self, output: Output) -> EvalConfig {
        let mut path = self.includes.clone();
        if self.impure {
            if let Ok(value) = env::var("NIX_PATH") {
                path.extend(parse_nix_path(&value));
            }
        }
        EvalConfig {
            store_dir: self.layout.store_dir.clone(),
            physical_store_dir: Some(self.layout.physical_store_dir.clone()),
            ..EvalConfig::default()
        }
        .with_output(output)
        .with_impure(self.impure)
        .with_current_system(self.system.clone())
        .with_nix_path(path)
    }
}

#[derive(Default)]
pub struct StoreFlags {
    pub store: Option<StoreEndpoint>,
    pub eval_store: Option<StoreEndpoint>,
}

pub fn endpoint(spec: &str) -> Result<StoreEndpoint, String> {
    let endpoint = StoreEndpoint::parse(spec, &StoreLayout::from_env().store_dir)?;
    if let StoreEndpoint::Local { root, store_dir } = &endpoint {
        if root.as_ref().is_some_and(|p| {
            !p.is_absolute() || p.components().any(|c| c == std::path::Component::ParentDir)
        }) || !Path::new(store_dir).is_absolute()
            || Path::new(store_dir)
                .components()
                .any(|c| c == std::path::Component::ParentDir)
        {
            return Err(
                "local store requires absolute root and store directories without traversal".into(),
            );
        }
    }
    Ok(endpoint)
}

pub fn layout(endpoint: &StoreEndpoint) -> Result<StoreLayout, String> {
    match endpoint {
        StoreEndpoint::Local {
            root: Some(root),
            store_dir,
        } => Ok(StoreLayout::with_root(root, Some(store_dir.clone()))),
        StoreEndpoint::Local {
            root: None,
            store_dir,
        } => Ok(StoreLayout::new(
            store_dir,
            store_dir,
            StoreLayout::from_env().state_dir,
        )),
        _ => Err("expected a local store".into()),
    }
}

#[derive(Default)]
pub struct SubstituterFlags {
    pub no_substitute: bool,
    pub override_substituters: Option<Vec<String>>,
    pub extra_substituters: Vec<String>,
    pub override_keys: Option<Vec<String>>,
    pub extra_keys: Vec<String>,
}
impl SubstituterFlags {
    pub fn config(&self) -> Result<nix_rs_store::NarInfoConfig, String> {
        let mut cfg = nix_rs_store::narinfo_config_from_nix_conf();
        if let Some(subs) = &self.override_substituters {
            cfg.substituters.clone_from(subs);
        }
        for extra in &self.extra_substituters {
            if !cfg.substituters.contains(extra) {
                cfg.substituters.push(extra.clone());
            }
        }
        if self.override_keys.is_some() {
            cfg.trusted_keys.clear();
        }
        for raw in self.override_keys.iter().flatten().chain(&self.extra_keys) {
            cfg.trusted_keys.push(
                nix_rs_store::TrustedKey::parse(raw)
                    .map_err(|e| format!("invalid trusted public key '{raw}': {e}"))?,
            );
        }
        Ok(cfg)
    }
}

#[derive(Default)]
pub struct SchedulerFlags {
    pub max_jobs: usize,
    pub cores: usize,
    pub keep_going: bool,
    pub force_rebuild: bool,
    pub timeout: Option<Duration>,
    pub max_silent_time: Option<Duration>,
    pub print_build_logs: bool,
    pub no_sandbox: bool,
    pub keep_failed: bool,
    pub sandbox_paths: Vec<SandboxPathMapping>,
}

#[derive(Default)]
pub struct EnvFilterFlags {
    pub ignore_env: bool,
    pub keep_vars: Vec<String>,
    pub unset_vars: Vec<String>,
}
impl EnvFilterFlags {
    pub fn apply(&self, child: &mut Command) {
        if self.ignore_env {
            child.env_clear();
            for name in &self.keep_vars {
                if let Some(value) = env::var_os(name) {
                    child.env(name, value);
                }
            }
        }
        for name in &self.unset_vars {
            child.env_remove(name);
        }
    }
}

#[derive(Default)]
pub struct BuildOptions {
    pub eval: EvalFlags,
    pub stores: StoreFlags,
    pub subs: SubstituterFlags,
    pub scheduler: SchedulerFlags,
    pub no_link: bool,
    pub out_link: PathBuf,
    pub print_out_paths: bool,
    pub json: bool,
    pub targets: Vec<String>,
}

impl BuildOptions {
    pub fn new() -> Self {
        Self {
            eval: EvalFlags {
                system: host_system().into(),
                ..Default::default()
            },
            out_link: "result".into(),
            ..Default::default()
        }
    }
    pub fn setting(&mut self, key: &str, v: &str) -> Result<(), String> {
        let enabled = matches!(v, "true" | "1" | "yes");
        let list = || v.split_ascii_whitespace().map(str::to_owned);
        let invalid = || format!("invalid {key} value '{v}'");
        let seconds = || {
            v.parse::<u64>()
                .map(|n| (n != 0).then(|| Duration::from_secs(n)))
                .map_err(|_| invalid())
        };
        match key {
            "system" => self.eval.system = v.into(),
            "eval-cache" => self.eval.no_eval_cache = !enabled,
            "substituters" => self.subs.override_substituters = Some(list().collect()),
            "extra-substituters" => self.subs.extra_substituters.extend(list()),
            "trusted-public-keys" => self.subs.override_keys = Some(list().collect()),
            "extra-trusted-public-keys" => self.subs.extra_keys.extend(list()),
            "substitute" => self.subs.no_substitute = !enabled,
            "sandbox" => self.scheduler.no_sandbox = matches!(v, "false" | "0" | "no"),
            "max-jobs" => {
                self.scheduler.max_jobs = if v == "auto" {
                    0
                } else {
                    v.parse().map_err(|_| invalid())?
                }
            }
            "cores" => self.scheduler.cores = v.parse().map_err(|_| invalid())?,
            "timeout" | "max-build-time" => self.scheduler.timeout = seconds()?,
            "max-silent-time" => self.scheduler.max_silent_time = seconds()?,
            _ => {}
        }
        Ok(())
    }
}

#[derive(Default)]
pub struct DevFlags {
    pub pretty: bool,
    pub profile: Option<PathBuf>,
    pub redirects: Vec<(String, String)>,
    pub prompt: Option<String>,
    pub prefix: Option<String>,
    pub suffix: Option<String>,
    pub env: EnvFilterFlags,
    pub command: Option<Vec<OsString>>,
    pub phase: Option<String>,
}

#[derive(Default)]
pub struct CopyFlags {
    pub from: Option<StoreEndpoint>,
    pub to: Option<StoreEndpoint>,
    pub no_check_sigs: bool,
    pub no_recursive: bool,
    pub all: bool,
    pub stdin: bool,
    pub substitute_on_destination: bool,
    pub derivation: bool,
}

//! Native `nix-rs print-dev-env` and `nix-rs develop` fast-path for `direnv`
//! and interactive/scripted development shells.
//!
//! Pipeline:
//! 1. Evaluate the target devShell derivation natively via `nix-rs-eval` (flake
//!    installables, `--file`/`-f`, `--expr`, local `.drv`, or saved `--profile`).
//! 2. Realize devShell inputs (`input_srcs` + `input_drvs` outputs):
//!    - Instant local `/nix/store` check (zero network / zero async runtime when warm)
//!    - Concurrent HTTP/2 `.narinfo` + streaming NAR substitution via `nix-rs-store`
//!    - Materialization of in-memory `copied_paths` / `builtins.toFile` artifacts
//!    - Native Linux sandbox fallback build via `nix-rs-build` for unbuilt local inputs
//! 3. Compute the `DevEnv` (variables, bash functions, structured attrs):
//!    - Content-addressed on-disk dev-env cache (`$XDG_CACHE_HOME/nix-rs/dev-env/`)
//!    - Zero-subprocess fast path for derivations without `stdenv` / `__structuredAttrs`
//!    - Fast direct scrubbed `bash` + `get-env.sh` execution for `stdenv` shells
//! 4. Emit `direnv` / `nix-direnv`-compatible bash script (or `--json`) for
//!    `print-dev-env`, or launch the shell / command / build phase for `develop`.

use crate::native::Command as NativeCommand;
use nix_rs_build::{
    BuildConfig, BuildScheduler, BuildTarget, LocalBuildStore, SandboxConfig, SandboxMode,
};
use nix_rs_core::{
    derivation::{Derivation, Output as DrvOutput},
    DispatchMode, Hash, StorePath, DEFAULT_STORE_DIR,
};
use nix_rs_eval::{
    compile, evaluate_flake_with_artifacts, evaluate_with_config_and_artifacts, host_system, parse,
    parse_nix_path, EvalArtifacts, EvalConfig, Output as EvalOutputMode, SearchPathEntry,
};
use nix_rs_fetcher::flake::{fetch, parse_url};
use nix_rs_store::{
    narinfo_config_from_nix_conf, realize_paths, Deduplication, RealizeConfig, TrustedKey,
};
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::ffi::OsString;
use std::fs;
use std::io::Write;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    PrintDevEnv,
    Develop,
}

/// Embedded bash environment capture script (compatible with Nix `get-env.sh`).
/// Receives the destination JSON path as `$1` so no helper environment variable
/// leaks into the captured `declare -p` output.
const GET_ENV_SH: &str = r#"set -e
__nix_rs_out="$1"
shift || true
if [ -n "${NIX_ATTRS_SH_FILE-}" ] && [ -e "$NIX_ATTRS_SH_FILE" ]; then
    source "$NIX_ATTRS_SH_FILE"
fi

export IN_NIX_SHELL=impure
export dontAddDisableDepTrack=1

if [[ -n ${stdenv-} ]] && [[ -e "$stdenv/setup" ]]; then
    source "$stdenv/setup"
fi

set +u
__vars="$(declare -p)"
__functions="$(declare -F)"

__escapeString() {
    local __s="$1"
    __s="${__s//\\/\\\\}"
    __s="${__s//\"/\\\"}"
    __s="${__s//$'\n'/\\n}"
    __s="${__s//$'\r'/\\r}"
    __s="${__s//$'\t'/\\t}"
    __s="${__s//$'\b'/\\b}"
    __s="${__s//$'\f'/\\f}"
    printf '"%s"' "$__s"
}

__dumpEnv() {
    printf '{\n'
    printf '  "version": 1,\n'

    printf '  "bashFunctions": {\n'
    local __first=1
    while read -r __line; do
        if ! [[ $__line =~ ^declare\ -f\ (.*) ]]; then continue; fi
        local __fun_name="${BASH_REMATCH[1]}"
        if [[ $__fun_name == __* ]]; then continue; fi
        local __fun_body
        __fun_body="$(type "$__fun_name")"
        if [[ $__fun_body =~ \{(.*)\} ]]; then
            if [[ -z $__first ]]; then printf ',\n'; else __first=; fi
            __fun_body="${BASH_REMATCH[1]}"
            printf "    "
            __escapeString "$__fun_name"
            printf ':'
            __escapeString "$__fun_body"
        else
            printf "Cannot parse definition of function '%s'.\n" "$__fun_name" >&2
            return 1
        fi
    done < <(printf "%s\n" "$__functions")
    printf '\n  },\n'

    printf '  "variables": {\n'
    local __first=1
    while read -r __line; do
        if ! [[ $__line =~ ^declare\ (-[^ ]*)\ ([^=]*) ]]; then continue; fi
        local __type="${BASH_REMATCH[1]}"
        local __var_name="${BASH_REMATCH[2]}"

        if [[ $__var_name == __nix_rs_out || \
              $__var_name == __vars || \
              $__var_name == __functions || \
              $__var_name =~ ^BASH_ || \
              $__var_name =~ ^COMP_ || \
              $__var_name = _ || \
              $__var_name = DIRSTACK || \
              $__var_name = EUID || \
              $__var_name = FUNCNAME || \
              $__var_name = HISTCMD || \
              $__var_name = HOSTNAME || \
              $__var_name = GROUPS || \
              $__var_name = PIPESTATUS || \
              $__var_name = PWD || \
              $__var_name = RANDOM || \
              $__var_name = SHLVL || \
              $__var_name = SECONDS || \
              $__var_name = EPOCHREALTIME || \
              $__var_name = EPOCHSECONDS \
            ]]; then continue; fi

        if [[ -z $__first ]]; then printf ',\n'; else __first=; fi

        printf "    "
        __escapeString "$__var_name"
        printf ': {'

        if [[ $__type == *x* && $__type != *a* && $__type != *A* ]]; then
            printf '"type": "exported", "value": '
            __escapeString "${!__var_name}"
        elif [[ $__type == -- || $__type == - || $__type == -i ]]; then
            printf '"type": "var", "value": '
            __escapeString "${!__var_name}"
        elif [[ $__type == *a* ]]; then
            printf '"type": "array", "value": ['
            local __first2=1
            local __arr_ref="$__var_name[@]"
            for __i in "${!__arr_ref}"; do
                if [[ -z $__first2 ]]; then printf ', '; else __first2=; fi
                __escapeString "$__i"
            done
            printf ']'
        elif [[ $__type == *A* ]]; then
            printf '"type": "associative", "value": {\n'
            local __first2=1
            declare -n __assoc_ref="$__var_name"
            for __i in "${!__assoc_ref[@]}"; do
                if [[ -z $__first2 ]]; then printf ',\n'; else __first2=; fi
                printf "      "
                __escapeString "$__i"
                printf ": "
                __escapeString "${__assoc_ref[$__i]}"
            done
            printf '\n    }'
        else
            printf '"type": "unknown"'
        fi

        printf "}"
    done < <(printf "%s\n" "$__vars")
    printf '\n  }'

    if [ -n "${NIX_ATTRS_SH_FILE-}" ] && [ -e "$NIX_ATTRS_SH_FILE" ]; then
        printf ',\n  "structuredAttrs": {\n    '
        __escapeString ".attrs.sh"
        printf ': '
        __escapeString "$(<"$NIX_ATTRS_SH_FILE")"
        printf ',\n    '
        __escapeString ".attrs.json"
        printf ': '
        __escapeString "$(<"$NIX_ATTRS_JSON_FILE")"
        printf '\n  }'
    fi

    printf '\n}\n'
}

__dumpEnv > "$__nix_rs_out"
"#;

/// Variables from the capture sandbox that must never overwrite the user's shell.
const IGNORED_BASH_VARS: &[&str] = &[
    "BASH",
    "BASHOPTS",
    "BASHPID",
    "BASH_VERSINFO",
    "EUID",
    "HOME",
    "HOSTTYPE",
    "IFS",
    "LINENO",
    "MACHTYPE",
    "NIX_ATTRS_JSON_FILE",
    "NIX_ATTRS_SH_FILE",
    "NIX_BUILD_TOP",
    "NIX_ENFORCE_PURITY",
    "NIX_LOG_FD",
    "NIX_REMOTE",
    "OLDPWD",
    "OPTERR",
    "OSTYPE",
    "PPID",
    "PS4",
    "PWD",
    "SHELL",
    "SHELLOPTS",
    "SHLVL",
    "SSL_CERT_FILE",
    "TEMP",
    "TEMPDIR",
    "TERM",
    "TMP",
    "TMPDIR",
    "TZ",
    "UID",
    "_",
];

/// Identify whether a `print-dev-env` or `develop` invocation should be handled
/// natively. Explicit local/path/git/github flakes, `--file`, `--expr`, `.drv`,
/// saved profiles, and default `.` run natively; registry installables (e.g.
/// `nixpkgs#hello`) and unsupported remote stores remain passthrough.
pub fn identify(
    args: &[OsString],
    cmd_idx: usize,
    mode: Mode,
    dispatch: DispatchMode,
) -> Option<NativeCommand> {
    if dispatch == DispatchMode::Passthrough {
        return None;
    }

    let tail = &args[cmd_idx + 1..];
    let mut has_expr_or_file = false;
    let mut target: Option<&str> = None;
    let mut i = 0;

    while i < tail.len() {
        let Some(flag) = tail[i].to_str() else {
            return None;
        };
        if flag == "--" {
            if let Some(next) = tail.get(i + 1).and_then(|s| s.to_str()) {
                if target.is_none() {
                    target = Some(next);
                }
            }
            break;
        }
        if mode == Mode::Develop && (flag == "-c" || flag == "--command") {
            break;
        }
        if !flag.starts_with('-') {
            if target.is_none() {
                target = Some(flag);
            }
            i += 1;
            continue;
        }
        match flag {
            "--help" | "--version" => {
                return Some(match mode {
                    Mode::PrintDevEnv => NativeCommand::PrintDevEnv,
                    Mode::Develop => NativeCommand::Develop,
                });
            }
            "--expr" | "--file" | "-f" => {
                has_expr_or_file = true;
                i += 2;
            }
            "--store" | "--eval-store" => {
                let val = tail.get(i + 1).and_then(|s| s.to_str()).unwrap_or("");
                if !is_supported_store_spec(val) {
                    return None;
                }
                i += 2;
            }
            "--profile" | "--system" | "--phase" | "-k" | "--keep" | "-u" | "--unset" | "-I"
            | "--include" | "--substituters" | "--extra-substituters" | "--trusted-public-keys"
            | "--extra-trusted-public-keys" => {
                i += 2;
            }
            "--redirect" | "--arg" | "--argstr" | "--option" => {
                i += 3;
            }
            "--json"
            | "--pretty"
            | "--no-pretty"
            | "--impure"
            | "--offline"
            | "--refresh"
            | "--no-eval-cache"
            | "--eval-cache"
            | "--no-write-lock-file"
            | "--no-update-lock-file"
            | "--no-registries"
            | "--no-use-registries"
            | "--no-warn-dirty"
            | "--warn-dirty"
            | "--show-trace"
            | "--accept-flake-config"
            | "--no-accept-flake-config"
            | "--no-sandbox"
            | "-i"
            | "--ignore-environment"
            | "--unpack"
            | "--configure"
            | "--build"
            | "--check"
            | "--install"
            | "--installcheck" => {
                i += 1;
            }
            _ => {
                let arity = crate::global_arity(flag).unwrap_or(0);
                i += 1 + arity;
            }
        }
    }

    let claim = if has_expr_or_file {
        true
    } else {
        match target {
            None => true,
            Some(raw) => {
                super::flake::explicit(raw)
                    || looks_like_drv(raw)
                    || is_saved_profile_file(Path::new(raw))
            }
        }
    };

    if claim {
        Some(match mode {
            Mode::PrintDevEnv => NativeCommand::PrintDevEnv,
            Mode::Develop => NativeCommand::Develop,
        })
    } else {
        None
    }
}

fn is_supported_store_spec(spec: &str) -> bool {
    spec.is_empty()
        || spec == "auto"
        || spec == "local"
        || spec.starts_with("local?")
        || spec.starts_with('/')
}

fn looks_like_drv(raw: &str) -> bool {
    let base = raw.split_once('^').map_or(raw, |(left, _)| left);
    base.ends_with(".drv")
}

fn is_saved_profile_file(path: &Path) -> bool {
    if !path.is_file() {
        return false;
    }
    if path.extension().and_then(|e| e.to_str()) == Some("drv") {
        return false;
    }
    fs::read_to_string(path)
        .ok()
        .and_then(|s| serde_json::from_str::<Value>(&s).ok())
        .is_some_and(|v| v.get("variables").is_some() && v.get("bashFunctions").is_some())
}

#[derive(Clone, Debug, Default)]
struct PromptConfig {
    prompt: Option<String>,
    prefix: Option<String>,
    suffix: Option<String>,
}

struct DevOptions {
    target: Option<String>,
    file: Option<PathBuf>,
    expr: Option<String>,
    args_nix: Vec<(String, String)>,
    args_str: Vec<(String, String)>,
    includes: Vec<SearchPathEntry>,
    impure: bool,
    offline: bool,
    refresh: bool,
    use_eval_cache: bool,
    no_update_lock: bool,
    system: String,
    json: bool,
    pretty: bool,
    profile: Option<PathBuf>,
    redirects: Vec<(String, String)>,
    store_spec: Option<String>,
    no_sandbox: bool,
    extra_substituters: Vec<String>,
    override_substituters: Option<Vec<String>>,
    extra_keys: Vec<String>,
    override_keys: Option<Vec<String>>,
    prompt: PromptConfig,
    // develop-only options
    ignore_env: bool,
    keep_vars: Vec<String>,
    unset_vars: Vec<String>,
    command: Option<Vec<String>>,
    phase: Option<String>,
}

fn parse_options(
    mode: Mode,
    args: &[OsString],
    terminal: bool,
    out: &mut dyn Write,
) -> Result<Option<DevOptions>, String> {
    let mut opts = DevOptions {
        target: None,
        file: None,
        expr: None,
        args_nix: Vec::new(),
        args_str: Vec::new(),
        includes: Vec::new(),
        impure: false,
        offline: false,
        refresh: false,
        use_eval_cache: true,
        no_update_lock: false,
        system: host_system().to_owned(),
        json: false,
        pretty: terminal,
        profile: None,
        redirects: Vec::new(),
        store_spec: None,
        no_sandbox: false,
        extra_substituters: Vec::new(),
        override_substituters: None,
        extra_keys: Vec::new(),
        override_keys: None,
        prompt: PromptConfig::default(),
        ignore_env: false,
        keep_vars: Vec::new(),
        unset_vars: Vec::new(),
        command: None,
        phase: None,
    };

    let mut seen_cmd = false;
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        let s = arg.to_str().ok_or("expected UTF-8 argument")?;
        if !seen_cmd {
            if !s.starts_with('-') {
                seen_cmd = true;
                continue;
            }
        } else if mode == Mode::Develop && (s == "-c" || s == "--command") {
            let mut cmd_args = Vec::new();
            for rest in iter {
                cmd_args.push(rest.to_str().ok_or("expected UTF-8 command argument")?.to_owned());
            }
            if cmd_args.is_empty() {
                return Err(format!("missing command after {s}"));
            }
            opts.command = Some(cmd_args);
            break;
        } else if s == "--" {
            if let Some(next) = iter.next() {
                let val = next.to_str().ok_or("expected UTF-8 target")?.to_owned();
                if opts.target.is_none() {
                    opts.target = Some(val);
                } else {
                    return Err("expected at most one installable".into());
                }
            }
            break;
        } else if !s.starts_with('-') {
            if opts.target.is_none() {
                opts.target = Some(s.to_owned());
            } else {
                return Err(format!("unexpected extra positional argument '{s}'"));
            }
            continue;
        }

        let mut next_val = |flag: &str| {
            iter.next()
                .and_then(|v| v.to_str())
                .map(str::to_owned)
                .ok_or_else(|| format!("missing value for {flag}"))
        };

        match s {
            "--help" => {
                let usage = match mode {
                    Mode::PrintDevEnv => {
                        "print-dev-env [--json] [--pretty|--no-pretty] [--profile PATH] \
                         [--impure] [--offline] [--system SYS] [-f FILE|--expr EXPR] \
                         [--redirect FROM TO] [INSTALLABLE]"
                    }
                    Mode::Develop => {
                        "develop [--profile PATH] [--impure] [--offline] [--system SYS] \
                         [-f FILE|--expr EXPR] [-i|--ignore-environment] [-k|--keep VAR] \
                         [-u|--unset VAR] [--redirect FROM TO] [--phase NAME|--build|...] \
                         [INSTALLABLE] [-c|--command CMD ARGS...]"
                    }
                };
                writeln!(out, "Usage: nix-rs {usage}").map_err(|e| e.to_string())?;
                return Ok(None);
            }
            "--version" => {
                writeln!(out, "nix-rs {}", crate::VERSION).map_err(|e| e.to_string())?;
                return Ok(None);
            }
            "--impure" => opts.impure = true,
            "--offline" => opts.offline = true,
            "--refresh" => opts.refresh = true,
            "--no-eval-cache" => opts.use_eval_cache = false,
            "--eval-cache" => opts.use_eval_cache = true,
            "--no-update-lock-file" => opts.no_update_lock = true,
            "--no-write-lock-file"
            | "--no-registries"
            | "--no-use-registries"
            | "--no-warn-dirty"
            | "--warn-dirty"
            | "--show-trace"
            | "--accept-flake-config"
            | "--no-accept-flake-config" => {}
            "--no-sandbox" => opts.no_sandbox = true,
            "--json" if mode == Mode::PrintDevEnv => opts.json = true,
            "--pretty" | "--no-pretty" if mode == Mode::PrintDevEnv => opts.pretty = s == "--pretty",
            "--system" => opts.system = next_val(s)?,
            "--profile" => opts.profile = Some(PathBuf::from(next_val(s)?)),
            "--store" | "--eval-store" => opts.store_spec = Some(next_val(s)?),
            "--file" | "-f" => opts.file = Some(PathBuf::from(next_val(s)?)),
            "--expr" => opts.expr = Some(next_val(s)?),
            "-I" | "--include" => {
                opts.includes
                    .push(SearchPathEntry::parse_include(&next_val(s)?));
            }
            "--arg" => {
                let k = next_val(s)?;
                let v = next_val(s)?;
                opts.args_nix.push((k, v));
            }
            "--argstr" => {
                let k = next_val(s)?;
                let v = next_val(s)?;
                opts.args_str.push((k, v));
            }
            "--redirect" => {
                let from = next_val(s)?;
                let to = next_val(s)?;
                opts.redirects.push((from, to));
            }
            "--substituters" => {
                opts.override_substituters = Some(
                    next_val(s)?
                        .split_ascii_whitespace()
                        .map(str::to_owned)
                        .collect(),
                );
            }
            "--extra-substituters" => {
                opts.extra_substituters
                    .extend(next_val(s)?.split_ascii_whitespace().map(str::to_owned));
            }
            "--trusted-public-keys" => {
                opts.override_keys = Some(
                    next_val(s)?
                        .split_ascii_whitespace()
                        .map(str::to_owned)
                        .collect(),
                );
            }
            "--extra-trusted-public-keys" => {
                opts.extra_keys
                    .extend(next_val(s)?.split_ascii_whitespace().map(str::to_owned));
            }
            "--option" => {
                let key = next_val(s)?;
                let val = next_val(s)?;
                match key.as_str() {
                    "system" => opts.system = val,
                    "eval-cache" => opts.use_eval_cache = val != "false" && val != "0",
                    "substituters" => {
                        opts.override_substituters = Some(
                            val.split_ascii_whitespace()
                                .map(str::to_owned)
                                .collect(),
                        );
                    }
                    "extra-substituters" => {
                        opts.extra_substituters
                            .extend(val.split_ascii_whitespace().map(str::to_owned));
                    }
                    "trusted-public-keys" => {
                        opts.override_keys = Some(
                            val.split_ascii_whitespace()
                                .map(str::to_owned)
                                .collect(),
                        );
                    }
                    "extra-trusted-public-keys" => {
                        opts.extra_keys
                            .extend(val.split_ascii_whitespace().map(str::to_owned));
                    }
                    "bash-prompt" => opts.prompt.prompt = Some(val),
                    "bash-prompt-prefix" => opts.prompt.prefix = Some(val),
                    "bash-prompt-suffix" => opts.prompt.suffix = Some(val),
                    _ => {}
                }
            }
            "-i" | "--ignore-environment" if mode == Mode::Develop => opts.ignore_env = true,
            "-k" | "--keep" if mode == Mode::Develop => opts.keep_vars.push(next_val(s)?),
            "-u" | "--unset" if mode == Mode::Develop => opts.unset_vars.push(next_val(s)?),
            "--unpack" if mode == Mode::Develop => opts.phase = Some("unpackPhase".into()),
            "--configure" if mode == Mode::Develop => opts.phase = Some("configurePhase".into()),
            "--build" if mode == Mode::Develop => opts.phase = Some("buildPhase".into()),
            "--check" if mode == Mode::Develop => opts.phase = Some("checkPhase".into()),
            "--install" if mode == Mode::Develop => opts.phase = Some("installPhase".into()),
            "--installcheck" if mode == Mode::Develop => {
                opts.phase = Some("installCheckPhase".into())
            }
            "--phase" if mode == Mode::Develop => opts.phase = Some(next_val(s)?),
            _ => {
                let arity = crate::global_arity(s)
                    .ok_or_else(|| format!("unsupported option '{s}'"))?;
                for _ in 0..arity {
                    let _ = next_val(s)?;
                }
            }
        }
    }

    Ok(Some(opts))
}

/// Captured shell environment corresponding to Nix `print-dev-env --json`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum VarValue {
    Exported(String),
    Var(String),
    Array(Vec<String>),
    Associative(BTreeMap<String, String>),
    Unknown,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DevEnv {
    pub variables: BTreeMap<String, VarValue>,
    pub bash_functions: BTreeMap<String, String>,
    pub structured_attrs: BTreeMap<String, String>,
}

impl DevEnv {
    pub fn from_json_str(raw: &str) -> Result<Self, String> {
        let val: Value =
            serde_json::from_str(raw).map_err(|e| format!("invalid dev-env JSON: {e}"))?;
        Self::from_json_value(&val)
    }

    pub fn from_json_value(val: &Value) -> Result<Self, String> {
        let mut env = DevEnv::default();
        if let Some(funcs) = val.get("bashFunctions").and_then(Value::as_object) {
            for (k, v) in funcs {
                if let Some(body) = v.as_str() {
                    env.bash_functions.insert(k.clone(), body.to_owned());
                }
            }
        }
        let vars = val
            .get("variables")
            .and_then(Value::as_object)
            .ok_or("dev-env JSON missing 'variables' object")?;
        for (k, v) in vars {
            let kind = v.get("type").and_then(Value::as_str).unwrap_or("unknown");
            let parsed = match kind {
                "exported" => VarValue::Exported(
                    v.get("value")
                        .and_then(Value::as_str)
                        .unwrap_or_default()
                        .to_owned(),
                ),
                "var" => VarValue::Var(
                    v.get("value")
                        .and_then(Value::as_str)
                        .unwrap_or_default()
                        .to_owned(),
                ),
                "array" => {
                    let items = v
                        .get("value")
                        .and_then(Value::as_array)
                        .map(|arr| {
                            arr.iter()
                                .filter_map(|x| x.as_str().map(str::to_owned))
                                .collect()
                        })
                        .unwrap_or_default();
                    VarValue::Array(items)
                }
                "associative" => {
                    let map = v
                        .get("value")
                        .and_then(Value::as_object)
                        .map(|obj| {
                            obj.iter()
                                .filter_map(|(ak, av)| {
                                    av.as_str().map(|s| (ak.clone(), s.to_owned()))
                                })
                                .collect()
                        })
                        .unwrap_or_default();
                    VarValue::Associative(map)
                }
                _ => VarValue::Unknown,
            };
            env.variables.insert(k.clone(), parsed);
        }
        if let Some(sa) = val.get("structuredAttrs").and_then(Value::as_object) {
            for (k, v) in sa {
                if let Some(s) = v.as_str() {
                    env.structured_attrs.insert(k.clone(), s.to_owned());
                }
            }
        }
        Ok(env)
    }

    /// Serialize to upstream-compatible `nix print-dev-env --json` format.
    pub fn to_json_value(&self) -> Value {
        let mut funcs = Map::new();
        for (k, v) in &self.bash_functions {
            funcs.insert(k.clone(), Value::String(v.clone()));
        }
        let mut vars = Map::new();
        for (k, v) in &self.variables {
            let entry = match v {
                VarValue::Exported(s) => json!({"type": "exported", "value": s}),
                VarValue::Var(s) => json!({"type": "var", "value": s}),
                VarValue::Array(arr) => json!({"type": "array", "value": arr}),
                VarValue::Associative(map) => json!({"type": "associative", "value": map}),
                VarValue::Unknown => json!({"type": "unknown"}),
            };
            vars.insert(k.clone(), entry);
        }
        let mut root = Map::new();
        root.insert("bashFunctions".into(), Value::Object(funcs));
        root.insert("variables".into(), Value::Object(vars));
        if !self.structured_attrs.is_empty() {
            let mut sa = Map::new();
            for (k, v) in &self.structured_attrs {
                sa.insert(k.clone(), Value::String(v.clone()));
            }
            root.insert("structuredAttrs".into(), Value::Object(sa));
        }
        Value::Object(root)
    }

    /// Serialize with `"version": 1` for profile / cache persistence.
    fn to_profile_json(&self) -> Value {
        let mut val = self.to_json_value();
        if let Some(obj) = val.as_object_mut() {
            obj.insert("version".into(), json!(1));
        }
        val
    }

    /// Render a `direnv` / `nix-direnv`-compatible bash script that restores
    /// variables, arrays, functions, `PATH`, `XDG_DATA_DIRS`, `NIX_BUILD_TOP`,
    /// structured attrs, and evaluates `shellHook`.
    pub fn to_bash(&self, rewrites: &BTreeMap<String, String>) -> String {
        let mut out = String::with_capacity(4096);
        out.push_str("unset shellHook\n");
        out.push_str("PATH=${PATH:-}\n");
        out.push_str("nix_saved_PATH=\"$PATH\"\n");
        out.push_str("XDG_DATA_DIRS=${XDG_DATA_DIRS:-}\n");
        out.push_str("nix_saved_XDG_DATA_DIRS=\"$XDG_DATA_DIRS\"\n");

        let mut emitted_path = false;
        let mut emitted_xdg = false;

        for (name, val) in &self.variables {
            if is_ignored_var(name) || !is_valid_bash_ident(name) {
                continue;
            }
            match val {
                VarValue::Exported(raw) => {
                    let value = apply_rewrites(raw, rewrites);
                    if name == "PATH" {
                        let cleaned = clean_sentinel_path(&value);
                        if cleaned.is_empty() {
                            continue;
                        }
                        emitted_path = true;
                        out.push_str(&format!("PATH={}\nexport PATH\n", escape_shell_arg(&cleaned)));
                    } else {
                        if name == "XDG_DATA_DIRS" {
                            emitted_xdg = true;
                        }
                        out.push_str(&format!(
                            "{name}={}\nexport {name}\n",
                            escape_shell_arg(&value)
                        ));
                    }
                }
                VarValue::Var(raw) => {
                    let value = apply_rewrites(raw, rewrites);
                    out.push_str(&format!("{name}={}\n", escape_shell_arg(&value)));
                }
                VarValue::Array(items) => {
                    out.push_str(&format!("declare -a {name}=("));
                    for item in items {
                        let value = apply_rewrites(item, rewrites);
                        out.push_str(&escape_shell_arg(&value));
                        out.push(' ');
                    }
                    out.push_str(")\n");
                }
                VarValue::Associative(map) => {
                    out.push_str(&format!("declare -A {name}=("));
                    for (k, v) in map {
                        let rk = apply_rewrites(k, rewrites);
                        let rv = apply_rewrites(v, rewrites);
                        out.push_str(&format!(
                            "[{}]={} ",
                            escape_shell_arg(&rk),
                            escape_shell_arg(&rv)
                        ));
                    }
                    out.push_str(")\n");
                }
                VarValue::Unknown => {}
            }
        }

        for (name, body) in &self.bash_functions {
            let rewritten = apply_rewrites(body, rewrites);
            out.push_str(&format!("{name} ()\n{{\n{rewritten}}}\n"));
        }

        if emitted_path {
            out.push_str("PATH=\"$PATH${nix_saved_PATH:+:$nix_saved_PATH}\"\n");
        } else {
            out.push_str("PATH=\"$nix_saved_PATH\"\n");
        }
        if emitted_xdg {
            out.push_str(
                "XDG_DATA_DIRS=\"$XDG_DATA_DIRS${nix_saved_XDG_DATA_DIRS:+:$nix_saved_XDG_DATA_DIRS}\"\n",
            );
        } else {
            out.push_str("XDG_DATA_DIRS=\"$nix_saved_XDG_DATA_DIRS\"\n");
        }

        out.push_str("export NIX_BUILD_TOP=\"$(mktemp -d -t nix-shell.XXXXXX)\"\n");
        out.push_str("export TMP=\"$NIX_BUILD_TOP\"\n");
        out.push_str("export TMPDIR=\"$NIX_BUILD_TOP\"\n");
        out.push_str("export TEMP=\"$NIX_BUILD_TOP\"\n");
        out.push_str("export TEMPDIR=\"$NIX_BUILD_TOP\"\n");

        if !self.structured_attrs.is_empty() {
            if let Some(sh) = self.structured_attrs.get(".attrs.sh") {
                let rewritten = apply_rewrites(sh, rewrites);
                out.push_str(&format!(
                    "export NIX_ATTRS_SH_FILE=\"$NIX_BUILD_TOP/.attrs.sh\"\nprintf '%s' {} > \"$NIX_ATTRS_SH_FILE\"\n",
                    escape_shell_arg(&rewritten)
                ));
            }
            if let Some(js) = self.structured_attrs.get(".attrs.json") {
                let rewritten = apply_rewrites(js, rewrites);
                out.push_str(&format!(
                    "export NIX_ATTRS_JSON_FILE=\"$NIX_BUILD_TOP/.attrs.json\"\nprintf '%s' {} > \"$NIX_ATTRS_JSON_FILE\"\n",
                    escape_shell_arg(&rewritten)
                ));
            }
        }

        out.push_str("eval \"${shellHook:-}\"\n");
        out
    }
}

fn is_ignored_var(name: &str) -> bool {
    IGNORED_BASH_VARS.contains(&name)
}

fn is_valid_bash_ident(name: &str) -> bool {
    let mut chars = name.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    (first.is_ascii_alphabetic() || first == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

fn escape_shell_arg(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('\'');
    for ch in s.chars() {
        if ch == '\'' {
            out.push_str("'\\''");
        } else {
            out.push(ch);
        }
    }
    out.push('\'');
    out
}

fn clean_sentinel_path(path: &str) -> String {
    path.split(':')
        .filter(|entry| !entry.is_empty() && *entry != "/path-not-set")
        .collect::<Vec<_>>()
        .join(":")
}

fn apply_rewrites(input: &str, rewrites: &BTreeMap<String, String>) -> String {
    if rewrites.is_empty() {
        return input.to_owned();
    }
    let mut out = input.to_owned();
    for (from, to) in rewrites {
        if !from.is_empty() && from != to && out.contains(from.as_str()) {
            out = out.replace(from.as_str(), to.as_str());
        }
    }
    out
}

/// Run `nix-rs print-dev-env`.
pub fn run_print_dev_env(
    args: &[OsString],
    out: &mut dyn Write,
    terminal: bool,
) -> Result<(), String> {
    let Some(opts) = parse_options(Mode::PrintDevEnv, args, terminal, out)? else {
        return Ok(());
    };
    let resolved = resolve_dev_env(&opts)?;
    if let Some(profile) = &opts.profile {
        write_profile_generation(profile, &resolved.env)?;
    }

    if opts.json {
        let value = resolved.env.to_json_value();
        let text = if opts.pretty {
            serde_json::to_string_pretty(&value)
        } else {
            serde_json::to_string(&value)
        }
        .map_err(|e| e.to_string())?;
        writeln!(out, "{text}").map_err(|e| e.to_string())
    } else {
        let script = resolved.env.to_bash(&resolved.output_rewrites);
        out.write_all(script.as_bytes()).map_err(|e| e.to_string())
    }
}

/// Run `nix-rs develop` and return the child process exit code.
pub fn run_develop(args: &[OsString]) -> Result<i32, String> {
    let mut help_buf = Vec::new();
    let Some(opts) = parse_options(Mode::Develop, args, false, &mut help_buf)? else {
        std::io::stdout()
            .write_all(&help_buf)
            .map_err(|e| e.to_string())?;
        return Ok(0);
    };

    let resolved = resolve_dev_env(&opts)?;
    if let Some(profile) = &opts.profile {
        write_profile_generation(profile, &resolved.env)?;
    }

    let bash_bin = find_bash(resolved.bash_hint.as_deref())?;
    let dev_script = resolved.env.to_bash(&resolved.output_rewrites);

    let rc_dir = tempfile::Builder::new()
        .prefix("nix-rs-develop-")
        .tempdir()
        .map_err(|e| format!("creating develop rc tempdir: {e}"))?;
    let rc_path = rc_dir.path().join("rc.sh");

    let mut child = Command::new(&bash_bin);
    if opts.ignore_env {
        let mut kept: Vec<(OsString, OsString)> = Vec::new();
        for name in &opts.keep_vars {
            if let Some(val) = env::var_os(name) {
                kept.push((OsString::from(name), val));
            }
        }
        child.env_clear();
        for (k, v) in kept {
            child.env(k, v);
        }
    }
    for name in &opts.unset_vars {
        child.env_remove(name);
    }

    if let Some(cmd_args) = &opts.command {
        let mut script = String::new();
        script.push_str(&dev_script);
        for name in &opts.unset_vars {
            if is_valid_bash_ident(name) {
                script.push_str(&format!("unset {name}\n"));
            }
        }
        script.push_str("exec \"$@\"\n");
        fs::write(&rc_path, &script).map_err(|e| format!("writing develop script: {e}"))?;
        child.arg(&rc_path);
        child.args(cmd_args);
    } else if let Some(phase) = &opts.phase {
        let mut script = String::new();
        script.push_str(&dev_script);
        for name in &opts.unset_vars {
            if is_valid_bash_ident(name) {
                script.push_str(&format!("unset {name}\n"));
            }
        }
        let quoted_phase = escape_shell_arg(phase);
        script.push_str(&format!(
            "if declare -F runPhase >/dev/null 2>&1; then runPhase {quoted_phase}; \
             elif declare -F {quoted_phase} >/dev/null 2>&1; then {phase}; \
             else echo \"nix-rs develop: phase '{phase}' is not defined\" >&2; exit 1; fi\n"
        ));
        fs::write(&rc_path, &script).map_err(|e| format!("writing develop phase script: {e}"))?;
        child.arg(&rc_path);
    } else {
        // Interactive bash shell with `--rcfile`
        let mut script = String::new();
        script.push_str("[ -r \"$HOME/.bashrc\" ] && source \"$HOME/.bashrc\"\n");
        script.push_str(&dev_script);
        for name in &opts.unset_vars {
            if is_valid_bash_ident(name) {
                script.push_str(&format!("unset {name}\n"));
            }
        }
        if let Some(p) = &opts.prompt.prompt {
            script.push_str(&format!("PS1={}\n", escape_shell_arg(p)));
        } else {
            if let Some(prefix) = &opts.prompt.prefix {
                script.push_str(&format!("PS1={}\"$PS1\"\n", escape_shell_arg(prefix)));
            }
            if let Some(suffix) = &opts.prompt.suffix {
                script.push_str(&format!("PS1=\"$PS1\"{}\n", escape_shell_arg(suffix)));
            }
        }
        fs::write(&rc_path, &script).map_err(|e| format!("writing develop rcfile: {e}"))?;
        child.args(["--rcfile", rc_path.to_str().ok_or("non-UTF8 rcfile path")?]);
    }

    let status = child
        .status()
        .map_err(|e| format!("executing {}: {e}", bash_bin.display()))?;
    drop(rc_dir);
    Ok(status.code().unwrap_or(1))
}

struct ResolvedDevEnv {
    env: DevEnv,
    output_rewrites: BTreeMap<String, String>,
    bash_hint: Option<PathBuf>,
}

fn resolve_dev_env(opts: &DevOptions) -> Result<ResolvedDevEnv, String> {
    // Fast path 0: direct saved `--profile` file (e.g. `nix-rs develop /tmp/my-profile`).
    if opts.file.is_none() && opts.expr.is_none() {
        if let Some(target) = &opts.target {
            let p = Path::new(target);
            if is_saved_profile_file(p) {
                let raw = fs::read_to_string(p)
                    .map_err(|e| format!("reading saved profile '{}': {e}", p.display()))?;
                let env = DevEnv::from_json_str(&raw)?;
                let mut rewrites = BTreeMap::new();
                for (from, to) in &opts.redirects {
                    rewrites.insert(from.clone(), to.clone());
                }
                let bash_hint = env.variables.get("builder").and_then(|v| match v {
                    VarValue::Exported(s) | VarValue::Var(s) => Some(PathBuf::from(s)),
                    _ => None,
                });
                return Ok(ResolvedDevEnv {
                    env,
                    output_rewrites: rewrites,
                    bash_hint,
                });
            }
        }
    }

    // 1. Evaluate the derivation natively.
    let eval_drv = evaluate_target_derivation(opts)?;

    // 2. Realize devShell inputs (local fast path -> binary cache -> local materialization -> sandbox build).
    let store_layout = resolve_store_layout(opts.store_spec.as_deref())?;
    let input_remaps = realize_dev_inputs(
        &eval_drv.drv,
        &eval_drv.artifacts,
        &store_layout,
        opts,
    )?;

    // 3. Compute or load cached DevEnv.
    let env = compute_or_load_dev_env(
        &eval_drv.drv_path,
        &eval_drv.drv,
        &input_remaps,
        opts,
    )?;

    // 4. Build output path rewrites (`$PWD/outputs/<out>` + `--redirect`).
    let cwd = env::current_dir().map_err(|e| format!("reading current directory: {e}"))?;
    let mut output_rewrites = BTreeMap::new();
    for (out_name, out_spec) in &eval_drv.drv.outputs {
        let sp = match out_spec {
            DrvOutput::InputAddressed(sp) | DrvOutput::Fixed { path: sp, .. } => Some(sp),
            _ => None,
        };
        if let Some(sp) = sp {
            let mutable = cwd.join("outputs").join(out_name);
            output_rewrites.insert(
                sp.as_str().to_owned(),
                mutable.to_string_lossy().into_owned(),
            );
        }
    }
    for (from, to) in &opts.redirects {
        output_rewrites.insert(from.clone(), to.clone());
    }

    let builder_str = String::from_utf8_lossy(&eval_drv.drv.builder).into_owned();
    let builder_mapped = apply_rewrites(&builder_str, &input_remaps);
    let bash_hint = Some(PathBuf::from(builder_mapped));

    Ok(ResolvedDevEnv {
        env,
        output_rewrites,
        bash_hint,
    })
}

struct EvaluatedDrv {
    drv_path: StorePath,
    drv: Derivation,
    artifacts: EvalArtifacts,
}

fn dev_flake_candidates(fragment: &str, system: &str) -> Result<Value, String> {
    if fragment.is_empty() {
        return Ok(json!([
            ["devShells", system, "default"],
            ["devShell", system],
            ["packages", system, "default"],
            ["defaultPackage", system]
        ]));
    }
    if let Some(absolute) = fragment.strip_prefix('.') {
        return Ok(json!([parse_attr_path(absolute)?]));
    }
    let path = parse_attr_path(fragment)?;
    let mut paths = Vec::new();
    for prefix in ["devShells", "packages", "legacyPackages"] {
        let mut p = vec![prefix.to_string(), system.to_owned()];
        p.extend_from_slice(&path);
        paths.push(p);
    }
    paths.push(path);
    Ok(json!(paths))
}

fn parse_attr_path(s: &str) -> Result<Vec<String>, String> {
    let mut path = Vec::new();
    let mut part = String::new();
    let mut quoted = false;
    for ch in s.chars() {
        match ch {
            '"' => quoted = !quoted,
            '.' if !quoted => path.push(std::mem::take(&mut part)),
            _ => part.push(ch),
        }
    }
    path.push(part);
    if quoted || path.iter().any(String::is_empty) {
        return Err(format!("invalid attribute path '{s}'"));
    }
    Ok(path)
}

fn evaluate_target_derivation(opts: &DevOptions) -> Result<EvaluatedDrv, String> {
    // Case 1: Direct `.drv` store path.
    if opts.file.is_none() && opts.expr.is_none() {
        if let Some(raw) = &opts.target {
            if looks_like_drv(raw) {
                let drv_part = raw.split_once('^').map_or(raw.as_str(), |(l, _)| l);
                let drv_path = StorePath::parse(drv_part).or_else(|_| {
                    let p = Path::new(drv_part);
                    let base = p
                        .file_name()
                        .and_then(|s| s.to_str())
                        .ok_or_else(|| format!("invalid derivation path '{drv_part}'"))?;
                    StorePath::parse(&format!("{DEFAULT_STORE_DIR}/{base}"))
                        .map_err(|e| e.to_string())
                })?;
                let bytes = fs::read(drv_part)
                    .map_err(|e| format!("reading derivation '{drv_part}': {e}"))?;
                let drv = Derivation::parse(&bytes)?;
                let mut artifacts = EvalArtifacts::default();
                artifacts.derivations.insert(drv_path.clone(), drv.clone());
                return Ok(EvaluatedDrv {
                    drv_path,
                    drv,
                    artifacts,
                });
            }
        }
    }

    let mut config = EvalConfig::default()
        .with_output(EvalOutputMode::Raw)
        .with_impure(opts.impure)
        .with_current_system(opts.system.clone());
    if opts.impure {
        let mut nix_path = opts.includes.clone();
        if let Ok(env_path) = env::var("NIX_PATH") {
            nix_path.extend(parse_nix_path(&env_path));
        }
        config.nix_path = nix_path;
    } else if !opts.includes.is_empty() {
        config.nix_path = opts.includes.clone();
    }

    // Case 2: `--file` / `-f` or `--expr`.
    if opts.file.is_some() || opts.expr.is_some() {
        let base_expr = if let Some(file_path) = &opts.file {
            let mut target = file_path.clone();
            if target.is_dir() {
                target = target.join("default.nix");
            }
            let canon = fs::canonicalize(&target)
                .map_err(|e| format!("cannot resolve '{}': {e}", target.display()))?;
            config.base_dir = canon.parent().map(PathBuf::from);
            config.source_name = Some(canon.to_string_lossy().into_owned());
            config.is_file = true;
            format!("import {}", nix_string_literal(&canon.to_string_lossy()))
        } else {
            format!("({})", opts.expr.as_deref().unwrap())
        };

        let mut arg_bindings = String::new();
        for (k, v) in &opts.args_nix {
            arg_bindings.push_str(&format!("{} = ({}); ", nix_string_literal(k), v));
        }
        for (k, v) in &opts.args_str {
            arg_bindings.push_str(&format!(
                "{} = {}; ",
                nix_string_literal(k),
                nix_string_literal(v)
            ));
        }

        let attr_select = if let Some(attr) = &opts.target {
            let parts = parse_attr_path(attr)?;
            let mut sel = String::new();
            for p in parts {
                sel.push_str(&format!(".{}", nix_string_literal(&p)));
            }
            sel
        } else {
            String::new()
        };

        let wrapper = format!(
            "let\n  raw = {base_expr};\n  \
             val = if builtins.isFunction raw then raw {{ {arg_bindings} }} else raw;\n  \
             sel = val{attr_select};\n  \
             target = if builtins.isFunction sel then sel {{ {arg_bindings} }} else sel;\n\
             in if builtins.isAttrs target && builtins.hasAttr \"drvPath\" target \
             then target.drvPath \
             else throw \"expression did not evaluate to a derivation\""
        );
        let ast = parse(&wrapper).map_err(|e| e.to_string())?;
        let program = compile(&ast);
        let output = evaluate_with_config_and_artifacts(&program, &config)?;
        let drv_path = StorePath::parse(output.rendered.trim())
            .map_err(|e| format!("invalid drvPath '{}': {e}", output.rendered))?;
        let drv = output
            .artifacts
            .derivations
            .get(&drv_path)
            .cloned()
            .ok_or_else(|| format!("evaluated derivation '{drv_path}' not found in evaluator heap"))?;
        return Ok(EvaluatedDrv {
            drv_path,
            drv,
            artifacts: output.artifacts,
        });
    }

    // Case 3: Flake installable (default `.`).
    let arg = opts.target.as_deref().unwrap_or(".");
    let (reference, fragment) = arg.split_once('#').unwrap_or((arg, ""));
    let reference = if reference.is_empty() { "." } else { reference };
    let (root, read_lock, _label) =
        if reference.starts_with(['.', '/']) || reference.starts_with("path:") {
            super::metadata::evaluation_root(reference)?
        } else {
            let attrs = parse_url(reference).map_err(|e| e.to_string())?;
            let root = fetch(
                &attrs,
                &env::current_dir().map_err(|e| e.to_string())?,
                opts.offline,
            )
            .map_err(|e| e.to_string())?;
            (root, true, reference.to_owned())
        };

    let paths = dev_flake_candidates(fragment, &opts.system)?;
    let req = json!({
        "readLock": read_lock,
        "noUpdate": opts.no_update_lock,
        "system": opts.system,
        "fragment": if fragment.is_empty() { "devShells.default" } else { fragment },
        "paths": paths,
    });
    let output = evaluate_flake_with_artifacts(
        root,
        &config,
        opts.offline,
        req,
        include_str!("dev_select.nix"),
    )?;
    let drv_path = StorePath::parse(output.rendered.trim())
        .map_err(|e| format!("invalid drvPath '{}': {e}", output.rendered))?;
    let drv = output
        .artifacts
        .derivations
        .get(&drv_path)
        .cloned()
        .ok_or_else(|| format!("evaluated derivation '{drv_path}' not found in evaluator heap"))?;
    Ok(EvaluatedDrv {
        drv_path,
        drv,
        artifacts: output.artifacts,
    })
}

fn nix_string_literal(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '$' => out.push_str("\\$"),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

struct StoreLayout {
    store_dir: String,
    host_store_dir: PathBuf,
    local_root: PathBuf,
    writable_store_dir: PathBuf,
}

fn cache_base_dir() -> PathBuf {
    let raw = if let Some(xdg) = env::var_os("XDG_CACHE_HOME").filter(|v| !v.is_empty()) {
        PathBuf::from(xdg).join("nix-rs")
    } else if let Some(home) = env::var_os("HOME").filter(|v| !v.is_empty()) {
        PathBuf::from(home).join(".cache/nix-rs")
    } else {
        env::temp_dir().join("nix-rs-cache")
    };
    if raw.is_absolute() {
        raw
    } else {
        env::current_dir()
            .map(|cwd| cwd.join(&raw))
            .unwrap_or(raw)
    }
}

fn resolve_store_layout(spec: Option<&str>) -> Result<StoreLayout, String> {
    let default_store_dir = env::var("NIX_STORE_DIR")
        .ok()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| DEFAULT_STORE_DIR.to_owned());

    match spec {
        None | Some("" | "auto" | "local") => {
            let local_root = cache_base_dir().join("local-store");
            let rel = default_store_dir.trim_start_matches('/');
            let writable_store_dir = local_root.join(rel);
            Ok(StoreLayout {
                host_store_dir: PathBuf::from(&default_store_dir),
                store_dir: default_store_dir,
                local_root,
                writable_store_dir,
            })
        }
        Some(other) => {
            if let Some(query) = other.strip_prefix("local?") {
                let mut root: Option<PathBuf> = None;
                let mut store_dir = default_store_dir;
                for pair in query.split('&') {
                    if pair.is_empty() {
                        continue;
                    }
                    let (k, v) = pair
                        .split_once('=')
                        .ok_or_else(|| format!("invalid store parameter '{pair}'"))?;
                    match k {
                        "root" => root = Some(PathBuf::from(v)),
                        "store" => store_dir = v.to_owned(),
                        _ => return Err(format!("unsupported store parameter '{k}'")),
                    }
                }
                let local_root =
                    root.ok_or_else(|| format!("--store '{other}' requires root=<dir>"))?;
                let rel = store_dir.trim_start_matches('/');
                let writable_store_dir = local_root.join(rel);
                Ok(StoreLayout {
                    host_store_dir: PathBuf::from(&store_dir),
                    store_dir,
                    local_root,
                    writable_store_dir,
                })
            } else if other.starts_with('/') {
                let local_root = PathBuf::from(other);
                let rel = default_store_dir.trim_start_matches('/');
                let writable_store_dir = local_root.join(rel);
                Ok(StoreLayout {
                    host_store_dir: PathBuf::from(&default_store_dir),
                    store_dir: default_store_dir,
                    local_root,
                    writable_store_dir,
                })
            } else {
                Err(format!("unsupported --store '{other}'"))
            }
        }
    }
}

/// Realize all `input_srcs` and `input_drvs` outputs required by `drv`.
/// Returns a map of logical `/nix/store/<base>` -> physical path ONLY for paths
/// that had to be materialized/substituted/built outside `host_store_dir`.
fn realize_dev_inputs(
    drv: &Derivation,
    artifacts: &EvalArtifacts,
    layout: &StoreLayout,
    opts: &DevOptions,
) -> Result<BTreeMap<String, String>, String> {
    let mut remaps = BTreeMap::new();

    // Helper: check if path exists in host store; if not, materialize from eval artifacts.
    let materialize_artifact = |sp: &StorePath, remaps: &mut BTreeMap<String, String>| -> Result<bool, String> {
        let host_path = layout.host_store_dir.join(sp.base_name());
        if fs::symlink_metadata(&host_path).is_ok() {
            return Ok(true);
        }
        let local_path = layout.writable_store_dir.join(sp.base_name());
        if fs::symlink_metadata(&local_path).is_ok() {
            remaps.insert(
                sp.as_str().to_owned(),
                local_path.to_string_lossy().into_owned(),
            );
            return Ok(true);
        }
        if let Some(src) = artifacts.copied_paths.get(sp) {
            fs::create_dir_all(&layout.writable_store_dir)
                .map_err(|e| format!("creating writable store dir: {e}"))?;
            materialize_path_atomic(src, &local_path)?;
            remaps.insert(
                sp.as_str().to_owned(),
                local_path.to_string_lossy().into_owned(),
            );
            return Ok(true);
        }
        if let Some(bytes) = artifacts.text_files.get(sp) {
            fs::create_dir_all(&layout.writable_store_dir)
                .map_err(|e| format!("creating writable store dir: {e}"))?;
            materialize_bytes_atomic(bytes, &local_path)?;
            remaps.insert(
                sp.as_str().to_owned(),
                local_path.to_string_lossy().into_owned(),
            );
            return Ok(true);
        }
        Ok(false)
    };

    // 1. Collect all direct input store paths (input_srcs + input_drvs outputs).
    let mut needed_paths: Vec<StorePath> = Vec::new();
    let mut output_to_drv: BTreeMap<StorePath, (StorePath, String)> = BTreeMap::new();

    for sp in &drv.input_srcs {
        if !materialize_artifact(sp, &mut remaps)? {
            needed_paths.push(sp.clone());
        }
    }

    for (dep_drv_path, input) in &drv.input_drvs {
        let dep_drv = load_derivation(dep_drv_path, artifacts, layout)?;
        for out_name in &input.outputs {
            if let Some(out_spec) = dep_drv.outputs.get(out_name) {
                let sp = match out_spec {
                    DrvOutput::InputAddressed(sp) | DrvOutput::Fixed { path: sp, .. } => Some(sp),
                    _ => None,
                };
                if let Some(sp) = sp {
                    output_to_drv.insert(sp.clone(), (dep_drv_path.clone(), out_name.clone()));
                    needed_paths.push(sp.clone());
                }
            }
        }
    }

    // 2. Realize via local store fast path + binary cache substitution.
    let sub_cfg = if opts.offline {
        None
    } else {
        let mut cfg = narinfo_config_from_nix_conf();
        if let Some(override_subs) = &opts.override_substituters {
            cfg.substituters = override_subs.clone();
        }
        for extra in &opts.extra_substituters {
            if !cfg.substituters.contains(extra) {
                cfg.substituters.push(extra.clone());
            }
        }
        if let Some(override_keys) = &opts.override_keys {
            cfg.trusted_keys = override_keys
                .iter()
                .filter_map(|k| TrustedKey::parse(k).ok())
                .collect();
        }
        for extra in &opts.extra_keys {
            if let Ok(k) = TrustedKey::parse(extra) {
                cfg.trusted_keys.push(k);
            }
        }
        if cfg.substituters.is_empty() || cfg.trusted_keys.is_empty() {
            None
        } else {
            Some(cfg)
        }
    };

    let realize_cfg = RealizeConfig {
        host_store_dir: layout.host_store_dir.clone(),
        writable_store_dir: layout.writable_store_dir.clone(),
        store_dir: layout.store_dir.clone(),
        offline: opts.offline,
        substituter_config: sub_cfg,
        deduplication: Deduplication::default(),
    };
    let report = realize_paths(&realize_cfg, &needed_paths)?;
    for (sp, phys) in &report.physical_paths {
        if phys != Path::new(sp.as_str()) {
            remaps.insert(sp.as_str().to_owned(), phys.to_string_lossy().into_owned());
        }
    }

    // 3. Build any remaining missing `input_drvs` natively via `nix-rs-build`.
    if !report.missing.is_empty() {
        let mut build_targets_map: BTreeMap<StorePath, BTreeSet<String>> = BTreeMap::new();
        for missing_sp in &report.missing {
            if let Some((dep_drv_path, out_name)) = output_to_drv.get(missing_sp) {
                build_targets_map
                    .entry(dep_drv_path.clone())
                    .or_default()
                    .insert(out_name.clone());
            }
        }

        if !build_targets_map.is_empty() {
            // Materialize any copied_paths / text_files needed by transitive build derivations.
            for (sp, _) in &artifacts.copied_paths {
                let _ = materialize_artifact(sp, &mut remaps)?;
            }
            for (sp, _) in &artifacts.text_files {
                let _ = materialize_artifact(sp, &mut remaps)?;
            }

            let build_store = LocalBuildStore::open_local_root_in(
                &layout.local_root,
                layout.store_dir.clone(),
            )
            .map_err(|e| format!("opening local build store: {e}"))?
            .with_host_backing_store();

            for (dp, d) in &artifacts.derivations {
                build_store.insert_derivation(dp.clone(), d.clone());
            }

            let targets: Vec<BuildTarget> = build_targets_map
                .into_iter()
                .map(|(drv_path, outputs)| BuildTarget { drv_path, outputs })
                .collect();

            let mut sandbox = SandboxConfig::default();
            if opts.no_sandbox {
                sandbox.mode = SandboxMode::Disabled;
            }
            let scheduler = BuildScheduler::new(
                Arc::new(build_store),
                BuildConfig {
                    sandbox,
                    ..BuildConfig::default()
                },
            );
            let build_report = scheduler
                .build(&targets)
                .map_err(|e| format!("realizing devShell inputs: {e}"))?;

            for outputs in build_report.resolved_targets.values() {
                for sp in outputs.values() {
                    let host_path = layout.host_store_dir.join(sp.base_name());
                    if fs::symlink_metadata(&host_path).is_err() {
                        let local_path = layout.writable_store_dir.join(sp.base_name());
                        remaps.insert(
                            sp.as_str().to_owned(),
                            local_path.to_string_lossy().into_owned(),
                        );
                    }
                }
            }
        }
    }

    Ok(remaps)
}

fn load_derivation(
    drv_path: &StorePath,
    artifacts: &EvalArtifacts,
    layout: &StoreLayout,
) -> Result<Derivation, String> {
    if let Some(d) = artifacts.derivations.get(drv_path) {
        return Ok(d.clone());
    }
    for dir in [&layout.host_store_dir, &layout.writable_store_dir] {
        let p = dir.join(drv_path.base_name());
        if p.is_file() {
            let bytes =
                fs::read(&p).map_err(|e| format!("reading derivation '{}': {e}", p.display()))?;
            return Derivation::parse_in(&layout.store_dir, &bytes);
        }
    }
    Err(format!("cannot find input derivation '{drv_path}'"))
}

fn materialize_bytes_atomic(bytes: &[u8], dest: &Path) -> Result<(), String> {
    if fs::symlink_metadata(dest).is_ok() {
        return Ok(());
    }
    let parent = dest.parent().ok_or("missing parent directory")?;
    let tmp = tempfile::Builder::new()
        .prefix(".nix-rs-mat-")
        .tempfile_in(parent)
        .map_err(|e| format!("creating temp file: {e}"))?;
    fs::write(tmp.path(), bytes).map_err(|e| format!("writing temp file: {e}"))?;
    let _ = fs::set_permissions(tmp.path(), fs::Permissions::from_mode(0o444));
    if let Err(e) = tmp.persist_noclobber(dest) {
        if fs::symlink_metadata(dest).is_err() {
            return Err(format!("publishing '{}': {}", dest.display(), e.error));
        }
    }
    Ok(())
}

fn materialize_path_atomic(src: &Path, dest: &Path) -> Result<(), String> {
    if fs::symlink_metadata(dest).is_ok() {
        return Ok(());
    }
    let parent = dest.parent().ok_or("missing parent directory")?;
    let stage = tempfile::Builder::new()
        .prefix(".nix-rs-copy-")
        .tempdir_in(parent)
        .map_err(|e| format!("creating staging dir: {e}"))?;
    let staged_root = stage.path().join("root");
    copy_recursive(src, &staged_root)?;
    if let Err(e) = fs::rename(&staged_root, dest) {
        if fs::symlink_metadata(dest).is_err() {
            return Err(format!("publishing '{}': {e}", dest.display()));
        }
    }
    Ok(())
}

fn copy_recursive(src: &Path, dst: &Path) -> Result<(), String> {
    let meta = fs::symlink_metadata(src)
        .map_err(|e| format!("stat '{}': {e}", src.display()))?;
    let ft = meta.file_type();
    if ft.is_symlink() {
        let target =
            fs::read_link(src).map_err(|e| format!("readlink '{}': {e}", src.display()))?;
        symlink(&target, dst).map_err(|e| format!("symlink '{}': {e}", dst.display()))?;
    } else if ft.is_dir() {
        fs::create_dir_all(dst).map_err(|e| format!("mkdir '{}': {e}", dst.display()))?;
        for entry in fs::read_dir(src).map_err(|e| format!("readdir '{}': {e}", src.display()))? {
            let entry = entry.map_err(|e| e.to_string())?;
            copy_recursive(&entry.path(), &dst.join(entry.file_name()))?;
        }
    } else {
        fs::copy(src, dst)
            .map_err(|e| format!("copy '{}' -> '{}': {e}", src.display(), dst.display()))?;
        let mode = if meta.permissions().mode() & 0o111 != 0 {
            0o555
        } else {
            0o444
        };
        let _ = fs::set_permissions(dst, fs::Permissions::from_mode(mode));
    }
    Ok(())
}

fn compute_or_load_dev_env(
    drv_path: &StorePath,
    drv: &Derivation,
    input_remaps: &BTreeMap<String, String>,
    opts: &DevOptions,
) -> Result<DevEnv, String> {
    let cache_path = if opts.use_eval_cache {
        let mut key_material = String::from("nix-rs-dev-env-v1\n");
        key_material.push_str(drv_path.as_str());
        key_material.push('\n');
        for (k, v) in input_remaps {
            key_material.push_str(k);
            key_material.push('=');
            key_material.push_str(v);
            key_material.push('\n');
        }
        let digest = Hash::sha256(key_material.as_bytes()).to_hex();
        Some(cache_base_dir().join("dev-env").join(format!("{digest}.json")))
    } else {
        None
    };

    if !opts.refresh {
        if let Some(path) = &cache_path {
            if let Ok(raw) = fs::read_to_string(path) {
                if let Ok(cached) = DevEnv::from_json_str(&raw) {
                    return Ok(cached);
                }
            }
        }
    }

    let needs_bash = drv.env.contains_key(b"stdenv".as_slice())
        || drv.env.contains_key(b"__json".as_slice())
        || drv.env.contains_key(b"passAsFile".as_slice());

    let env = if needs_bash {
        capture_dev_env_via_bash(drv, input_remaps)?
    } else {
        build_dev_env_direct(drv, input_remaps)
    };

    if let Some(path) = &cache_path {
        if let Some(parent) = path.parent() {
            let _ = fs::create_dir_all(parent);
            if let Ok(tmp) = tempfile::Builder::new()
                .prefix(".dev-env-")
                .tempfile_in(parent)
            {
                if let Ok(json_bytes) = serde_json::to_vec(&env.to_profile_json()) {
                    if fs::write(tmp.path(), &json_bytes).is_ok() {
                        let _ = tmp.persist(path);
                    }
                }
            }
        }
    }

    Ok(env)
}

/// Zero-subprocess fast path for pure derivations that do not use `stdenv`,
/// `__structuredAttrs`, or `passAsFile`.
fn build_dev_env_direct(
    drv: &Derivation,
    input_remaps: &BTreeMap<String, String>,
) -> DevEnv {
    let mut env = DevEnv::default();
    let cores = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1);

    for (k, v) in &drv.env {
        let key = String::from_utf8_lossy(k).into_owned();
        let val = apply_rewrites(&String::from_utf8_lossy(v), input_remaps);
        env.variables.insert(key, VarValue::Exported(val));
    }
    env.variables
        .insert("IN_NIX_SHELL".into(), VarValue::Exported("impure".into()));
    env.variables
        .insert("dontAddDisableDepTrack".into(), VarValue::Exported("1".into()));
    env.variables
        .entry("NIX_STORE".into())
        .or_insert_with(|| VarValue::Exported(DEFAULT_STORE_DIR.into()));
    env.variables
        .entry("NIX_BUILD_CORES".into())
        .or_insert_with(|| VarValue::Exported(cores.to_string()));
    env
}

/// Execute `$stdenv/setup` (and optional `__structuredAttrs` / `passAsFile`)
/// directly in a clean scrubbed temporary directory without nix-daemon sandbox
/// overhead.
fn capture_dev_env_via_bash(
    drv: &Derivation,
    input_remaps: &BTreeMap<String, String>,
) -> Result<DevEnv, String> {
    let builder_str = apply_rewrites(&String::from_utf8_lossy(&drv.builder), input_remaps);
    let bash_bin = find_bash(Some(Path::new(&builder_str)))?;

    let build_top = tempfile::Builder::new()
        .prefix("nix-rs-dev-capture-")
        .tempdir()
        .map_err(|e| format!("creating dev capture tempdir: {e}"))?;
    let script_path = build_top.path().join(".nix-rs-get-env.sh");
    let out_json_path = build_top.path().join(".nix-rs-dev-env.json");
    fs::write(&script_path, GET_ENV_SH)
        .map_err(|e| format!("writing get-env.sh: {e}"))?;

    let cores = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1);

    let mut cmd = Command::new(&bash_bin);
    cmd.env_clear()
        .current_dir(build_top.path())
        .env("HOME", "/homeless-shelter")
        .env("NIX_BUILD_TOP", build_top.path())
        .env("TMP", build_top.path())
        .env("TMPDIR", build_top.path())
        .env("TEMP", build_top.path())
        .env("TEMPDIR", build_top.path())
        .env("NIX_STORE", DEFAULT_STORE_DIR)
        .env("NIX_BUILD_CORES", cores.to_string())
        .env("PATH", "/path-not-set")
        .env("TERM", "xterm-256color")
        .env("NIX_LOG_FD", "2");

    if let Some(raw_json) = drv.env.get(b"__json".as_slice()) {
        let json_str = apply_rewrites(&String::from_utf8_lossy(raw_json), input_remaps);
        let attrs_json_path = build_top.path().join(".attrs.json");
        let attrs_sh_path = build_top.path().join(".attrs.sh");
        let parsed: Value = serde_json::from_str(&json_str)
            .map_err(|e| format!("parsing __json structuredAttrs: {e}"))?;
        let attrs_sh = render_structured_attrs_sh(&parsed, drv, input_remaps);
        fs::write(&attrs_json_path, json_str.as_bytes())
            .map_err(|e| format!("writing .attrs.json: {e}"))?;
        fs::write(&attrs_sh_path, attrs_sh.as_bytes())
            .map_err(|e| format!("writing .attrs.sh: {e}"))?;
        cmd.env("NIX_ATTRS_JSON_FILE", &attrs_json_path);
        cmd.env("NIX_ATTRS_SH_FILE", &attrs_sh_path);
    } else {
        let pass_as_file: BTreeSet<String> = drv
            .env
            .get(b"passAsFile".as_slice())
            .map(|b| {
                String::from_utf8_lossy(b)
                    .split_ascii_whitespace()
                    .map(str::to_owned)
                    .collect()
            })
            .unwrap_or_default();

        for (k, v) in &drv.env {
            let key = String::from_utf8_lossy(k).into_owned();
            let val = apply_rewrites(&String::from_utf8_lossy(v), input_remaps);
            if pass_as_file.contains(&key) {
                let hash = Hash::sha256(key.as_bytes()).to_base32();
                let attr_file = build_top.path().join(format!(".attr-{hash}"));
                fs::write(&attr_file, val.as_bytes())
                    .map_err(|e| format!("writing passAsFile '{key}': {e}"))?;
                cmd.env(format!("{key}Path"), &attr_file);
            } else {
                cmd.env(&key, &val);
            }
        }
    }

    let output = cmd
        .arg(&script_path)
        .arg(&out_json_path)
        .output()
        .map_err(|e| format!("running bash ({}): {e}", bash_bin.display()))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let stdout = String::from_utf8_lossy(&output.stdout);
        return Err(format!(
            "evaluating devShell environment failed (exit {}):\n{}{}",
            output.status.code().unwrap_or(1),
            stderr.trim(),
            if stdout.trim().is_empty() {
                String::new()
            } else {
                format!("\nstdout: {}", stdout.trim())
            }
        ));
    }

    let json_raw = fs::read_to_string(&out_json_path)
        .map_err(|e| format!("reading captured dev-env JSON: {e}"))?;
    DevEnv::from_json_str(&json_raw)
}

fn render_structured_attrs_sh(
    parsed: &Value,
    drv: &Derivation,
    input_remaps: &BTreeMap<String, String>,
) -> String {
    let mut sh = String::new();
    if let Some(obj) = parsed.as_object() {
        for (k, v) in obj {
            if k == "outputs" || !is_valid_bash_ident(k) {
                continue;
            }
            match v {
                Value::String(s) => {
                    sh.push_str(&format!("declare {k}={}\n", escape_shell_arg(s)));
                }
                Value::Number(n) => {
                    sh.push_str(&format!("declare {k}={}\n", escape_shell_arg(&n.to_string())));
                }
                Value::Bool(b) => {
                    sh.push_str(&format!("declare {k}={}\n", if *b { "'1'" } else { "''" }));
                }
                Value::Array(arr) => {
                    sh.push_str(&format!("declare -a {k}=("));
                    for item in arr {
                        let s = match item {
                            Value::String(s) => s.clone(),
                            Value::Number(n) => n.to_string(),
                            Value::Bool(true) => "1".into(),
                            Value::Bool(false) | Value::Null => String::new(),
                            other => other.to_string(),
                        };
                        sh.push_str(&escape_shell_arg(&s));
                        sh.push(' ');
                    }
                    sh.push_str(")\n");
                }
                Value::Object(map) => {
                    sh.push_str(&format!("declare -A {k}=("));
                    for (mk, mv) in map {
                        let s = match mv {
                            Value::String(s) => s.clone(),
                            Value::Number(n) => n.to_string(),
                            Value::Bool(true) => "1".into(),
                            Value::Bool(false) | Value::Null => String::new(),
                            other => other.to_string(),
                        };
                        sh.push_str(&format!(
                            "[{}]={} ",
                            escape_shell_arg(mk),
                            escape_shell_arg(&s)
                        ));
                    }
                    sh.push_str(")\n");
                }
                Value::Null => {}
            }
        }
    }
    sh.push_str("declare -A outputs=(");
    for (out_name, out_spec) in &drv.outputs {
        let sp = match out_spec {
            DrvOutput::InputAddressed(sp) | DrvOutput::Fixed { path: sp, .. } => Some(sp),
            _ => None,
        };
        if let Some(sp) = sp {
            let mapped = apply_rewrites(sp.as_str(), input_remaps);
            sh.push_str(&format!(
                "[{}]={} ",
                escape_shell_arg(out_name),
                escape_shell_arg(&mapped)
            ));
        }
    }
    sh.push_str(")\n");
    sh
}

fn bash_supports_v4(path: &Path) -> bool {
    Command::new(path)
        .args(["-c", "[ \"${BASH_VERSINFO[0]:-0}\" -ge 4 ]"])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

fn find_bash(hint: Option<&Path>) -> Result<PathBuf, String> {
    let mut candidates = Vec::new();
    let mut push_candidate = |p: PathBuf| {
        if p.is_file() && !candidates.contains(&p) {
            candidates.push(p);
        }
    };

    if let Some(p) = hint {
        let is_bash = p
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n == "bash" || n.starts_with("bash-"));
        if is_bash {
            push_candidate(p.to_path_buf());
        }
    }
    if let Some(path_var) = env::var_os("PATH") {
        for dir in env::split_paths(&path_var) {
            push_candidate(dir.join("bash"));
        }
    }
    for fallback in [
        "/run/current-system/sw/bin/bash",
        "/opt/homebrew/bin/bash",
        "/usr/local/bin/bash",
        "/usr/bin/bash",
        "/bin/bash",
    ] {
        push_candidate(PathBuf::from(fallback));
    }

    if let Some(modern) = candidates.iter().find(|p| bash_supports_v4(p)) {
        return Ok(modern.clone());
    }
    if let Some(first) = candidates.into_iter().next() {
        return Ok(first);
    }
    Err("unable to locate a `bash` binary for devShell environment setup".into())
}

/// Write a Nix-compatible numbered profile symlink generation:
/// `<profile>-<N>-link -> <cached dev-env JSON>` and `<profile> -> <name>-<N>-link`.
fn write_profile_generation(profile: &Path, env: &DevEnv) -> Result<(), String> {
    let parent = profile
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)
        .map_err(|e| format!("creating profile directory '{}': {e}", parent.display()))?;

    let json_bytes =
        serde_json::to_vec_pretty(&env.to_profile_json()).map_err(|e| e.to_string())?;
    let digest = Hash::sha256(&json_bytes).to_base32();

    let profiles_dir = cache_base_dir().join("profiles");
    fs::create_dir_all(&profiles_dir)
        .map_err(|e| format!("creating profiles cache dir: {e}"))?;
    let artifact = profiles_dir.join(format!("{digest}-dev-env.json"));
    if !artifact.is_file() {
        let tmp = tempfile::Builder::new()
            .prefix(".profile-")
            .tempfile_in(&profiles_dir)
            .map_err(|e| format!("creating profile artifact temp file: {e}"))?;
        fs::write(tmp.path(), &json_bytes)
            .map_err(|e| format!("writing profile artifact: {e}"))?;
        let _ = fs::set_permissions(tmp.path(), fs::Permissions::from_mode(0o444));
        if let Err(e) = tmp.persist_noclobber(&artifact) {
            if !artifact.is_file() {
                return Err(format!("publishing profile artifact: {}", e.error));
            }
        }
    }

    let base_name = profile
        .file_name()
        .and_then(|s| s.to_str())
        .ok_or_else(|| format!("invalid profile path '{}'", profile.display()))?;

    let mut max_gen: u64 = 0;
    if let Ok(entries) = fs::read_dir(parent) {
        let prefix = format!("{base_name}-");
        for entry in entries.flatten() {
            if let Some(name) = entry.file_name().to_str() {
                if let Some(rest) = name.strip_prefix(&prefix).and_then(|s| s.strip_suffix("-link"))
                {
                    if let Ok(n) = rest.parse::<u64>() {
                        max_gen = max_gen.max(n);
                    }
                }
            }
        }
    }
    let next_gen = max_gen + 1;
    let gen_name = format!("{base_name}-{next_gen}-link");
    let gen_link = parent.join(&gen_name);

    if fs::symlink_metadata(&gen_link).is_ok() {
        let _ = fs::remove_file(&gen_link);
    }
    symlink(&artifact, &gen_link)
        .map_err(|e| format!("creating profile generation '{}': {e}", gen_link.display()))?;

    // Atomic symlink swap for `<profile>` -> `<base>-<N>-link`.
    let tmp_link = parent.join(format!(".{base_name}.tmp.{}", std::process::id()));
    let _ = fs::remove_file(&tmp_link);
    symlink(&gen_name, &tmp_link)
        .map_err(|e| format!("creating temporary profile link: {e}"))?;
    fs::rename(&tmp_link, profile)
        .map_err(|e| format!("updating profile symlink '{}': {e}", profile.display()))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escapes_shell_args_and_renders_direnv_compatible_script() {
        let mut env = DevEnv::default();
        env.variables
            .insert("FOO".into(), VarValue::Exported("bar'baz".into()));
        env.variables.insert(
            "PATH".into(),
            VarValue::Exported("/nix/store/aaa-tool/bin:/path-not-set".into()),
        );
        env.variables.insert(
            "HOME".into(),
            VarValue::Exported("/homeless-shelter".into()),
        );
        env.variables.insert(
            "MY_LIST".into(),
            VarValue::Array(vec!["alpha".into(), "beta gamma".into()]),
        );
        let mut assoc = BTreeMap::new();
        assoc.insert("k1".into(), "v1".into());
        env.variables
            .insert("MY_ASSOC".into(), VarValue::Associative(assoc));
        env.variables.insert(
            "shellHook".into(),
            VarValue::Exported("export HOOK_OK=1".into()),
        );
        env.bash_functions
            .insert("myHelper".into(), " echo hi\n".into());

        let script = env.to_bash(&BTreeMap::new());
        assert!(script.starts_with("unset shellHook\n"));
        assert!(script.contains("FOO='bar'\\''baz'\nexport FOO\n"));
        assert!(script.contains("PATH='/nix/store/aaa-tool/bin'\nexport PATH\n"));
        assert!(!script.contains("/path-not-set"));
        assert!(!script.contains("/homeless-shelter"));
        assert!(script.contains("declare -a MY_LIST=('alpha' 'beta gamma' )\n"));
        assert!(script.contains("declare -A MY_ASSOC=(['k1']='v1' )\n"));
        assert!(script.contains("myHelper ()\n{\n echo hi\n}\n"));
        assert!(script.contains("PATH=\"$PATH${nix_saved_PATH:+:$nix_saved_PATH}\"\n"));
        assert!(script.contains("export NIX_BUILD_TOP=\"$(mktemp -d -t nix-shell.XXXXXX)\"\n"));
        assert!(script.ends_with("eval \"${shellHook:-}\"\n"));
    }

    #[test]
    fn profile_generations_increment_cleanly() {
        let tmp = tempfile::tempdir().unwrap();
        let profile = tmp.path().join("flake-profile");
        let mut env = DevEnv::default();
        env.variables
            .insert("A".into(), VarValue::Exported("1".into()));

        write_profile_generation(&profile, &env).unwrap();
        assert_eq!(
            fs::read_link(&profile).unwrap(),
            PathBuf::from("flake-profile-1-link")
        );
        assert!(is_saved_profile_file(&profile));

        write_profile_generation(&profile, &env).unwrap();
        assert_eq!(
            fs::read_link(&profile).unwrap(),
            PathBuf::from("flake-profile-2-link")
        );
    }
}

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

use crate::{
    build::{cache_base_dir, open_build_store, prepare_sources, realize_targets},
    flags::{BuildOptions, DevFlags, EvalFlags},
    flake::Kind,
    installable::Batch,
};
use nix_rs_build::{
    attrs::{escape_shell_arg, is_valid_bash_ident, render_structured_attrs_sh},
    BuildTarget,
};
use nix_rs_core::{derivation::Derivation, Hash, StorePath};
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::env;

use std::fs;
use std::io::Write;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;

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
mapfile -t __vars < <(compgen -v)
__functions="$(declare -F)"

__escapeString() {
    local __s="$1"
    __s="${__s//\\/\\\\}"
    __s="${__s//\"/\\\"}"
    # Bash strings cannot contain NUL. Escape every other JSON control
    # character, including ANSI ESC, without spawning a process per value.
    if [[ $__s == *[$'\001'-$'\037']* ]]; then
        local __n __ctrl __code
        for ((__n=1; __n<32; ++__n)); do
            printf -v __ctrl '\\%03o' "$__n"
            printf -v __ctrl '%b' "$__ctrl"
            printf -v __code '\\u%04x' "$__n"
            __s="${__s//"$__ctrl"/"$__code"}"
        done
    fi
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
    local __var_name __type __decl
    for __var_name in "${__vars[@]}"; do
        if (( BASH_VERSINFO[0] > 4 || (BASH_VERSINFO[0] == 4 && BASH_VERSINFO[1] >= 4) )); then
            __type="-${!__var_name@a}"
        else
            __decl=$(declare -p -- "$__var_name" 2>/dev/null) || continue
            __type=${__decl#declare }
            __type=${__type%% *}
        fi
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
    done
    printf '\n  }'

    if [ -n "${NIX_ATTRS_SH_FILE-}" ] && [ -e "$NIX_ATTRS_SH_FILE" ]; then
        printf ',\n  "structuredAttrs": {\n    '
        __escapeString ".attrs.sh"
        printf ': '
        IFS= read -r -d '' __content < "$NIX_ATTRS_SH_FILE" || :
        __escapeString "$__content"
        printf ',\n    '
        __escapeString ".attrs.json"
        printf ': '
        IFS= read -r -d '' __content < "$NIX_ATTRS_JSON_FILE" || :
        __escapeString "$__content"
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
                        out.push_str(&format!(
                            "PATH={}\nexport PATH\n",
                            escape_shell_arg(&cleaned)
                        ));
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
                    out.push_str(&format!("declare -g -a {name}=("));
                    for item in items {
                        let value = apply_rewrites(item, rewrites);
                        out.push_str(&escape_shell_arg(&value));
                        out.push(' ');
                    }
                    out.push_str(")\n");
                }
                VarValue::Associative(map) => {
                    out.push_str(&format!("declare -g -A {name}=("));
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
    build: BuildOptions,
    opts: DevFlags,
    out: &mut dyn Write,
) -> Result<(), String> {
    let resolved = resolve_dev_env(&build, &opts)?;
    if let Some(profile) = &opts.profile {
        write_profile_generation(profile, &resolved.env)?;
    }

    if build.json {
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
pub fn run_develop(
    build: BuildOptions,
    opts: DevFlags,
    capture: Option<&mut dyn Write>,
) -> Result<i32, String> {
    let resolved = resolve_dev_env(&build, &opts)?;
    if let Some(profile) = &opts.profile {
        write_profile_generation(profile, &resolved.env)?;
    }

    let bash_bin = find_bash(resolved.bash_hint.as_deref())?;
    let mut dev_script = resolved.env.to_bash(&resolved.output_rewrites);

    let rc_dir = tempfile::Builder::new()
        .prefix("nix-rs-develop-")
        .tempdir()
        .map_err(|e| format!("creating develop rc tempdir: {e}"))?;
    let rc_path = rc_dir.path().join("rc.sh");

    let mut child = Command::new(&bash_bin);
    opts.env.apply(&mut child);
    for name in &opts.env.unset_vars {
        if is_valid_bash_ident(name) {
            dev_script.push_str(&format!("unset {name}\n"));
        }
    }
    if let Some(cmd_args) = &opts.command {
        let mut script = String::new();
        script.push_str(&dev_script);
        script.push_str("exec \"$@\"\n");
        fs::write(&rc_path, &script).map_err(|e| format!("writing develop script: {e}"))?;
        child.arg(&rc_path);
        child.args(cmd_args);
    } else if let Some(phase) = &opts.phase {
        let mut script = String::new();
        script.push_str(&dev_script);
        let quoted_phase = escape_shell_arg(phase);
        script.push_str(&format!(
            "if declare -F runPhase >/dev/null 2>&1; then runPhase {quoted_phase}; \
             elif declare -F {quoted_phase} >/dev/null 2>&1; then {quoted_phase}; \
             else echo \"nix-rs develop: phase '{phase}' is not defined\" >&2; exit 1; fi\n"
        ));
        fs::write(&rc_path, &script).map_err(|e| format!("writing develop phase script: {e}"))?;
        child.arg(&rc_path);
    } else {
        // Interactive bash shell with `--rcfile`
        let mut script = String::new();
        script.push_str("[ -r \"$HOME/.bashrc\" ] && source \"$HOME/.bashrc\"\n");
        script.push_str(&dev_script);
        if let Some(p) = &opts.prompt {
            script.push_str(&format!("PS1={}\n", escape_shell_arg(p)));
        } else {
            if let Some(prefix) = &opts.prefix {
                script.push_str(&format!("PS1={}\"$PS1\"\n", escape_shell_arg(prefix)));
            }
            if let Some(suffix) = &opts.suffix {
                script.push_str(&format!("PS1=\"$PS1\"{}\n", escape_shell_arg(suffix)));
            }
        }
        fs::write(&rc_path, &script).map_err(|e| format!("writing develop rcfile: {e}"))?;
        child.args(["--rcfile", rc_path.to_str().ok_or("non-UTF8 rcfile path")?]);
    }

    crate::run_child(&mut child, capture)
}

struct ResolvedDevEnv {
    env: DevEnv,
    output_rewrites: BTreeMap<String, String>,
    bash_hint: Option<PathBuf>,
}

fn saved_profile(path: &Path) -> Option<DevEnv> {
    if path.extension().is_some_and(|ext| ext == "drv") || !path.is_file() {
        return None;
    }
    DevEnv::from_json_str(&fs::read_to_string(path).ok()?).ok()
}

fn resolve_dev_env(build: &BuildOptions, opts: &DevFlags) -> Result<ResolvedDevEnv, String> {
    if !build.eval.uses_expression() {
        if let Some(env) = build
            .targets
            .first()
            .and_then(|s| saved_profile(Path::new(s)))
        {
            let bash_hint = env.variables.get("builder").and_then(|v| match v {
                VarValue::Exported(s) | VarValue::Var(s) => Some(PathBuf::from(s)),
                _ => None,
            });
            return Ok(ResolvedDevEnv {
                env,
                bash_hint,
                output_rewrites: opts.redirects.iter().cloned().collect(),
            });
        }
    }
    let (store, host) = open_build_store(build.stores.store.as_ref(), build.eval.impure)?;
    let batch = Batch::resolve(build, Kind::Dev, &store, false)?;
    let drv_path = &batch.targets.first().ok_or("missing devShell")?.drv_path;
    let drv = store
        .load_shared_derivation(drv_path)
        .map_err(|e| e.to_string())?;
    // A development shell needs the inputs of its root, never the root output.
    prepare_sources(&drv.input_srcs, &batch.artifacts, &store, &host, build)?;
    let targets = drv
        .input_drvs
        .iter()
        .map(|(path, input)| BuildTarget {
            drv_path: path.clone(),
            outputs: input.outputs.iter().map(str::to_owned).collect(),
        })
        .collect::<Vec<_>>();
    let report = realize_targets(&targets, &batch.artifacts, Arc::clone(&store), &host, build)?;
    let mut input_remaps = BTreeMap::new();
    for sp in drv
        .input_srcs
        .iter()
        .chain(report.resolved_targets.values().flat_map(|m| m.values()))
    {
        let path = store
            .resolve_physical_path(sp)
            .ok_or_else(|| format!("missing devShell input '{sp}'"))?;
        if path != Path::new(sp.as_str()) {
            input_remaps.insert(sp.as_str().to_owned(), path.to_string_lossy().into_owned());
        }
    }
    let env = compute_or_load_dev_env(
        drv_path,
        &drv,
        &input_remaps,
        &build.eval,
        store.store_dir(),
    )?;
    // 4. Build output path rewrites (`$PWD/outputs/<out>` + `--redirect`).
    let cwd = env::current_dir().map_err(|e| format!("reading current directory: {e}"))?;
    let mut output_rewrites = BTreeMap::new();
    for (out_name, out_spec) in &drv.outputs {
        if let Some(sp) = out_spec.fixed_path() {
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

    let builder_str = String::from_utf8_lossy(&drv.builder).into_owned();
    let builder_mapped = apply_rewrites(&builder_str, &input_remaps);
    let bash_hint = Some(PathBuf::from(builder_mapped));

    Ok(ResolvedDevEnv {
        env,
        output_rewrites,
        bash_hint,
    })
}

fn compute_or_load_dev_env(
    drv_path: &StorePath,
    drv: &Derivation,
    input_remaps: &BTreeMap<String, String>,
    opts: &EvalFlags,
    store_dir: &str,
) -> Result<DevEnv, String> {
    let cache_path = if !opts.no_eval_cache {
        let mut key_material = String::from("nix-rs-dev-env-v2\n");
        key_material.push_str(drv_path.as_str());
        key_material.push('\n');
        for (k, v) in input_remaps {
            key_material.push_str(k);
            key_material.push('=');
            key_material.push_str(v);
            key_material.push('\n');
        }
        let digest = Hash::sha256(key_material.as_bytes()).to_hex();
        Some(
            cache_base_dir()
                .join("dev-env")
                .join(format!("{digest}.json")),
        )
    } else {
        None
    };

    if !opts.refresh {
        if let Some(path) = &cache_path {
            match fs::read_to_string(path) {
                Ok(raw) => match DevEnv::from_json_str(&raw) {
                    Ok(cached) => return Ok(cached),
                    Err(e) => eprintln!("warning: invalid dev environment cache: {e}"),
                },
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => (),
                Err(e) => return Err(format!("reading dev environment cache: {e}")),
            }
        }
    }

    let needs_bash = drv.env.contains_key(b"stdenv".as_slice())
        || drv.env.contains_key(b"__json".as_slice())
        || drv.env.contains_key(b"passAsFile".as_slice());

    let env = if needs_bash {
        capture_dev_env_via_bash(drv, input_remaps, store_dir)?
    } else {
        build_dev_env_direct(drv, input_remaps, store_dir)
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
    store_dir: &str,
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
    env.variables.insert(
        "dontAddDisableDepTrack".into(),
        VarValue::Exported("1".into()),
    );
    env.variables
        .entry("NIX_STORE".into())
        .or_insert_with(|| VarValue::Exported(store_dir.into()));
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
    store_dir: &str,
) -> Result<DevEnv, String> {
    let builder_str = apply_rewrites(&String::from_utf8_lossy(&drv.builder), input_remaps);
    let bash_bin = find_bash(Some(Path::new(&builder_str)))?;

    let build_top = tempfile::Builder::new()
        .prefix("nix-rs-dev-capture-")
        .tempdir()
        .map_err(|e| format!("creating dev capture tempdir: {e}"))?;
    let script_path = build_top.path().join(".nix-rs-get-env.sh");
    let out_json_path = build_top.path().join(".nix-rs-dev-env.json");
    fs::write(&script_path, GET_ENV_SH).map_err(|e| format!("writing get-env.sh: {e}"))?;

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
        .env("NIX_STORE", store_dir)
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
        let outputs = drv
            .outputs
            .iter()
            .filter_map(|(name, spec)| {
                Some((
                    name.clone(),
                    apply_rewrites(spec.fixed_path()?.as_str(), input_remaps),
                ))
            })
            .collect();
        let attrs_sh = render_structured_attrs_sh(&parsed, &outputs);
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
            crate::exit_status(output.status),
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

fn find_bash(hint: Option<&Path>) -> Result<PathBuf, String> {
    // The derivation builder and PATH take precedence. Defer Apple's
    // system Bash 3 until after the modern package-manager locations.
    let hint = hint.filter(|p| {
        p.file_name()
            .and_then(|name| name.to_str())
            .is_some_and(|s| s == "bash" || s.starts_with("bash-"))
    });
    let path = env::var_os("PATH").unwrap_or_default();
    let candidates = hint
        .map(Path::to_owned)
        .into_iter()
        .chain(
            env::split_paths(&path)
                .filter(|dir| !dir.as_os_str().is_empty())
                .map(|dir| dir.join("bash")),
        )
        .filter(|p| !cfg!(target_os = "macos") || p != Path::new("/bin/bash"))
        .chain(
            [
                "/run/current-system/sw/bin/bash",
                "/opt/homebrew/bin/bash",
                "/usr/local/bin/bash",
                "/usr/bin/bash",
                "/bin/bash",
            ]
            .map(PathBuf::from),
        );
    candidates
        .into_iter()
        .find(|p| {
            p.metadata()
                .is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
        })
        .ok_or_else(|| "unable to locate Bash for devShell setup".into())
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
    fs::create_dir_all(&profiles_dir).map_err(|e| format!("creating profiles cache dir: {e}"))?;
    let artifact = profiles_dir.join(format!("{digest}-dev-env.json"));
    if !artifact.is_file() {
        let tmp = tempfile::Builder::new()
            .prefix(".profile-")
            .tempfile_in(&profiles_dir)
            .map_err(|e| format!("creating profile artifact temp file: {e}"))?;
        fs::write(tmp.path(), &json_bytes).map_err(|e| format!("writing profile artifact: {e}"))?;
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

    // Serialize allocation and the current-generation swap across processes.
    let directory = fs::File::open(parent).map_err(|e| e.to_string())?;
    directory
        .lock()
        .map_err(|e| format!("locking profile directory: {e}"))?;
    let mut max_gen: u64 = 0;
    {
        let entries =
            fs::read_dir(parent).map_err(|e| format!("reading profile directory: {e}"))?;
        let prefix = format!("{base_name}-");
        for entry in entries {
            let entry = entry.map_err(|e| format!("reading profile generation: {e}"))?;
            if let Some(name) = entry.file_name().to_str() {
                if let Some(rest) = name
                    .strip_prefix(&prefix)
                    .and_then(|s| s.strip_suffix("-link"))
                {
                    if let Ok(n) = rest.parse::<u64>() {
                        max_gen = max_gen.max(n);
                    }
                }
            }
        }
    }
    let next_gen = max_gen
        .checked_add(1)
        .ok_or("profile generation overflow")?;
    let gen_name = format!("{base_name}-{next_gen}-link");
    let gen_link = parent.join(&gen_name);

    symlink(&artifact, &gen_link)
        .map_err(|e| format!("creating profile generation '{}': {e}", gen_link.display()))?;

    // Atomic symlink swap for `<profile>` -> `<base>-<N>-link`.
    crate::atomic_symlink(Path::new(&gen_name), profile)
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
        assert!(script.contains("declare -g -a MY_LIST=('alpha' 'beta gamma' )\n"));
        assert!(script.contains("declare -g -A MY_ASSOC=(['k1']='v1' )\n"));
        assert!(script.contains("myHelper ()\n{\n echo hi\n}\n"));
        assert!(script.contains("PATH=\"$PATH${nix_saved_PATH:+:$nix_saved_PATH}\"\n"));
        assert!(script.contains("export NIX_BUILD_TOP=\"$(mktemp -d -t nix-shell.XXXXXX)\"\n"));
        assert!(script.ends_with("eval \"${shellHook:-}\"\n"));
    }

    #[test]
    fn concurrent_profile_generations_are_unique() {
        let tmp = tempfile::tempdir().unwrap();
        let profile = tmp.path().join("profile");
        std::thread::scope(|scope| {
            for _ in 0..8 {
                scope.spawn(|| write_profile_generation(&profile, &DevEnv::default()).unwrap());
            }
        });
        for n in 1..=8 {
            assert!(tmp.path().join(format!("profile-{n}-link")).is_file());
        }
        assert_eq!(fs::read_link(profile).unwrap(), Path::new("profile-8-link"));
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
        assert!(saved_profile(&profile).is_some());

        write_profile_generation(&profile, &env).unwrap();
        assert_eq!(
            fs::read_link(&profile).unwrap(),
            PathBuf::from("flake-profile-2-link")
        );
    }
}

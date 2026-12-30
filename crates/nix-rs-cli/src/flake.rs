//! Native explicit flake installables and read-only flake inspection.
use nix_rs_eval::{evaluate_flake, Output};
use nix_rs_fetcher::flake::{fetch, parse_url};
use serde_json::{json, Value};
use std::{env, io::Write};

#[derive(Clone, Copy, PartialEq)]
pub enum Op {
    Eval,
    Show,
    Check,
}

pub fn explicit(s: &str) -> bool {
    s.starts_with(['.', '/', '#'])
        || ["path:", "github:", "git+", "git:"]
            .iter()
            .any(|prefix| s.starts_with(prefix))
}

pub fn attr_path(s: &str) -> Result<Vec<String>, String> {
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

#[derive(Clone, Copy, PartialEq)]
pub enum Kind {
    Build,
    Run,
    Dev,
}
impl Kind {
    pub fn name(self) -> &'static str {
        match self {
            Self::Build => "build",
            Self::Run => "run",
            Self::Dev => "dev",
        }
    }
    pub fn candidates(self, fragment: &str, system: &str) -> Result<Value, String> {
        let (prefix, default) = match self {
            Self::Build => ("packages", "defaultPackage"),
            Self::Run => ("apps", "defaultApp"),
            Self::Dev => ("devShells", "devShell"),
        };
        if fragment.is_empty() {
            let mut paths = vec![vec![prefix, system, "default"], vec![default, system]];
            if self != Self::Build {
                paths.extend([
                    vec!["packages", system, "default"],
                    vec!["defaultPackage", system],
                ]);
            }
            return Ok(json!(paths));
        }
        if let Some(absolute) = fragment.strip_prefix('.') {
            return Ok(json!([attr_path(absolute)?]));
        }
        let path = attr_path(fragment)?;
        let mut paths = Vec::new();
        for p in [
            prefix,
            if self == Self::Build {
                default
            } else {
                "packages"
            },
            "legacyPackages",
        ] {
            let mut candidate = vec![p.to_owned(), system.to_owned()];
            candidate.extend_from_slice(&path);
            paths.push(candidate);
        }
        paths.push(path);
        Ok(json!(paths))
    }
}

pub fn root(
    reference: &str,
    offline: bool,
) -> Result<(nix_rs_fetcher::flake::Source, bool, String), String> {
    Ok(
        if reference.starts_with(['.', '/']) || reference.starts_with("path:") {
            super::metadata::evaluation_root(reference)?
        } else {
            let attrs = parse_url(reference).map_err(|e| e.to_string())?;
            let root = fetch(
                &attrs,
                &env::current_dir().map_err(|e| e.to_string())?,
                offline,
            )
            .map_err(|e| e.to_string())?;
            (root, true, reference.to_owned())
        },
    )
}

pub struct DisplayOptions {
    pub pretty: bool,
    pub all: bool,
    pub legacy: bool,
}

pub fn run(
    op: Op,
    opts: crate::flags::EvalFlags,
    output: Output,
    arg: &str,
    DisplayOptions {
        pretty,
        all,
        legacy,
    }: DisplayOptions,
    out: &mut dyn Write,
) -> Result<(), String> {
    let mut config = opts.config(output);
    let system = &opts.system;
    let offline = opts.offline;
    let apply = opts.apply;
    let (reference, fragment) = arg.split_once('#').unwrap_or((arg, ""));
    let (root, read_lock, label) =
        root(if reference.is_empty() { "." } else { reference }, offline)?;
    let mut req = json!({"maxDepth":crate::limits::HYDRA_DEPTH,"all":all,"legacy":legacy,"check":op==Op::Check,"noUpdate":opts.no_update_lock,"system":system,"readLock":read_lock});
    let json_output = config.output == Output::Json;
    let projection = if op == Op::Eval {
        req["paths"] = Kind::Build.candidates(fragment, system)?;
        req["fragment"] = json!(fragment);
        let select = include_str!("select.nix");
        match apply {
            Some(f) => format!("request: outputs: ({f}) (({select}) request outputs)"),
            None => select.to_owned(),
        }
    } else {
        if arg.contains('#') {
            return Err("unexpected fragment in flake reference".into());
        }
        config.output = Output::Json;
        include_str!("inspect.nix").to_owned()
    };
    let mut text = evaluate_flake(root, &config, offline, req, &projection)?;
    if op == Op::Check {
        eprintln!("flake outputs validated (evaluation only, builds skipped)");
        return Ok(());
    }
    if op == Op::Show {
        let tree: Value = serde_json::from_str(&text).map_err(|e| e.to_string())?;
        if !json_output {
            let mut display = label;
            render(&tree, "", &mut display);
            return writeln!(out, "{display}").map_err(|e| e.to_string());
        }
        text = inventory(tree).to_string();
    }
    if pretty && json_output {
        let v: Value = serde_json::from_str(&text).map_err(|e| e.to_string())?;
        text = format!("{v:#}");
    }
    if config.output != Output::Raw {
        text.push('\n');
    }
    out.write_all(text.as_bytes()).map_err(|e| e.to_string())
}

fn render(tree: &Value, prefix: &str, out: &mut String) {
    let Some(children) = tree.as_object() else {
        return;
    };
    for (i, (name, node)) in children.iter().enumerate() {
        let last = i + 1 == children.len();
        let branch = if last { "└───" } else { "├───" };
        out.push_str(&format!("\n{prefix}{branch}{name}"));
        if node["unknown"] == true {
            out.push_str(" unknown flake output");
        } else if node["filtered"] == true {
            out.push_str(" omitted (use '--all-systems' to show)");
        } else if node["isLegacy"] == true {
            out.push_str(" omitted (use '--legacy' to show)");
        } else if let Some(what) = node["what"].as_str() {
            out.push_str(": ");
            out.push_str(what);
        } else {
            render(
                &node["children"],
                &format!("{prefix}{}", if last { "    " } else { "│   " }),
                out,
            );
        }
    }
}

fn classic(node: &Value) -> Value {
    if let Some(children) = node["children"].as_object() {
        return children
            .iter()
            .map(|(key, child)| (key.clone(), classic(child)))
            .collect();
    }
    if let Some(name) = node["derivation"]["name"].as_str() {
        let mut drv = json!({"type":"derivation","name":name});
        if node["shortDescription"]
            .as_str()
            .is_some_and(|s| !s.is_empty())
        {
            drv["description"] = node["shortDescription"].clone();
        }
        return drv;
    }
    match node["what"].as_str() {
        Some("app") => json!({"type":"app"}),
        Some("template") => json!({"type":"template","description":node["shortDescription"]}),
        Some("NixOS module") => json!({"type":"nixos-module"}),
        Some("Nixpkgs overlay") => json!({"type":"overlay"}),
        _ if node["unknown"] == true => json!({"type":"unknown"}),
        _ => json!({}),
    }
}

fn inventory(mut tree: Value) -> Value {
    if !super::metadata::uses_inventory() {
        return classic(&json!({"children":tree}));
    }
    let Some(object) = tree.as_object_mut() else {
        return tree;
    };
    for (name, node) in object {
        if node["unknown"] == true {
            continue;
        }
        let doc = match name.as_str() {
            "packages" => "The `packages` flake output contains packages that can be added to a shell using `nix shell`.",
            "checks" => "The `checks` flake output contains derivations that will be built by `nix flake check`.",
            "devShells" => "The `devShells` flake output contains derivations that provide a development environment for `nix develop`.",
            "apps" => "The `apps` output provides commands available via `nix run`.",
            "formatter" => "The `formatter` output specifies the package to use to format the project.",
            "templates" => "The `templates` output provides project templates.",
            "defaultPackage" => "**DEPRECATED**. Use `packages.<system>.default` instead.",
            "defaultApp" => "**DEPRECATED**. Use `apps.<system>.default` instead.",
            "devShell" => "**DEPRECATED**. Use `devShells.<system>.default` instead.",
            "hydraJobs" => "The `hydraJobs` flake output defines derivations to be built by the Hydra continuous integration system.",
            "nixosConfigurations" => "The `nixosConfigurations` flake output defines [NixOS system configurations](https://nixos.org/manual/nixos/stable/#ch-configuration).",
            "nixosModules" => "The `nixosModules` flake output defines importable [NixOS modules](https://nixos.org/manual/nixos/stable/#sec-writing-modules).",
            "overlays" => "The `overlays` flake output defines [\"overlays\"](https://nixos.org/manual/nixpkgs/stable/#chap-overlays) that can be plugged into Nixpkgs.\nOverlays add additional packages or modify or replace existing packages.",
            "legacyPackages" => "The `legacyPackages` flake output is similar to `packages` but different in that it can be nested and thus contain attribute sets that contain more packages.\nSince enumerating packages in nested attribute sets can be inefficient, you should favor `packages` over `legacyPackages`.",
            _ => "",
        };
        *node = json!({"doc":format!("{doc}\n"),"output":node});
    }
    json!({"inventory":tree,"version":2})
}

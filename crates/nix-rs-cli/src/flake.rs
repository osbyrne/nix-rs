//! Native explicit flake installables and read-only flake inspection.
use nix_rs_eval::{evaluate_flake, host_system, parse_nix_path, EvalConfig, Output};
use nix_rs_fetcher::flake::{fetch, parse_url};
use serde_json::{json, Value};
use std::{env, ffi::OsString, io::Write};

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

fn attr_path(s: &str) -> Result<Vec<String>, String> {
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

fn candidates(fragment: &str, system: &str) -> Result<Value, String> {
    if fragment.is_empty() {
        return Ok(json!([
            ["packages", system, "default"],
            ["defaultPackage", system]
        ]));
    }
    if let Some(absolute) = fragment.strip_prefix('.') {
        return Ok(json!([attr_path(absolute)?]));
    }
    let path = attr_path(fragment)?;
    let mut paths = Vec::new();
    for prefix in ["packages", "defaultPackage", "legacyPackages"] {
        let mut p = vec![prefix.to_string(), system.to_owned()];
        p.extend_from_slice(&path);
        paths.push(p);
    }
    paths.push(path);
    Ok(json!(paths))
}

pub fn run(op: Op, args: &[OsString], out: &mut dyn Write) -> Result<(), String> {
    let mut reference = None;
    let mut config = EvalConfig::default();
    let mut system = host_system();
    let mut offline = false;
    let mut pretty = false;
    let mut apply = None;
    let mut words = if op == Op::Eval { 1 } else { 2 };
    let mut req = json!({"all":false,"legacy":false,"check":op==Op::Check,"noUpdate":false});
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        let flag = arg.to_str().ok_or("expected UTF-8 argument")?;
        let mut next = || {
            iter.next()
                .and_then(|s| s.to_str())
                .ok_or_else(|| format!("missing value for {flag}"))
        };
        match flag {
            "--impure" => config.impure = true,
            "--offline" => offline = true,
            "--no-write-lock-file" | "--no-registries" | "--no-use-registries" => {}
            "--no-update-lock-file" => req["noUpdate"] = json!(true),
            "--no-build" if op == Op::Check => {}
            "--all-systems" if op != Op::Eval => req["all"] = json!(true),
            "--legacy" if op == Op::Show => req["legacy"] = json!(true),
            "--json" if op != Op::Check && config.output != Output::Raw => {
                config.output = Output::Json
            }
            "--raw" if op == Op::Eval && config.output != Output::Json => {
                config.output = Output::Raw
            }
            "--pretty" | "--no-pretty" => pretty = flag == "--pretty",
            "--apply" if op == Op::Eval => apply = Some(next()?),
            "--system" => system = next()?,
            "--option" => {
                let key = next()?;
                let value = next()?;
                if key == "system" {
                    system = value;
                }
            }
            "--store" | "--eval-store" => return Err(format!("unsupported flake option {flag}")),
            _ if flag.starts_with('-') => {
                let n = super::global_arity(flag)
                    .ok_or_else(|| format!("unsupported flake option {flag}"))?;
                for _ in 0..n {
                    next()?;
                }
            }
            _ if words > 0 => words -= 1,
            _ if reference.is_none() => reference = Some(flag),
            _ => return Err("expected one flake reference".into()),
        }
    }
    let arg = reference.unwrap_or(".");
    let (reference, fragment) = arg.split_once('#').unwrap_or((arg, ""));
    let reference = if reference.is_empty() { "." } else { reference };
    let (root, read_lock, label) =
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
        };
    req["readLock"] = json!(read_lock);
    req["system"] = json!(system);
    config.current_system = Some(system.to_owned());
    if config.impure {
        config.nix_path = parse_nix_path(&env::var("NIX_PATH").unwrap_or_default());
    }
    let json_output = config.output == Output::Json;
    let projection = if op == Op::Eval {
        req["paths"] = candidates(fragment, system)?;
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
    for (name, node) in tree.as_object_mut().unwrap() {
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

//! Route native expression and file evaluations (`eval --expr ...`,
//! `eval --file ...`, including `--impure` and `-I` / `NIX_PATH`).
//! Explicit flake references use the flake driver. Registry names remain passthrough.
//! Native mode never retries failed expressions.

use crate::native::Command;
use nix_rs_core::DispatchMode;
use nix_rs_eval::{
    bytecode::Program, compile, evaluate_file, evaluate_with_config, parse, parse_nix_path,
    EvalConfig, Output, SearchPathEntry,
};
use std::{env, ffi::OsString, io::Write, path::PathBuf};

enum Source {
    Expr(Program),
    File(PathBuf),
}

pub struct Expression {
    source: Source,
    config: EvalConfig,
}

pub fn identify(args: &[OsString], eval_idx: usize, mode: DispatchMode) -> Option<Command> {
    if mode == DispatchMode::Passthrough {
        return None;
    }
    let tail = &args[eval_idx + 1..];
    let has_expr_or_file = tail
        .iter()
        .any(|arg| arg == "--expr" || arg == "--file" || arg == "-f");
    if !has_expr_or_file {
        return tail
            .iter()
            .filter_map(|s| s.to_str())
            .any(super::flake::explicit)
            .then_some(Command::Flake(super::flake::Op::Eval));
    }
    let expr = Expression::parse(&args[..eval_idx], tail);
    Some(Command::Eval(expr.map(Box::new)))
}

impl Expression {
    fn parse(global_args: &[OsString], eval_args: &[OsString]) -> Result<Self, String> {
        let mut expr_source = None;
        let mut file_path = None;
        let mut output = Output::Nix;
        let mut impure = false;
        let mut includes: Vec<SearchPathEntry> = Vec::new();

        // Collect any -I / --include flags passed before the `eval` subcommand.
        let mut g_iter = global_args.iter();
        while let Some(arg) = g_iter.next() {
            let Some(flag) = arg.to_str() else { continue };
            match flag {
                "-I" | "--include" => {
                    let val = g_iter
                        .next()
                        .and_then(|s| s.to_str())
                        .ok_or_else(|| format!("missing value for {flag}"))?;
                    includes.push(SearchPathEntry::parse_include(val));
                }
                _ => {
                    if let Some(arity) = crate::global_arity(flag) {
                        for _ in 0..arity {
                            let _ = g_iter.next();
                        }
                    }
                }
            }
        }

        let mut args = eval_args.iter();
        while let Some(arg) = args.next() {
            let flag = arg.to_str().ok_or("invalid eval option")?;
            match flag {
                "--expr" if expr_source.is_none() && file_path.is_none() => {
                    expr_source = Some(
                        args.next()
                            .and_then(|s| s.to_str())
                            .ok_or("missing expression")?,
                    );
                }
                "--file" | "-f" if expr_source.is_none() && file_path.is_none() => {
                    let p = args.next().ok_or("missing file path")?;
                    file_path = Some(PathBuf::from(p));
                }
                "--json" if output != Output::Raw => output = Output::Json,
                "--raw" if output != Output::Json => output = Output::Raw,
                "--impure" => impure = true,
                "-I" | "--include" => {
                    let val = args
                        .next()
                        .and_then(|s| s.to_str())
                        .ok_or_else(|| format!("missing value for {flag}"))?;
                    includes.push(SearchPathEntry::parse_include(val));
                }
                _ => {
                    let arity = crate::global_arity(flag)
                        .ok_or_else(|| format!("unsupported eval argument '{flag}'"))?;
                    for _ in 0..arity {
                        args.next()
                            .ok_or_else(|| format!("missing value for {flag}"))?;
                    }
                }
            }
        }

        let mut nix_path = Vec::new();
        if impure {
            nix_path.extend(includes);
            if let Ok(env_path) = env::var("NIX_PATH") {
                nix_path.extend(parse_nix_path(&env_path));
            }
        }

        let config = EvalConfig::default()
            .with_output(output)
            .with_impure(impure)
            .with_nix_path(nix_path);

        let source = if let Some(src) = expr_source {
            let ast = parse(src).map_err(|e| e.to_string())?;
            Source::Expr(compile(&ast))
        } else if let Some(path) = file_path {
            Source::File(path)
        } else {
            return Err("missing expression or file".into());
        };

        Ok(Self { source, config })
    }

    pub fn run(&self, out: &mut dyn Write) -> Result<(), String> {
        let mut text = match &self.source {
            Source::Expr(program) => evaluate_with_config(program, &self.config)?,
            Source::File(path) => evaluate_file(path, &self.config)?,
        };
        if self.config.output != Output::Raw {
            text.push('\n');
        }
        out.write_all(text.as_bytes()).map_err(|e| e.to_string())
    }
}

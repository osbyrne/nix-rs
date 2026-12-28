//! Route pure expression evaluations (`eval --expr ...`). File, flake, and
//! `--impure` evaluations remain passthrough to bootstrap Nix. Native mode
//! never retries failed expressions.
use crate::native::Command;
use nix_rs_core::DispatchMode;
use nix_rs_eval::{bytecode::Program, compile, evaluate, parse, Output};
use std::{ffi::OsString, io::Write};

pub struct Expression {
    program: Program,
    output: Output,
}

pub fn identify(args: &[OsString], mode: DispatchMode) -> Option<Command> {
    if mode == DispatchMode::Passthrough
        || !args.iter().any(|arg| arg == "--expr")
        || args.iter().any(|arg| arg == "--impure")
    {
        return None;
    }
    let expr = Expression::parse(args);
    Some(Command::Eval(expr.map(Box::new)))
}

impl Expression {
    fn parse(args: &[OsString]) -> Result<Self, String> {
        let mut source = None;
        let mut output = Output::Nix;
        let mut args = args.iter();
        while let Some(arg) = args.next() {
            let flag = arg.to_str().ok_or("invalid eval option")?;
            match flag {
                "--expr" if source.is_none() => {
                    source = Some(
                        args.next()
                            .and_then(|s| s.to_str())
                            .ok_or("missing expression")?,
                    );
                }
                "--json" if output != Output::Raw => output = Output::Json,
                "--raw" if output != Output::Json => output = Output::Raw,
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
        let ast = parse(source.ok_or("missing expression")?).map_err(|e| e.to_string())?;
        Ok(Self {
            program: compile(&ast),
            output,
        })
    }

    pub fn run(&self, out: &mut dyn Write) -> Result<(), String> {
        let mut text = evaluate(&self.program, self.output)?;
        if self.output != Output::Raw {
            text.push('\n');
        }
        out.write_all(text.as_bytes()).map_err(|e| e.to_string())
    }
}

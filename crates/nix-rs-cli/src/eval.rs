use crate::flags::EvalFlags;
use nix_rs_eval::{compile, evaluate_file, evaluate_with_config, parse, Output};
use std::io::Write;

pub fn run(opts: EvalFlags, output: Output, out: &mut dyn Write) -> Result<(), String> {
    let config = opts.config(output);
    let mut text = if let Some(file) = opts.file {
        if opts.apply.is_some() {
            return Err("--apply with --file is unsupported".into());
        }
        evaluate_file(&file, &config)?
    } else {
        let mut src = opts.expr.ok_or("missing expression")?;
        if let Some(apply) = opts.apply {
            src = format!("({apply}) ({src})");
        }
        let ast = parse(&src).map_err(|e| e.to_string())?;
        evaluate_with_config(&compile(&ast), &config)?
    };
    if output != Output::Raw {
        text.push('\n');
    }
    out.write_all(text.as_bytes()).map_err(|e| e.to_string())
}

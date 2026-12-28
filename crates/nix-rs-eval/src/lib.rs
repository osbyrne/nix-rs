//! Native Nix syntax, bytecode compiler and parallel lazy stack machine.
//!
//! Use [parse] to build a source-backed [ast::Ast], or [lexer::Lexer] to
//! stream tokens. No file system access or evaluator state is required.

#[forbid(unsafe_code)]
pub mod ast;
#[forbid(unsafe_code)]
pub mod bytecode;
#[forbid(unsafe_code)]
mod compiler;
#[forbid(unsafe_code)]
mod diagnostic;
#[forbid(unsafe_code)]
pub mod lexer;
#[forbid(unsafe_code)]
mod literal;
#[forbid(unsafe_code)]
mod parser;
#[forbid(unsafe_code)]
mod validate;
mod vm;

pub use compiler::compile;
pub use diagnostic::{Span, SyntaxError};
pub use literal::Fragment;
pub use parser::parse;
pub use vm::flake::evaluate_flake;
pub use vm::{
    evaluate, evaluate_file, evaluate_with_config, evaluate_with_options, host_system,
    parse_nix_path, EvalConfig, EvalOptions, Output, SearchPathEntry,
};

pub const STATUS: &str = "native";

#[cfg(test)]
#[forbid(unsafe_code)]
mod compiler_tests;
#[cfg(test)]
#[forbid(unsafe_code)]
mod corpus;
#[cfg(test)]
#[forbid(unsafe_code)]
mod tests;

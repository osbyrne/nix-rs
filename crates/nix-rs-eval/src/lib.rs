//! Native Nix syntax, bytecode compiler and parallel lazy stack machine.
//!
//! Use [parse] to build a source-backed [ast::Ast], or [lexer::Lexer] to
//! stream tokens. No file system access or evaluator state is required.

pub mod ast;
pub mod bytecode;
mod compiler;
mod diagnostic;
pub mod lexer;
mod literal;
mod parser;
mod validate;
mod vm;

pub use compiler::compile;
pub use diagnostic::{Span, SyntaxError};
pub use literal::Fragment;
pub use parser::parse;
pub use vm::{evaluate, evaluate_with_options, EvalOptions, Output};

pub const STATUS: &str = "native";

#[cfg(test)]
mod compiler_tests;
#[cfg(test)]
mod corpus;
#[cfg(test)]
mod tests;

//! Native Nix syntax front end. Evaluation is still routed through passthrough.
//!
//! Use [parse] to build a source-backed [ast::Ast], or [lexer::Lexer] to
//! stream tokens. No file system access or evaluator state is required.

pub mod ast;
mod diagnostic;
pub mod lexer;
mod literal;
mod parser;
mod validate;

pub use diagnostic::{Span, SyntaxError};
pub use literal::Fragment;
pub use parser::parse;

pub const STATUS: &str = "passthrough";

#[cfg(test)]
mod corpus;
#[cfg(test)]
mod tests;

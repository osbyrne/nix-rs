//! Native Nix syntax front end. Evaluation is still routed through passthrough.

mod diagnostic;
pub mod lexer;

pub use diagnostic::{Span, SyntaxError};

pub const STATUS: &str = "passthrough";

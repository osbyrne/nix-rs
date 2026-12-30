use std::fmt;

/// Half-open UTF-8 byte offsets into the original expression.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Span {
    pub start: u32,
    pub end: u32,
}

impl Span {
    pub fn text(self, source: &str) -> &str {
        &source[self.start as usize..self.end as usize]
    }
}

/// A syntax diagnostic with a one-based line and character column.
/// Only the error path scans for line breaks and copies a source excerpt.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SyntaxError {
    pub span: Span,
    pub line: usize,
    pub column: usize,
    pub message: String,
    excerpt: String,
}

impl SyntaxError {
    pub(crate) fn new(source: &str, span: Span, message: impl Into<String>) -> Self {
        let before = &source[..span.start as usize];
        let start = before.rfind('\n').map_or(0, |i| i + 1);
        let line = before.bytes().filter(|&b| b == b'\n').count() + 1;
        let prefix = &before[start..];
        let column = prefix.chars().count() + 1;
        let text = source[start..]
            .split('\n')
            .next()
            .unwrap_or("")
            .trim_end_matches('\r');
        let pad: String = prefix
            .chars()
            .map(|c| if c == '\t' { c } else { ' ' })
            .collect();
        let width = span
            .text(source)
            .split('\n')
            .next()
            .unwrap_or("")
            .chars()
            .count()
            .max(1);
        let excerpt = format!(
            "{line} | {text}\n{:margin$} | {pad}{}",
            "",
            "^".repeat(width),
            margin = line.to_string().len()
        );
        Self {
            span,
            line,
            column,
            message: message.into(),
            excerpt,
        }
    }
}

impl fmt::Display for SyntaxError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{}:{}: {}\n{}",
            self.line, self.column, self.message, self.excerpt
        )
    }
}

impl std::error::Error for SyntaxError {}

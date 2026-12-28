//! Streaming, source-backed tokens. String and path delimiters switch modes,
//! so braces in nested interpolations, comments and literals stay independent.

use crate::{Span, SyntaxError};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BinaryOp {
    PipeInto,
    PipeFrom,
    Imply,
    Or,
    And,
    Equal,
    NotEqual,
    Less,
    LessEqual,
    Greater,
    GreaterEqual,
    Update,
    Add,
    Subtract,
    Multiply,
    Divide,
    Concat,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TokenKind {
    Ident,
    Integer,
    Float,
    Uri,
    SearchPath,
    If,
    Then,
    Else,
    Let,
    In,
    Rec,
    Inherit,
    Assert,
    With,
    Or,
    LParen,
    RParen,
    LBracket,
    RBracket,
    LBrace,
    RBrace,
    Comma,
    Semi,
    Colon,
    Assign,
    Dot,
    Ellipsis,
    At,
    Question,
    Not,
    Binary(BinaryOp),
    Quote,
    Indent,
    Text,
    Escape,
    Interpolation,
    StringEnd,
    Path,
    PathEnd,
    Eof,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Token {
    pub kind: TokenKind,
    pub span: Span,
}

#[derive(Clone, Copy)]
enum Mode {
    Brace,
    Interpolation(u32),
    String(u32),
    Indented(u32),
    Path,
}

pub struct Lexer<'s> {
    source: &'s str,
    pos: usize,
    modes: Vec<Mode>,
    // Cache failed path/URI lookahead across runs such as 1+2+3+... .
    path_end: usize,
    scheme_end: usize,
    done: bool,
}

fn path_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'+')
}

fn run(bytes: &[u8], mut at: usize, accept: impl Fn(u8) -> bool) -> usize {
    while at < bytes.len() && accept(bytes[at]) {
        at += 1;
    }
    at
}

impl<'s> Lexer<'s> {
    pub fn new(source: &'s str) -> Self {
        Self {
            source,
            pos: 0,
            modes: Vec::new(),
            path_end: 0,
            scheme_end: 0,
            done: false,
        }
    }

    fn emit(&mut self, kind: TokenKind, end: usize) -> Token {
        let start = self.pos as u32;
        self.pos = end;
        Token {
            kind,
            span: Span {
                start,
                end: end as u32,
            },
        }
    }

    fn error(&self, start: usize, len: usize, message: &'static str) -> SyntaxError {
        SyntaxError::new(
            self.source,
            Span {
                start: start as u32,
                end: (start + len) as u32,
            },
            message,
        )
    }

    fn skip_trivia(&mut self) -> Result<(), SyntaxError> {
        loop {
            let bytes = self.source.as_bytes();
            self.pos = run(bytes, self.pos, |b| {
                matches!(b, b' ' | b'\t' | b'\r' | b'\n')
            });
            let rest = &self.source[self.pos..];
            if rest.starts_with('#') {
                self.pos += rest.find(['\r', '\n']).unwrap_or(rest.len());
            } else if let Some(comment) = rest.strip_prefix("/*") {
                let Some(end) = comment.find("*/") else {
                    return Err(self.error(
                        self.pos,
                        2,
                        "unterminated block comment, expected `*/`",
                    ));
                };
                self.pos += end + 4;
            } else {
                return Ok(());
            }
        }
    }

    fn interpolation(&mut self) -> Token {
        self.modes.push(Mode::Interpolation(self.pos as u32));
        self.emit(TokenKind::Interpolation, self.pos + 2)
    }

    fn string(&mut self, start: u32, indented: bool) -> Result<Token, SyntaxError> {
        use TokenKind::*;
        let rest = &self.source[self.pos..];
        if rest.is_empty() {
            return Err(self.error(
                start as usize,
                if indented { 2 } else { 1 },
                if indented {
                    "unterminated indented string, expected `''`"
                } else {
                    "unterminated quoted string, expected `\"`"
                },
            ));
        }
        if rest.starts_with("${") {
            return Ok(self.interpolation());
        }
        let delimiter = if indented { "''" } else { "\"" };
        let escape = if indented { "''\\" } else { "\\" };
        if indented && (rest.starts_with("'''") || rest.starts_with("''$")) {
            return Ok(self.emit(Escape, self.pos + 3));
        }
        if let Some(tail) = rest.strip_prefix(escape) {
            let Some(ch) = tail.chars().next() else {
                return Err(self.error(self.pos, escape.len(), "unfinished escape sequence"));
            };
            if ch == '\0' {
                return Err(self.error(self.pos + escape.len(), 1, "NUL in string"));
            }
            return Ok(self.emit(Escape, self.pos + escape.len() + ch.len_utf8()));
        }
        if rest.starts_with(delimiter) {
            self.modes.pop();
            return Ok(self.emit(StringEnd, self.pos + delimiter.len()));
        }
        let bytes = rest.as_bytes();
        let mut i = 0;
        while i < bytes.len() {
            match bytes[i] {
                0 => return Err(self.error(self.pos + i, 1, "NUL in string")),
                b'"' | b'\\' if !indented => break,
                b'\'' if indented && bytes.get(i + 1) == Some(&b'\'') => break,
                b'$' if bytes.get(i + 1) == Some(&b'{') => break,
                // The second dollar in $$ is literal even if followed by '{'.
                b'$' if bytes.get(i + 1) == Some(&b'$') => i += 2,
                _ => i += 1,
            }
        }
        Ok(self.emit(Text, self.pos + i))
    }

    fn path(&mut self, first: bool) -> Result<Token, SyntaxError> {
        use TokenKind::*;
        if self.source[self.pos..].starts_with("${") {
            return Ok(self.interpolation());
        }
        let bytes = self.source.as_bytes();
        let mut i = self.pos + usize::from(first && bytes.get(self.pos) == Some(&b'~'));
        i = run(bytes, i, |b| path_char(b) || b == b'/');
        if i == self.pos {
            self.modes.pop();
            return Ok(self.emit(PathEnd, i));
        }
        if first {
            if let Some(offset) = self.source[self.pos..i].find("//") {
                return Err(self.error(self.pos + offset, 2, "empty path component"));
            }
        }
        if bytes[i - 1] == b'/' && !self.source[i..].starts_with("${") {
            return Err(self.error(i - 1, 1, "path has a trailing slash"));
        }
        Ok(self.emit(if first { Path } else { Text }, i))
    }

    fn number(&mut self) -> Token {
        use TokenKind::*;
        let bytes = self.source.as_bytes();
        let digits = |i| run(bytes, i, |b| b.is_ascii_digit());
        let dot = digits(self.pos);
        if bytes.get(dot) == Some(&b'.') {
            let end = digits(dot + 1);
            // Nix permits 1., .5 and 0.5 but neither 0. nor 00.5 as a float.
            let whole = &self.source[self.pos..dot];
            if (!whole.is_empty() && !whole.starts_with('0'))
                || ((whole.is_empty() || whole == "0") && end > dot + 1)
            {
                if matches!(bytes.get(end), Some(b'e' | b'E')) {
                    let exp =
                        end + 1 + usize::from(matches!(bytes.get(end + 1), Some(b'+' | b'-')));
                    let last = digits(exp);
                    if last > exp {
                        return self.emit(Float, last);
                    }
                }
                return self.emit(Float, end);
            }
        }
        self.emit(Integer, dot)
    }

    fn normal(&mut self) -> Result<Token, SyntaxError> {
        use BinaryOp as B;
        use TokenKind::*;
        self.skip_trivia()?;
        let i = self.pos;
        let rest = &self.source[i..];
        let bytes = self.source.as_bytes();
        let Some(&b) = bytes.get(i) else {
            if let Some(Mode::Interpolation(start)) = self.modes.last() {
                return Err(self.error(
                    *start as usize,
                    2,
                    "unterminated interpolation, expected `}`",
                ));
            }
            return Ok(self.emit(Eof, i));
        };

        // Paths and URL literals win longest-match over keywords, operators,
        // numbers, identifiers and the colon of a lambda.
        if path_char(b) || matches!(b, b'~' | b'/') {
            if i >= self.path_end {
                self.path_end = run(bytes, i, path_char);
            }
            let slash = if b == b'~' { i + 1 } else { self.path_end };
            if bytes.get(slash) == Some(&b'/')
                && (bytes.get(slash + 1).is_some_and(|&c| path_char(c))
                    || self.source[slash + 1..].starts_with("${"))
            {
                self.modes.push(Mode::Path);
                return self.path(true);
            }
        }
        if b.is_ascii_alphabetic() {
            if i >= self.scheme_end {
                self.scheme_end = run(bytes, i, |c| path_char(c) && c != b'_');
            }
            if bytes.get(self.scheme_end) == Some(&b':') {
                let end = run(bytes, self.scheme_end + 1, |c| {
                    path_char(c) || b"%/?:@&=$,!~*'".contains(&c)
                });
                if end > self.scheme_end + 1 {
                    return Ok(self.emit(Uri, end));
                }
            }
        }
        if b.is_ascii_alphabetic() || b == b'_' {
            let end = run(bytes, i, |c| {
                c.is_ascii_alphanumeric() || matches!(c, b'_' | b'\'' | b'-')
            });
            let kind = match &self.source[i..end] {
                "if" => If,
                "then" => Then,
                "else" => Else,
                "assert" => Assert,
                "with" => With,
                "let" => Let,
                "in" => In,
                "rec" => Rec,
                "inherit" => Inherit,
                "or" => Or,
                _ => Ident,
            };
            return Ok(self.emit(kind, end));
        }
        if b.is_ascii_digit() || (b == b'.' && bytes.get(i + 1).is_some_and(u8::is_ascii_digit)) {
            return Ok(self.number());
        }
        if b == b'<' {
            let mut j = i + 1;
            loop {
                let end = run(bytes, j, path_char);
                if end == j {
                    break;
                }
                match bytes.get(end) {
                    Some(b'>') => return Ok(self.emit(SearchPath, end + 1)),
                    Some(b'/') => j = end + 1,
                    _ => break,
                }
            }
        }
        if rest.starts_with("...") {
            return Ok(self.emit(Ellipsis, i + 3));
        }
        let pair = match rest.as_bytes().get(..2) {
            Some(b"${") => return Ok(self.interpolation()),
            Some(b"''") => {
                self.modes.push(Mode::Indented(i as u32));
                let newline = run(bytes, i + 2, |c| c == b' ');
                let end = if bytes.get(newline) == Some(&b'\n') {
                    newline + 1
                } else {
                    i + 2
                };
                return Ok(self.emit(Indent, end));
            }
            Some(b"==") => Some(B::Equal),
            Some(b"!=") => Some(B::NotEqual),
            Some(b"<=") => Some(B::LessEqual),
            Some(b">=") => Some(B::GreaterEqual),
            Some(b"&&") => Some(B::And),
            Some(b"||") => Some(B::Or),
            Some(b"->") => Some(B::Imply),
            Some(b"//") => Some(B::Update),
            Some(b"++") => Some(B::Concat),
            Some(b"<|") => Some(B::PipeFrom),
            Some(b"|>") => Some(B::PipeInto),
            _ => None,
        };
        if let Some(op) = pair {
            return Ok(self.emit(Binary(op), i + 2));
        }
        let kind = match b {
            b'"' => {
                self.modes.push(Mode::String(i as u32));
                Quote
            }
            b'{' => {
                self.modes.push(Mode::Brace);
                LBrace
            }
            b'}' => {
                self.modes.pop();
                RBrace
            }
            b'(' => LParen,
            b')' => RParen,
            b'[' => LBracket,
            b']' => RBracket,
            b',' => Comma,
            b';' => Semi,
            b':' => Colon,
            b'=' => Assign,
            b'.' => Dot,
            b'@' => At,
            b'?' => Question,
            b'!' => Not,
            b'<' => Binary(B::Less),
            b'>' => Binary(B::Greater),
            b'+' => Binary(B::Add),
            b'-' => Binary(B::Subtract),
            b'*' => Binary(B::Multiply),
            b'/' => Binary(B::Divide),
            _ => {
                return Err(self.error(
                    i,
                    rest.chars().next().unwrap().len_utf8(),
                    "unexpected character",
                ))
            }
        };
        Ok(self.emit(kind, i + 1))
    }

    fn scan(&mut self) -> Result<Token, SyntaxError> {
        if self.source.len() > u32::MAX as usize {
            return Err(self.error(0, 0, "source too large for 32-bit byte offsets"));
        }
        match self.modes.last().copied() {
            Some(Mode::String(start)) => self.string(start, false),
            Some(Mode::Indented(start)) => self.string(start, true),
            Some(Mode::Path) => self.path(false),
            _ => self.normal(),
        }
    }
}

/// Yields exactly one EOF token on success. A lexical error ends the stream.
impl Iterator for Lexer<'_> {
    type Item = Result<Token, SyntaxError>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.done {
            return None;
        }
        let token = self.scan();
        self.done = !matches!(&token, Ok(t) if t.kind != TokenKind::Eof);
        Some(token)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use TokenKind::*;

    fn tokens(s: &str) -> Vec<(TokenKind, &str)> {
        Lexer::new(s)
            .map(|t| {
                let t = t.unwrap();
                (t.kind, t.span.text(s))
            })
            .collect()
    }

    #[test]
    fn path_and_uri_maximal_munch() {
        assert_eq!(
            tokens("x:1 1+2/3 x: x/y x / y"),
            [
                (Uri, "x:1"),
                (Path, "1+2/3"),
                (PathEnd, ""),
                (Ident, "x"),
                (Colon, ":"),
                (Path, "x/y"),
                (PathEnd, ""),
                (Ident, "x"),
                (Binary(BinaryOp::Divide), "/"),
                (Ident, "y"),
                (Eof, "")
            ]
        );
    }

    #[test]
    fn nested_modes() {
        assert_eq!(
            tokens(r#"./${ {x="}";}.x }/${''a''} "#),
            [
                (Path, "./"),
                (Interpolation, "${"),
                (LBrace, "{"),
                (Ident, "x"),
                (Assign, "="),
                (Quote, "\""),
                (Text, "}"),
                (StringEnd, "\""),
                (Semi, ";"),
                (RBrace, "}"),
                (Dot, "."),
                (Ident, "x"),
                (RBrace, "}"),
                (Text, "/"),
                (Interpolation, "${"),
                (Indent, "''"),
                (Text, "a"),
                (StringEnd, "''"),
                (RBrace, "}"),
                (PathEnd, ""),
                (Eof, "")
            ]
        );
    }

    #[test]
    fn escapes_and_dollars() {
        assert_eq!(
            tokens(r#"''a'''b''${c}''\n'' "$${a}\${b}""#),
            [
                (Indent, "''"),
                (Text, "a"),
                (Escape, "'''"),
                (Text, "b"),
                (Escape, "''$"),
                (Text, "{c}"),
                (Escape, "''\\n"),
                (StringEnd, "''"),
                (Quote, "\""),
                (Text, "$${a}"),
                (Escape, "\\$"),
                (Text, "{b}"),
                (StringEnd, "\""),
                (Eof, "")
            ]
        );
    }

    #[test]
    fn keywords_and_numbers() {
        assert_eq!(
            tokens("/* } */ let let' let-x # let\n 1.e-2 .3 0. 1...x"),
            [
                (Let, "let"),
                (Ident, "let'"),
                (Ident, "let-x"),
                (Float, "1.e-2"),
                (Float, ".3"),
                (Integer, "0"),
                (Dot, "."),
                (Float, "1."),
                (Dot, "."),
                (Dot, "."),
                (Ident, "x"),
                (Eof, "")
            ]
        );
    }

    #[test]
    fn lexical_error_ends_iteration() {
        let mut lex = Lexer::new(" # 😀\n  ★");
        let err = lex.next().unwrap().unwrap_err();
        assert_eq!((err.line, err.column), (2, 3));
        assert_eq!(err.span.text(" # 😀\n  ★"), "★");
        assert!(lex.next().is_none());
    }
}

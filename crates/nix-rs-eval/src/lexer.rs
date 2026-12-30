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
    done: bool,
}

// Character classes in a single 256-byte lookup table.
const IDENT_START: u8 = 1 << 0;
const IDENT_CONT: u8 = 1 << 1;
const PATH_CHAR: u8 = 1 << 2;
const DIGIT: u8 = 1 << 3;
const SPACE: u8 = 1 << 4;
const URI_CHAR: u8 = 1 << 5;
const URI_SCHEME: u8 = 1 << 6;

const fn build_lut() -> [u8; 256] {
    let mut lut = [0u8; 256];
    let mut i = 0usize;
    while i < 256 {
        let b = i as u8;
        let mut f = 0u8;
        let alpha = (b >= b'a' && b <= b'z') || (b >= b'A' && b <= b'Z');
        let digit = b >= b'0' && b <= b'9';
        if alpha || b == b'_' {
            f |= IDENT_START;
        }
        if alpha || digit || b == b'_' || b == b'\'' || b == b'-' {
            f |= IDENT_CONT;
        }
        if alpha || digit || matches!(b, b'.' | b'_' | b'-' | b'+') {
            f |= PATH_CHAR;
        }
        if digit {
            f |= DIGIT;
        }
        if matches!(b, b' ' | b'\t' | b'\r' | b'\n') {
            f |= SPACE;
        }
        if (f & PATH_CHAR) != 0
            || matches!(
                b,
                b'%' | b'/' | b'?' | b':' | b'@' | b'&' | b'=' | b'$' | b',' | b'!' | b'~'
                    | b'*' | b'\''
            )
        {
            f |= URI_CHAR;
        }
        if alpha || digit || matches!(b, b'+' | b'-' | b'.') {
            f |= URI_SCHEME;
        }
        lut[i] = f;
        i += 1;
    }
    lut
}

const LUT: [u8; 256] = build_lut();

#[inline]
fn is_path_char(b: u8) -> bool {
    (LUT[b as usize] & PATH_CHAR) != 0
}

#[inline]
fn path_after_slash(source: &str, pos: usize) -> bool {
    source.get(pos..).is_some_and(|rest| {
        rest.starts_with("${") || rest.as_bytes().first().is_some_and(|&b| is_path_char(b))
    })
}

// Safe 8-byte SWAR classification. Each helper returns 0x80 in every byte
// lane whose input byte belongs to the class; non-ASCII bytes never match.
const SWAR_HI: u64 = 0x8080_8080_8080_8080;
const SWAR_LO: u64 = 0x0101_0101_0101_0101;

#[inline]
fn swar_eq(word: u64, c: u8) -> u64 {
    let x = word ^ (SWAR_LO.wrapping_mul(c as u64));
    // Adding 0x7f to each low 7-bit lane cannot carry across bytes and sets
    // the high bit exactly for non-zero lanes; `| x` covers high-bit lanes.
    let nonzero = ((x & !SWAR_HI).wrapping_add(!SWAR_HI) | x) & SWAR_HI;
    !nonzero & SWAR_HI
}

#[inline]
fn swar_ge(word: u64, n: u8) -> u64 {
    (word | SWAR_HI).wrapping_sub(SWAR_LO.wrapping_mul(n as u64)) & SWAR_HI
}

#[inline]
fn swar_range(word: u64, lo: u8, hi: u8) -> u64 {
    let ge_lo = swar_ge(word, lo);
    // hi <= 126 for all ASCII ranges used here; hi == 127 handled by ge(128)=0.
    let ge_after = if hi >= 127 {
        0
    } else {
        swar_ge(word, hi + 1)
    };
    ge_lo & !ge_after & !word & SWAR_HI
}

#[inline]
fn mask_space(word: u64) -> u64 {
    swar_eq(word, b' ') | swar_eq(word, b'\t') | swar_eq(word, b'\r') | swar_eq(word, b'\n')
}

#[inline]
fn mask_ident_cont(word: u64) -> u64 {
    swar_range(word, b'A', b'Z')
        | swar_range(word, b'a', b'z')
        | swar_range(word, b'0', b'9')
        | swar_eq(word, b'_')
        | swar_eq(word, b'\'')
        | swar_eq(word, b'-')
}

#[inline]
fn mask_path(word: u64) -> u64 {
    swar_range(word, b'A', b'Z')
        | swar_range(word, b'a', b'z')
        | swar_range(word, b'0', b'9')
        | swar_eq(word, b'.')
        | swar_eq(word, b'_')
        | swar_eq(word, b'-')
        | swar_eq(word, b'+')
}

#[inline]
fn mask_digit(word: u64) -> u64 {
    swar_range(word, b'0', b'9')
}

#[inline]
fn mask_uri(word: u64) -> u64 {
    mask_path(word)
        | swar_eq(word, b'%')
        | swar_eq(word, b'/')
        | swar_eq(word, b'?')
        | swar_eq(word, b':')
        | swar_eq(word, b'@')
        | swar_eq(word, b'&')
        | swar_eq(word, b'=')
        | swar_eq(word, b'$')
        | swar_eq(word, b',')
        | swar_eq(word, b'!')
        | swar_eq(word, b'~')
        | swar_eq(word, b'*')
        | swar_eq(word, b'\'')
}

#[inline]
fn run_class(bytes: &[u8], mut at: usize, mask: fn(u64) -> u64, flag: u8) -> usize {
    for chunk in bytes[at..].as_chunks::<8>().0 {
        let word = u64::from_le_bytes(*chunk);
        if mask(word) != SWAR_HI {
            break;
        }
        at += 8;
    }
    while at < bytes.len() && (LUT[bytes[at] as usize] & flag) != 0 {
        at += 1;
    }
    at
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
            done: false,
        }
    }

    fn emit(&mut self, kind: TokenKind, end: usize) -> Token {
        let start = crate::limits::index32(self.pos);
        self.pos = end;
        Token {
            kind,
            span: Span {
                start,
                end: crate::limits::index32(end),
            },
        }
    }

    fn error(&self, start: usize, len: usize, message: &'static str) -> SyntaxError {
        SyntaxError::new(
            self.source,
            Span {
                start: crate::limits::index32(start),
                end: crate::limits::index32(start + len),
            },
            message,
        )
    }

    fn skip_trivia(&mut self) -> Result<(), SyntaxError> {
        loop {
            let bytes = self.source.as_bytes();
            self.pos = run_class(bytes, self.pos, mask_space, SPACE);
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
        self.modes
            .push(Mode::Interpolation(crate::limits::index32(self.pos)));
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
        let mut i = self.pos;
        if first && bytes.get(i) == Some(&b'~') {
            i += 1;
        }
        while i < bytes.len() {
            let b = bytes[i];
            if is_path_char(b) {
                i += 1;
            } else if b == b'/' {
                if bytes.get(i + 1) == Some(&b'/') {
                    if self
                        .source
                        .get(i + 2..)
                        .is_some_and(|tail| tail.starts_with("${"))
                    {
                        // `./a//${x}`: keep the first slash in this segment and
                        // leave the second slash to the path text continuation.
                        i += 1;
                        break;
                    }
                    if i + 2 >= bytes.len() {
                        return Err(self.error(i + 1, 1, "path has a trailing slash"));
                    }
                    return Err(self.error(i, 2, "empty path component"));
                }
                i += 1;
            } else {
                break;
            }
        }
        if i == self.pos {
            self.modes.pop();
            return Ok(self.emit(PathEnd, i));
        }
        let tail = &self.source[i..];
        if bytes[i - 1] == b'/' && !tail.starts_with("${") && !tail.starts_with("/${") {
            return Err(self.error(i - 1, 1, "path has a trailing slash"));
        }
        Ok(self.emit(if first { Path } else { Text }, i))
    }

    fn number(&mut self) -> Token {
        use TokenKind::*;
        let bytes = self.source.as_bytes();
        let digits = |i| run_class(bytes, i, mask_digit, DIGIT);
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
        if b == b'~' {
            if bytes.get(i + 1) == Some(&b'/') && path_after_slash(self.source, i + 2) {
                self.modes.push(Mode::Path);
                return self.path(true);
            }
        } else if b == b'/' {
            if path_after_slash(self.source, i + 1) {
                self.modes.push(Mode::Path);
                return self.path(true);
            }
        } else if (LUT[b as usize] & IDENT_START) != 0 {
            // One identifier scan serves path, URI, keyword and identifier.
            let ident_end = run_class(bytes, i, mask_ident_cont, IDENT_CONT);
            let mut word_end = ident_end;
            if bytes
                .get(word_end)
                .is_some_and(|&c| (LUT[c as usize] & PATH_CHAR) != 0)
            {
                word_end = run_class(bytes, word_end, mask_path, PATH_CHAR);
            }
            // `'` is an identifier character but not a path character, so a
            // word like `a'/b` is an identifier followed by the absolute path
            // `/b`, never the relative path `a'/b`.
            if !bytes[i..word_end].contains(&b'\'')
                && bytes.get(word_end) == Some(&b'/')
                && path_after_slash(self.source, word_end + 1)
            {
                self.modes.push(Mode::Path);
                return self.path(true);
            }
            if b.is_ascii_alphabetic() && bytes.get(word_end) == Some(&b':') {
                let scheme_ok = bytes[i..word_end].iter().all(|&c| {
                    (LUT[c as usize] & URI_SCHEME) != 0
                });
                if scheme_ok {
                    let end = run_class(bytes, word_end + 1, mask_uri, URI_CHAR);
                    if end > word_end + 1 {
                        return Ok(self.emit(Uri, end));
                    }
                }
            }
            let kind = match &self.source[i..ident_end] {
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
            return Ok(self.emit(kind, ident_end));
        } else if (LUT[b as usize] & PATH_CHAR) != 0 {
            let word_end = run_class(bytes, i, mask_path, PATH_CHAR);
            if bytes.get(word_end) == Some(&b'/') && path_after_slash(self.source, word_end + 1) {
                self.modes.push(Mode::Path);
                return self.path(true);
            }
        }

        if b.is_ascii_digit() || (b == b'.' && bytes.get(i + 1).is_some_and(u8::is_ascii_digit)) {
            return Ok(self.number());
        }
        if b == b'<' {
            let mut j = i + 1;
            loop {
                let end = run_class(bytes, j, mask_path, PATH_CHAR);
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
                self.modes.push(Mode::Indented(crate::limits::index32(i)));
                let newline = run(bytes, i + 2, |c| c == b' ');
                let end = match bytes.get(newline) {
                    Some(b'\n') => newline + 1,
                    Some(b'\r') if bytes.get(newline + 1) == Some(&b'\n') => newline + 2,
                    Some(b'\r') => newline + 1,
                    _ => i + 2,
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
                self.modes.push(Mode::String(crate::limits::index32(i)));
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
                    rest.chars().next().map_or(0, char::len_utf8),
                    "unexpected character",
                ))
            }
        };
        Ok(self.emit(kind, i + 1))
    }

    fn scan(&mut self) -> Result<Token, SyntaxError> {
        if self.modes.len() > crate::limits::PARSE_FRAMES {
            return Err(self.error(self.pos, 0, "lexer nesting limit exceeded"));
        }
        if self.source.len() > crate::limits::SOURCE_BYTES {
            return Err(self.error(0, 0, "source too large for 31-bit byte offsets"));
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
    fn path_edges() {
        assert!(Lexer::new("./a//b").next().unwrap().is_err());
        assert!(Lexer::new("./a/").next().unwrap().is_err());
        assert!(Lexer::new("foo/bar/").next().unwrap().is_err());
        assert_eq!(
            tokens("~/${x}"),
            [
                (Path, "~/"),
                (Interpolation, "${"),
                (Ident, "x"),
                (RBrace, "}"),
                (PathEnd, ""),
                (Eof, "")
            ]
        );
        assert_eq!(
            tokens("a//b"),
            [
                (Ident, "a"),
                (Binary(BinaryOp::Update), "//"),
                (Ident, "b"),
                (Eof, "")
            ]
        );
        assert_eq!(
            tokens("./a//${x}"),
            [
                (Path, "./a/"),
                (Text, "/"),
                (Interpolation, "${"),
                (Ident, "x"),
                (RBrace, "}"),
                (PathEnd, ""),
                (Eof, "")
            ]
        );
    }

    #[test]
    fn apostrophes_and_uri_schemes_disambiguate_paths_and_urls() {
        assert_eq!(
            tokens("a'/b"),
            [
                (Ident, "a'"),
                (Path, "/b"),
                (PathEnd, ""),
                (Eof, "")
            ]
        );
        assert_eq!(
            tokens("a':b"),
            [(Ident, "a'"), (Colon, ":"), (Ident, "b"), (Eof, "")]
        );
        assert_eq!(
            tokens("a_b:c"),
            [(Ident, "a_b"), (Colon, ":"), (Ident, "c"), (Eof, "")]
        );
        for uri in ["a-b:c", "a.b:c", "a+b:c"] {
            assert_eq!(tokens(uri), [(Uri, uri), (Eof, "")], "{uri}");
        }
        assert_eq!(
            tokens("a_b/x"),
            [(Path, "a_b/x"), (PathEnd, ""), (Eof, "")]
        );
    }

    #[test]
    fn swar_boundaries_match_scalar_lut() {
        for len in 0..40 {
            let s = "abc-XYZ_019'".repeat(4);
            let bytes = &s.as_bytes()[..len.min(s.len())];
            let at = run_class(bytes, 0, mask_ident_cont, IDENT_CONT);
            let scalar = run(bytes, 0, |b| (LUT[b as usize] & IDENT_CONT) != 0);
            assert_eq!(at, scalar);
        }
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

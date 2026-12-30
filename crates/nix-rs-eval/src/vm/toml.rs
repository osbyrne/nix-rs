//! Zero-dependency, 100% safe-Rust TOML 1.0 parser for `builtins.fromTOML`.

use std::collections::BTreeMap;

#[derive(Debug, Clone, PartialEq)]
pub(super) enum TomlValue {
    Bool(bool),
    Int(i64),
    Float(f64),
    String(String),
    Array(Vec<TomlValue>),
    Table(BTreeMap<String, TomlValue>),
}

/// Parse a TOML 1.0 document into a nested [TomlValue::Table].
pub(super) fn parse_toml(input: &str) -> Result<BTreeMap<String, TomlValue>, String> {
    let mut parser = Parser::new(input);
    parser.parse_document()
}

#[derive(Default)]
struct TableNode {
    entries: BTreeMap<String, Entry>,
    explicit_header: bool,
    defined_via_dotted: bool,
    inline: bool,
}

enum Entry {
    Value(TomlValue),
    Table(TableNode),
    ArrayOfTables(Vec<TableNode>),
}

impl TableNode {
    fn into_map(self) -> BTreeMap<String, TomlValue> {
        let mut map = BTreeMap::new();
        for (k, v) in self.entries {
            let tv = match v {
                Entry::Value(val) => val,
                Entry::Table(t) => TomlValue::Table(t.into_map()),
                Entry::ArrayOfTables(list) => TomlValue::Array(
                    list.into_iter()
                        .map(|t| TomlValue::Table(t.into_map()))
                        .collect(),
                ),
            };
            map.insert(k, tv);
        }
        map
    }
}

struct Parser<'a> {
    src: &'a str,
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Parser<'a> {
    fn new(src: &'a str) -> Self {
        Self {
            src,
            bytes: src.as_bytes(),
            pos: 0,
        }
    }

    fn err(&self, msg: impl Into<String>) -> String {
        let line = self.src[..self.pos].bytes().filter(|&b| b == b'\n').count() + 1;
        format!("invalid TOML at line {line}: {}", msg.into())
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn starts_with(&self, s: &str) -> bool {
        self.src[self.pos..].starts_with(s)
    }

    fn skip_ws(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t')) {
            self.pos += 1;
        }
    }

    fn skip_ws_and_comment_to_eol(&mut self) -> Result<(), String> {
        self.skip_ws();
        if self.peek() == Some(b'#') {
            while let Some(b) = self.peek() {
                if b == b'\n' {
                    break;
                }
                self.pos += 1;
            }
        }
        match self.peek() {
            None => Ok(()),
            Some(b'\n') => {
                self.pos += 1;
                Ok(())
            }
            Some(b'\r') if self.bytes.get(self.pos + 1) == Some(&b'\n') => {
                self.pos += 2;
                Ok(())
            }
            Some(other) => Err(self.err(format!(
                "unexpected character '{}' at end of line",
                other as char
            ))),
        }
    }

    fn skip_ws_newlines_and_comments(&mut self) {
        loop {
            while matches!(self.peek(), Some(b' ' | b'\t' | b'\n' | b'\r')) {
                self.pos += 1;
            }
            if self.peek() == Some(b'#') {
                while let Some(b) = self.peek() {
                    self.pos += 1;
                    if b == b'\n' {
                        break;
                    }
                }
            } else {
                break;
            }
        }
    }

    fn parse_document(&mut self) -> Result<BTreeMap<String, TomlValue>, String> {
        let mut root = TableNode::default();
        let mut current_path: Vec<String> = Vec::new();
        let mut current_is_array_elem = false;

        loop {
            self.skip_ws_newlines_and_comments();
            let Some(b) = self.peek() else {
                break;
            };
            if b == b'[' {
                if self.starts_with("[[") {
                    self.pos += 2;
                    self.skip_ws();
                    let path = self.parse_key_path()?;
                    self.skip_ws();
                    if !self.starts_with("]]") {
                        return Err(self.err("expected ']]' closing array table header"));
                    }
                    self.pos += 2;
                    self.skip_ws_and_comment_to_eol()?;
                    Self::ensure_array_table(&mut root, &path)?;
                    current_path = path;
                    current_is_array_elem = true;
                } else {
                    self.pos += 1;
                    self.skip_ws();
                    let path = self.parse_key_path()?;
                    self.skip_ws();
                    if self.peek() != Some(b']') {
                        return Err(self.err("expected ']' closing table header"));
                    }
                    self.pos += 1;
                    self.skip_ws_and_comment_to_eol()?;
                    Self::ensure_standard_table(&mut root, &path)?;
                    current_path = path;
                    current_is_array_elem = false;
                }
            } else {
                let key_path = self.parse_key_path()?;
                self.skip_ws();
                if self.peek() != Some(b'=') {
                    return Err(self.err("expected '=' after key"));
                }
                self.pos += 1;
                self.skip_ws();
                let val = self.parse_value()?;
                self.skip_ws_and_comment_to_eol()?;
                let target = Self::resolve_current_mut(&mut root, &current_path, current_is_array_elem)?;
                Self::insert_dotted(target, &key_path, val)?;
            }
        }

        Ok(root.into_map())
    }

    fn resolve_current_mut<'t>(
        root: &'t mut TableNode,
        path: &[String],
        is_array_elem: bool,
    ) -> Result<&'t mut TableNode, String> {
        let mut cur = root;
        for (idx, seg) in path.iter().enumerate() {
            let is_last = idx + 1 == path.len();
            let entry = cur
                .entries
                .get_mut(seg)
                .ok_or_else(|| format!("internal TOML table path error at '{seg}'"))?;
            cur = match entry {
                Entry::Table(t) => t,
                Entry::ArrayOfTables(list) => {
                    if is_last && !is_array_elem {
                        return Err(format!("cannot redefine array of tables '{seg}' as table"));
                    }
                    list.last_mut()
                        .ok_or_else(|| format!("empty array of tables '{seg}'"))?
                }
                Entry::Value(_) => return Err(format!("key '{seg}' is not a table")),
            };
        }
        Ok(cur)
    }

    fn ensure_standard_table(root: &mut TableNode, path: &[String]) -> Result<(), String> {
        let mut cur = root;
        for (idx, seg) in path.iter().enumerate() {
            let is_last = idx + 1 == path.len();
            let entry = cur
                .entries
                .entry(seg.clone())
                .or_insert_with(|| Entry::Table(TableNode::default()));
            match entry {
                Entry::Table(t) => {
                    if t.inline {
                        return Err(format!("cannot extend inline table '{seg}'"));
                    }
                    if is_last {
                        if t.explicit_header || t.defined_via_dotted {
                            return Err(format!("duplicate table '[{}]'", path.join(".")));
                        }
                        t.explicit_header = true;
                    }
                    cur = t;
                }
                Entry::ArrayOfTables(list) => {
                    if is_last {
                        return Err(format!("cannot redefine array of tables '{seg}' as table"));
                    }
                    cur = list
                        .last_mut()
                        .ok_or_else(|| format!("empty array of tables '{seg}'"))?;
                }
                Entry::Value(_) => return Err(format!("cannot redefine key '{seg}' as table")),
            }
        }
        Ok(())
    }

    fn ensure_array_table(root: &mut TableNode, path: &[String]) -> Result<(), String> {
        let mut cur = root;
        for (idx, seg) in path.iter().enumerate() {
            let is_last = idx + 1 == path.len();
            if is_last {
                let entry = cur
                    .entries
                    .entry(seg.clone())
                    .or_insert_with(|| Entry::ArrayOfTables(Vec::new()));
                match entry {
                    Entry::ArrayOfTables(list) => {
                        list.push(TableNode {
                            explicit_header: true,
                            ..Default::default()
                        });
                        return Ok(());
                    }
                    _ => return Err(format!("cannot redefine '{seg}' as array of tables")),
                }
            } else {
                let entry = cur
                    .entries
                    .entry(seg.clone())
                    .or_insert_with(|| Entry::Table(TableNode::default()));
                cur = match entry {
                    Entry::Table(t) => {
                        if t.inline {
                            return Err(format!("cannot extend inline table '{seg}'"));
                        }
                        t
                    }
                    Entry::ArrayOfTables(list) => list
                        .last_mut()
                        .ok_or_else(|| format!("empty array of tables '{seg}'"))?,
                    Entry::Value(_) => {
                        return Err(format!("cannot traverse non-table key '{seg}'"))
                    }
                };
            }
        }
        Ok(())
    }

    fn insert_dotted(
        table: &mut TableNode,
        path: &[String],
        val: TomlValue,
    ) -> Result<(), String> {
        let mut cur = table;
        for (idx, seg) in path.iter().enumerate() {
            let is_last = idx + 1 == path.len();
            if is_last {
                if cur.entries.contains_key(seg) {
                    return Err(format!("duplicate TOML key '{seg}'"));
                }
                cur.entries.insert(seg.clone(), Entry::Value(val));
                return Ok(());
            } else {
                let entry = cur.entries.entry(seg.clone()).or_insert_with(|| {
                    Entry::Table(TableNode {
                        defined_via_dotted: true,
                        ..Default::default()
                    })
                });
                match entry {
                    Entry::Table(t) => {
                        if t.inline || t.explicit_header {
                            return Err(format!("cannot add dotted key to table '{seg}'"));
                        }
                        cur = t;
                    }
                    _ => return Err(format!("key '{seg}' is not a table")),
                }
            }
        }
        Ok(())
    }

    fn parse_key_path(&mut self) -> Result<Vec<String>, String> {
        let mut path = vec![self.parse_simple_key()?];
        loop {
            self.skip_ws();
            if self.peek() == Some(b'.') {
                self.pos += 1;
                self.skip_ws();
                path.push(self.parse_simple_key()?);
            } else {
                break;
            }
        }
        Ok(path)
    }

    fn parse_simple_key(&mut self) -> Result<String, String> {
        match self.peek() {
            Some(b'"') => self.parse_basic_string(false),
            Some(b'\'') => self.parse_literal_string(false),
            Some(_) => {
                let start = self.pos;
                while let Some(b) = self.peek() {
                    if b.is_ascii_alphanumeric() || b == b'_' || b == b'-' {
                        self.pos += 1;
                    } else {
                        break;
                    }
                }
                if self.pos == start {
                    return Err(self.err("expected key"));
                }
                Ok(self.src[start..self.pos].to_owned())
            }
            None => Err(self.err("unexpected end of input while reading key")),
        }
    }

    fn parse_value(&mut self) -> Result<TomlValue, String> {
        match self.peek() {
            Some(b'"') => {
                let s = if self.starts_with("\"\"\"") {
                    self.parse_basic_string(true)?
                } else {
                    self.parse_basic_string(false)?
                };
                Ok(TomlValue::String(s))
            }
            Some(b'\'') => {
                let s = if self.starts_with("'''") {
                    self.parse_literal_string(true)?
                } else {
                    self.parse_literal_string(false)?
                };
                Ok(TomlValue::String(s))
            }
            Some(b'[') => self.parse_array(),
            Some(b'{') => self.parse_inline_table(),
            Some(_) => self.parse_scalar(),
            None => Err(self.err("expected value")),
        }
    }

    fn parse_basic_string(&mut self, multiline: bool) -> Result<String, String> {
        if multiline {
            self.pos += 3;
            // Trim immediate newline after opening """
            if self.peek() == Some(b'\n') {
                self.pos += 1;
            } else if self.starts_with("\r\n") {
                self.pos += 2;
            }
        } else {
            self.pos += 1;
        }

        let mut out = String::new();
        while self.pos < self.bytes.len() {
            if multiline && self.starts_with("\"\"\"") {
                self.pos += 3;
                // Up to 2 extra quotes immediately before closing """ are part of string.
                let mut extra = 0;
                while self.peek() == Some(b'"') && extra < 2 {
                    out.push('"');
                    self.pos += 1;
                    extra += 1;
                }
                return Ok(out);
            }
            let b = self.bytes[self.pos];
            if !multiline && b == b'"' {
                self.pos += 1;
                return Ok(out);
            }
            if !multiline && (b == b'\n' || b == b'\r') {
                return Err(self.err("unterminated basic string"));
            }
            if b == b'\\' {
                self.pos += 1;
                let Some(esc) = self.peek() else {
                    return Err(self.err("unterminated escape sequence"));
                };
                match esc {
                    b'b' => {
                        out.push('\u{0008}');
                        self.pos += 1;
                    }
                    b't' => {
                        out.push('\t');
                        self.pos += 1;
                    }
                    b'n' => {
                        out.push('\n');
                        self.pos += 1;
                    }
                    b'f' => {
                        out.push('\u{000C}');
                        self.pos += 1;
                    }
                    b'r' => {
                        out.push('\r');
                        self.pos += 1;
                    }
                    b'"' => {
                        out.push('"');
                        self.pos += 1;
                    }
                    b'\\' => {
                        out.push('\\');
                        self.pos += 1;
                    }
                    b'u' => {
                        self.pos += 1;
                        out.push(self.parse_unicode_escape(4)?);
                    }
                    b'U' => {
                        self.pos += 1;
                        out.push(self.parse_unicode_escape(8)?);
                    }
                    b' ' | b'\t' | b'\n' | b'\r' if multiline => {
                        // Line-ending backslash trims all whitespace & newlines.
                        while matches!(self.peek(), Some(b' ' | b'\t')) {
                            self.pos += 1;
                        }
                        if self.peek() == Some(b'\n') {
                            self.pos += 1;
                        } else if self.starts_with("\r\n") {
                            self.pos += 2;
                        } else {
                            return Err(self.err("invalid line-ending backslash escape"));
                        }
                        while matches!(self.peek(), Some(b' ' | b'\t' | b'\n' | b'\r')) {
                            self.pos += 1;
                        }
                    }
                    _ => return Err(self.err(format!("invalid escape '\\{}'", esc as char))),
                }
            } else if b == b'\r' && multiline && self.bytes.get(self.pos + 1) == Some(&b'\n') {
                out.push('\n');
                self.pos += 2;
            } else {
                let ch = self.src[self.pos..]
                    .chars()
                    .next()
                    .ok_or("unexpected end of TOML string")?;
                out.push(ch);
                self.pos += ch.len_utf8();
            }
        }
        Err(self.err("unterminated string"))
    }

    fn parse_unicode_escape(&mut self, digits: usize) -> Result<char, String> {
        if self.pos + digits > self.bytes.len() {
            return Err(self.err("incomplete unicode escape"));
        }
        let hex = &self.src[self.pos..self.pos + digits];
        self.pos += digits;
        let code = u32::from_str_radix(hex, 16)
            .map_err(|_| self.err(format!("invalid unicode escape '{hex}'")))?;
        char::from_u32(code).ok_or_else(|| self.err(format!("invalid unicode scalar U+{code:04X}")))
    }

    fn parse_literal_string(&mut self, multiline: bool) -> Result<String, String> {
        if multiline {
            self.pos += 3;
            if self.peek() == Some(b'\n') {
                self.pos += 1;
            } else if self.starts_with("\r\n") {
                self.pos += 2;
            }
        } else {
            self.pos += 1;
        }
        let mut out = String::new();
        while self.pos < self.bytes.len() {
            if multiline && self.starts_with("'''") {
                self.pos += 3;
                let mut extra = 0;
                while self.peek() == Some(b'\'') && extra < 2 {
                    out.push('\'');
                    self.pos += 1;
                    extra += 1;
                }
                return Ok(out);
            }
            let b = self.bytes[self.pos];
            if !multiline && b == b'\'' {
                self.pos += 1;
                return Ok(out);
            }
            if !multiline && (b == b'\n' || b == b'\r') {
                return Err(self.err("unterminated literal string"));
            }
            if b == b'\r' && multiline && self.bytes.get(self.pos + 1) == Some(&b'\n') {
                out.push('\n');
                self.pos += 2;
            } else {
                let ch = self.src[self.pos..]
                    .chars()
                    .next()
                    .ok_or("unexpected end of TOML string")?;
                out.push(ch);
                self.pos += ch.len_utf8();
            }
        }
        Err(self.err("unterminated literal string"))
    }

    fn parse_array(&mut self) -> Result<TomlValue, String> {
        self.pos += 1; // skip '['
        let mut items = Vec::new();
        loop {
            self.skip_ws_newlines_and_comments();
            if self.peek() == Some(b']') {
                self.pos += 1;
                return Ok(TomlValue::Array(items));
            }
            items.push(self.parse_value()?);
            self.skip_ws_newlines_and_comments();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b']') => {
                    self.pos += 1;
                    return Ok(TomlValue::Array(items));
                }
                _ => return Err(self.err("expected ',' or ']' in array")),
            }
        }
    }

    fn parse_inline_table(&mut self) -> Result<TomlValue, String> {
        self.pos += 1; // skip '{'
        let mut node = TableNode {
            inline: true,
            ..Default::default()
        };
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(TomlValue::Table(node.into_map()));
        }
        loop {
            self.skip_ws();
            let key_path = self.parse_key_path()?;
            self.skip_ws();
            if self.peek() != Some(b'=') {
                return Err(self.err("expected '=' in inline table"));
            }
            self.pos += 1;
            self.skip_ws();
            let val = self.parse_value()?;
            Self::insert_dotted(&mut node, &key_path, val)?;
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b'}') => {
                    self.pos += 1;
                    return Ok(TomlValue::Table(node.into_map()));
                }
                _ => return Err(self.err("expected ',' or '}' in inline table")),
            }
        }
    }

    fn parse_scalar(&mut self) -> Result<TomlValue, String> {
        let start = self.pos;
        while let Some(b) = self.peek() {
            if matches!(b, b' ' | b'\t' | b'\n' | b'\r' | b',' | b']' | b'}' | b'#') {
                break;
            }
            self.pos += 1;
        }
        let raw = &self.src[start..self.pos];
        if raw.is_empty() {
            return Err(self.err("expected value"));
        }
        match raw {
            "true" => return Ok(TomlValue::Bool(true)),
            "false" => return Ok(TomlValue::Bool(false)),
            "inf" | "+inf" => return Ok(TomlValue::Float(f64::INFINITY)),
            "-inf" => return Ok(TomlValue::Float(f64::NEG_INFINITY)),
            "nan" | "+nan" | "-nan" => return Ok(TomlValue::Float(f64::NAN)),
            _ => {}
        }

        // Prefixed integer bases: 0x, 0o, 0b
        if let Some(hex) = raw.strip_prefix("0x") {
            let cleaned = strip_underscores(hex, 16)?;
            let n = i64::from_str_radix(&cleaned, 16)
                .map_err(|_| self.err(format!("invalid hex integer '{raw}'")))?;
            return Ok(TomlValue::Int(n));
        }
        if let Some(oct) = raw.strip_prefix("0o") {
            let cleaned = strip_underscores(oct, 8)?;
            let n = i64::from_str_radix(&cleaned, 8)
                .map_err(|_| self.err(format!("invalid octal integer '{raw}'")))?;
            return Ok(TomlValue::Int(n));
        }
        if let Some(bin) = raw.strip_prefix("0b") {
            let cleaned = strip_underscores(bin, 2)?;
            let n = i64::from_str_radix(&cleaned, 2)
                .map_err(|_| self.err(format!("invalid binary integer '{raw}'")))?;
            return Ok(TomlValue::Int(n));
        }

        // Check float vs decimal int
        let looks_float = raw.contains('.') || raw.contains('e') || raw.contains('E');
        if looks_float {
            let cleaned = raw.replace('_', "");
            if let Ok(f) = cleaned.parse::<f64>() {
                return Ok(TomlValue::Float(f));
            }
        } else {
            let (sign, digits) = if let Some(rest) = raw.strip_prefix('+') {
                ("", rest)
            } else if let Some(rest) = raw.strip_prefix('-') {
                ("-", rest)
            } else {
                ("", raw)
            };
            if let Ok(cleaned) = strip_underscores(digits, 10) {
                let full = format!("{sign}{cleaned}");
                if let Ok(n) = full.parse::<i64>() {
                    return Ok(TomlValue::Int(n));
                }
            }
        }

        // Fallback: Nix represents TOML dates/times as strings in some cases or errors.
        Err(self.err(format!("invalid TOML value '{raw}'")))
    }
}

fn strip_underscores(s: &str, radix: u32) -> Result<String, String> {
    if s.is_empty() || s.starts_with('_') || s.ends_with('_') || s.contains("__") {
        return Err(format!("invalid underscores in number '{s}'"));
    }
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        if ch == '_' {
            continue;
        }
        if !ch.is_digit(radix) {
            return Err(format!("invalid digit '{ch}' in number '{s}'"));
        }
        out.push(ch);
    }
    Ok(out)
}

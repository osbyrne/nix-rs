use crate::ast::{Ast, Expr, NodeId, Part};

/// Decoded string or path content. Adjacent text fragments can be streamed
/// directly into a compiler's string table.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fragment<'s> {
    Text(&'s str),
    Interpolation(NodeId),
}

impl<'s> Ast<'s> {
    /// Lazily remove indentation and decode escapes without allocating a
    /// second copy of the literal. Returns `None` for non-string/path nodes.
    pub fn fragments(&self, id: NodeId) -> Option<impl Iterator<Item = Fragment<'s>> + '_> {
        let (parts, indented, quoted) = match self[id].expr {
            Expr::String { parts, indented } => (&self[parts], indented, !indented),
            Expr::Path(parts) => (&self[parts], false, false),
            _ => return None,
        };
        let indent = if indented {
            min_indent(parts, self.source)
        } else {
            0
        };
        let mut parts = parts.iter();
        let mut rest = "";
        let mut line_start = true;
        Some(std::iter::from_fn(move || loop {
            if rest.is_empty() {
                match *parts.next()? {
                    Part::Literal(span) => rest = span.text(self.source),
                    Part::Escape(span) => {
                        line_start = false;
                        let raw = span.text(self.source);
                        let text = match raw {
                            "'''" => "''",
                            "''$" => "$",
                            _ => match &raw[if indented { 3 } else { 1 }..] {
                                "n" => "\n",
                                "r" => "\r",
                                "t" => "\t",
                                c => c,
                            },
                        };
                        return Some(Fragment::Text(text));
                    }
                    Part::Interpolation { value } => {
                        line_start = false;
                        return Some(Fragment::Interpolation(value));
                    }
                }
                if rest.is_empty() {
                    continue;
                }
            }
            if indented {
                if line_start {
                    let content = rest.trim_start_matches(' ');
                    let leading = rest.len() - content.len();
                    if leading == rest.len() && parts.len() == 0 {
                        return None;
                    }
                    rest = &rest[indent.min(leading)..];
                    if rest.is_empty() {
                        continue;
                    }
                }
                if let Some(tail) = rest.strip_prefix('\r') {
                    rest = tail.strip_prefix('\n').unwrap_or(tail);
                    line_start = true;
                    return Some(Fragment::Text("\n"));
                }
                if let Some(tail) = rest.strip_prefix('\n') {
                    rest = tail;
                    line_start = true;
                    return Some(Fragment::Text("\n"));
                }
                let end = rest.find(['\r', '\n']).unwrap_or(rest.len());
                let (text, tail) = rest.split_at(end);
                rest = tail;
                line_start = false;
                return Some(Fragment::Text(text));
            }
            if quoted {
                if let Some(tail) = rest.strip_prefix('\r') {
                    rest = tail.strip_prefix('\n').unwrap_or(tail);
                    return Some(Fragment::Text("\n"));
                }
                let end = rest.find('\r').unwrap_or(rest.len());
                let (text, tail) = rest.split_at(end);
                rest = tail;
                return Some(Fragment::Text(text));
            }
            let text = rest;
            rest = "";
            line_start = false;
            return Some(Fragment::Text(text));
        }))
    }
}

/// Empty lines don't contribute. An escape or interpolation counts as
/// content even when it eventually produces whitespace or an empty string.
fn min_indent(parts: &[Part], source: &str) -> usize {
    let mut min = usize::MAX;
    let mut leading = Some(0usize);
    for &part in parts {
        if let Part::Literal(span) = part {
            let text = span.text(source);
            let bytes = text.as_bytes();
            let mut i = 0;
            while i < bytes.len() {
                let start = i;
                while i < bytes.len() && !matches!(bytes[i], b'\n' | b'\r') {
                    i += 1;
                }
                let line = &text[start..i];
                if let Some(spaces) = leading {
                    let content = line.trim_start_matches(' ');
                    let count = spaces + line.len() - content.len();
                    if content.is_empty() {
                        leading = Some(count);
                    } else {
                        min = min.min(count);
                        leading = None;
                    }
                }
                if i < bytes.len() {
                    if bytes[i] == b'\r' && bytes.get(i + 1) == Some(&b'\n') {
                        i += 2;
                    } else {
                        i += 1;
                    }
                    leading = Some(0);
                }
            }
        } else if let Some(spaces) = leading.take() {
            min = min.min(spaces);
        }
    }
    min
}

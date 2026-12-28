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
                    Part::Interpolation { value, .. } => {
                        line_start = false;
                        return Some(Fragment::Interpolation(value));
                    }
                }
            }
            if indented && line_start {
                let content = rest.trim_start_matches(' ');
                if content.is_empty() && parts.len() == 0 {
                    return None;
                }
                rest = &rest[indent.min(rest.len() - content.len())..];
                if rest.is_empty() {
                    continue;
                }
            }
            if quoted && rest.starts_with('\r') {
                rest = rest[1..].strip_prefix('\n').unwrap_or(&rest[1..]);
                return Some(Fragment::Text("\n"));
            }
            let end = if indented {
                rest.find('\n').map(|i| i + 1)
            } else if quoted {
                rest.find('\r')
            } else {
                None
            };
            let (text, tail) = rest.split_at(end.unwrap_or(rest.len()));
            rest = tail;
            line_start = text.ends_with('\n');
            return Some(Fragment::Text(text));
        }))
    }
}

/// Empty lines don't contribute. An escape or interpolation counts as
/// content even when it eventually produces whitespace or an empty string.
fn min_indent(parts: &[Part], source: &str) -> usize {
    let mut min = usize::MAX;
    let mut leading = Some(0);
    for &part in parts {
        if let Part::Literal(span) = part {
            for line in span.text(source).split_inclusive('\n') {
                if let Some(spaces) = leading {
                    let content = line.trim_start_matches(' ');
                    let count = spaces + line.len() - content.len();
                    if content.is_empty() {
                        leading = Some(count);
                    } else if content != "\n" {
                        min = min.min(count);
                        leading = None;
                    }
                }
                if line.ends_with('\n') {
                    leading = Some(0);
                }
            }
        } else if let Some(spaces) = leading.take() {
            min = min.min(spaces);
        }
    }
    min
}

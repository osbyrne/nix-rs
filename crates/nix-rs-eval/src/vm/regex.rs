//! POSIX Extended Regular Expression (ERE) engine for `builtins.match` and
//! `builtins.split`, backed by `regex-automata`.

use regex_automata::meta::Regex;
use regex_automata::util::syntax;
use regex_automata::Input;

pub(super) struct CompiledRegex {
    regex: Regex,
    caps: regex_automata::util::captures::Captures,
    group_count: usize,
}

pub(super) enum SplitPart {
    Text(String),
    Match(Vec<Option<String>>),
}

/// Translate a POSIX Extended Regular Expression into `regex-syntax` syntax.
///
/// Key POSIX ERE differences handled:
/// - `(?...)` Perl extensions are rejected (invalid in POSIX ERE).
/// - Outside `[...]`, `\` escapes metacharacters literally; non-metacharacter
///   escapes like `\s`, `\d`, `\w` are rejected to match Nix's `std::regex::extended`.
/// - Inside `[...]`, `\` is a literal backslash, leading `]` (after `[` or `[^`)
///   is literal, POSIX classes `[:...:]` are preserved, and bare `[`, `&&`, `~~`,
///   `--` are escaped so `regex-syntax` does not interpret nested sets.
fn translate_posix_ere(pattern: &str) -> Result<String, String> {
    let chars: Vec<char> = pattern.chars().collect();
    let n = chars.len();
    let mut out = String::with_capacity(pattern.len() + 16);
    let mut i = 0;

    while i < n {
        match chars[i] {
            '\\' => {
                if i + 1 >= n {
                    return Err(format!("invalid regular expression '{pattern}'"));
                }
                let next = chars[i + 1];
                // POSIX ERE allows escaping ERE special characters (and common literals
                // accepted by glibc/libstdc++ extended regex); reject Perl shorthand
                // classes (\d, \s, \w, \D, \S, \W, \b, \B, \A, \Z, \z, \p, \P, \x, \u).
                if next.is_ascii_alphabetic() {
                    return Err(format!("invalid regular expression '{pattern}'"));
                }
                out.push('\\');
                out.push(next);
                i += 2;
            }
            '(' => {
                if i + 1 < n && chars[i + 1] == '?' {
                    return Err(format!("invalid regular expression '{pattern}'"));
                }
                out.push('(');
                i += 1;
            }
            '[' => {
                out.push('[');
                i += 1;
                if i < n && chars[i] == '^' {
                    out.push('^');
                    i += 1;
                }
                let mut first = true;
                let mut closed = false;
                while i < n {
                    let c = chars[i];
                    if c == ']' && !first {
                        out.push(']');
                        i += 1;
                        closed = true;
                        break;
                    }
                    first = false;
                    if c == ']' {
                        out.push_str("\\]");
                        i += 1;
                    } else if c == '\\' {
                        // In POSIX ERE, backslash inside [...] is always literal.
                        out.push_str("\\\\");
                        i += 1;
                    } else if c == '[' && i + 1 < n && chars[i + 1] == ':' {
                        // Copy POSIX character class [:name:] verbatim.
                        let start = i;
                        i += 2;
                        let mut found_end = false;
                        while i + 1 < n {
                            if chars[i] == ':' && chars[i + 1] == ']' {
                                i += 2;
                                found_end = true;
                                break;
                            }
                            i += 1;
                        }
                        if !found_end {
                            return Err(format!("invalid regular expression '{pattern}'"));
                        }
                        for &ch in &chars[start..i] {
                            out.push(ch);
                        }
                    } else if c == '[' {
                        out.push_str("\\[");
                        i += 1;
                    } else if (c == '&' || c == '~') && i + 1 < n && chars[i + 1] == c {
                        // Avoid regex-syntax set intersection/difference operators.
                        out.push('\\');
                        out.push(c);
                        i += 1;
                    } else if c == '-' && i + 1 < n && chars[i + 1] == '-' {
                        out.push_str("\\-");
                        i += 1;
                    } else {
                        out.push(c);
                        i += 1;
                    }
                }
                if !closed {
                    return Err(format!("invalid regular expression '{pattern}'"));
                }
            }
            c => {
                out.push(c);
                i += 1;
            }
        }
    }

    Ok(out)
}

impl CompiledRegex {
    pub(super) fn compile(pattern: &str, anchored: bool) -> Result<Self, String> {
        let translated = translate_posix_ere(pattern)?;
        let syntax_cfg = syntax::Config::new()
            .dot_matches_new_line(true)
            .multi_line(false)
            .unicode(true);

        // A start anchor alone would make a shorter alternative win in
        // match "a|ab" "ab". Compile the end anchor only for whole matches.
        let source = if anchored {
            format!("\\A(?:{translated})\\z")
        } else {
            translated
        };
        let regex = Regex::builder()
            .syntax(syntax_cfg)
            .build(&source)
            .map_err(|_| format!("invalid regular expression '{pattern}'"))?;
        let group_count = regex.group_info().all_group_len().saturating_sub(1);
        let caps = regex.create_captures();
        Ok(Self {
            regex,
            caps,
            group_count,
        })
    }

    /// Match the entire string against this regex, returning capture groups 1..=N
    /// (`None` for unmatched optional groups) or `None` if the string does not match.
    pub(super) fn nix_match(&mut self, text: &str) -> Option<Vec<Option<String>>> {
        let caps = &mut self.caps;
        self.regex.captures(text, caps);
        if !caps.is_match() {
            return None;
        }
        let mut out = Vec::with_capacity(self.group_count);
        for g in 1..=self.group_count {
            out.push(
                caps.get_group(g)
                    .map(|sp| text[sp.start..sp.end].to_owned()),
            );
        }
        Some(out)
    }

    /// Split `text` on all non-overlapping matches, returning alternating
    /// non-matching text segments and capture-group lists.
    pub(super) fn nix_split(&mut self, text: &str) -> Vec<SplitPart> {
        let mut out = Vec::new();
        let caps = &mut self.caps;
        let mut last_end = 0usize;
        let mut search_pos = 0usize;
        let len = text.len();

        while search_pos <= len {
            let input = Input::new(text).span(search_pos..len);
            self.regex.search_captures(&input, caps);
            let Some(m) = caps.get_match() else {
                break;
            };
            let start = m.start();
            let end = m.end();

            out.push(SplitPart::Text(text[last_end..start].to_owned()));
            let mut groups = Vec::with_capacity(self.group_count);
            for g in 1..=self.group_count {
                groups.push(
                    caps.get_group(g)
                        .map(|sp| text[sp.start..sp.end].to_owned()),
                );
            }
            out.push(SplitPart::Match(groups));

            last_end = end;
            if start == end {
                if end == len {
                    break;
                }
                // Advance past one UTF-8 scalar value on zero-length match.
                let ch_len = text[end..].chars().next().map_or(1, char::len_utf8);
                search_pos = end + ch_len;
            } else {
                search_pos = end;
            }
        }

        out.push(SplitPart::Text(text[last_end..].to_owned()));
        out
    }
}

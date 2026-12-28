use super::{Result, Task, Value, Vm};
use std::fmt::Write;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Output {
    Nix,
    Json,
    Raw,
}

impl Vm<'_> {
    pub(super) fn join(&mut self, count: usize, separator: &str) -> Result<()> {
        let start = self.stack.len() - count;
        let mut text = String::new();
        for (i, &part) in self.stack[start..].iter().enumerate() {
            if i != 0 {
                text.push_str(separator);
            }
            text.push_str(self.string(part)?);
        }
        self.stack.truncate(start);
        self.push_string(text);
        Ok(())
    }

    // Only builtins.toString allows scalar conversion and space-separated lists.
    pub(super) fn coerce(&mut self, more: bool) -> Result<()> {
        let value = self.pop();
        if let Value::List(id) | Value::Set(id) = value {
            let set = matches!(value, Value::Set(_));
            if !self.coercing.insert((set, id)) {
                return Err("infinite recursion coercing a string".into());
            }
            self.work.push(Task::EndCoerce(set, id));
        }
        match value {
            Value::String(_) => self.stack.push(value),
            Value::Int(i) if more => self.push_string(i.to_string()),
            Value::Float(f) if more => self.push_string(format!("{f:.6}")),
            Value::Bool(true) if more => self.push_string("1".into()),
            Value::Bool(false) | Value::Null if more => self.push_string(String::new()),
            Value::List(id) if more => {
                let items = &self.lists[id];
                self.work.push(Task::Join(items.len(), " "));
                self.work
                    .extend(items.iter().rev().copied().map(Task::Stringify));
            }
            Value::Set(id) => {
                self.work.push(Task::Coerce(more));
                if let Some(&function) = self.sets[id].get("__toString") {
                    self.stack.extend([function, value]);
                    self.work.push(Task::Call);
                } else {
                    self.stack.push(
                        *self.sets[id]
                            .get("outPath")
                            .ok_or("cannot coerce a set to a string")?,
                    );
                }
            }
            _ => return Err("cannot coerce value to a string".into()),
        }
        Ok(())
    }

    pub(super) fn render(&mut self) -> Result<()> {
        let json = self.output == Output::Json;
        let value = self.pop();
        match value {
            Value::Null => self.text.push_str("null"),
            Value::Bool(b) => self.text.push_str(if b { "true" } else { "false" }),
            Value::Int(i) => write!(self.text, "{i}").unwrap(),
            Value::Float(f) if json => self.text.push_str(&json_float(f)),
            Value::Float(f) => self.text.push_str(&format_float(f)),
            Value::String(i) => quote(&mut self.text, &self.strings[i], json),
            Value::List(id) | Value::Set(id) => {
                let set = matches!(value, Value::Set(_));
                // The plain printer treats the outer list as a copy and
                // prints empty lists in full at every occurrence.
                let track = json || set || (!self.text.is_empty() && !self.lists[id].is_empty());
                if track && !self.seen.insert((set, id)) {
                    if json {
                        return Err("infinite recursion while converting to JSON".into());
                    }
                    self.text.push_str("«repeated»");
                    return Ok(());
                }
                if json {
                    self.work.push(Task::Unmark(set, id));
                }
                if set {
                    let attrs = &self.sets[id];
                    if json && (attrs.contains_key("__toString") || attrs.contains_key("outPath")) {
                        if attrs.contains_key("__toString") {
                            self.stack.push(value);
                            self.work.push(Task::Render);
                            self.work.push(Task::Coerce(false));
                        } else {
                            self.work.push(Task::Print(attrs["outPath"]));
                        }
                        return Ok(());
                    }
                    self.work.push(Task::Emit("}"));
                    self.text.push_str(if json { "{" } else { "{ " });
                    for (i, (name, &item)) in attrs.iter().enumerate().rev() {
                        if !json {
                            self.work.push(Task::Emit("; "));
                        }
                        self.work.push(Task::Print(item));
                        self.work.push(Task::Key(self.strings.len()));
                        self.strings.push(name.clone());
                        if json && i != 0 {
                            self.work.push(Task::Emit(","));
                        }
                    }
                } else {
                    self.work.push(Task::Emit("]"));
                    self.text.push_str(if json { "[" } else { "[ " });
                    for (i, &item) in self.lists[id].iter().enumerate().rev() {
                        if !json {
                            self.work.push(Task::Emit(" "));
                        }
                        self.work.push(Task::Print(item));
                        if json && i != 0 {
                            self.work.push(Task::Emit(","));
                        }
                    }
                }
            }
            Value::Closure(id) if !json => {
                let offset = self.closures[id].1;
                let (line, col) = self.position(offset);
                self.text.push_str("«lambda");
                if let Some(&symbol) = self.program.lambda_names.get(&offset) {
                    self.text.push(' ');
                    self.text.push_str(self.program.string(symbol));
                }
                write!(self.text, " @ «string»:{line}:{col}»").unwrap();
            }
            Value::Builtin(b) if !json => write!(self.text, "«primop {}»", b.name()).unwrap(),
            Value::Partial(b, _) if !json => {
                write!(self.text, "«partially applied primop {}»", b.name()).unwrap()
            }
            _ => return Err("cannot convert a function to JSON".into()),
        }
        Ok(())
    }

    pub(super) fn key(&mut self, id: usize) {
        let name = &self.strings[id];
        let json = self.output == Output::Json;
        if !json && identifier(name) {
            self.text.push_str(name);
        } else {
            quote(&mut self.text, name, json);
        }
        self.text.push_str(if json { ":" } else { " = " });
    }
}

fn identifier(name: &str) -> bool {
    let mut chars = name.chars();
    matches!(chars.next(), Some('a'..='z' | 'A'..='Z' | '_'))
        && chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '\''))
        && !matches!(
            name,
            "if" | "then" | "else" | "assert" | "with" | "let" | "in" | "rec" | "inherit"
        )
}

fn quote(out: &mut String, text: &str, json: bool) {
    if json {
        out.push_str(&serde_json::to_string(text).unwrap());
    } else {
        out.push('"');
        let mut chars = text.chars().peekable();
        while let Some(c) = chars.next() {
            match c {
                '\n' => out.push_str("\\n"),
                '\r' => out.push_str("\\r"),
                '\t' => out.push_str("\\t"),
                '"' | '\\' => {
                    out.push('\\');
                    out.push(c);
                }
                '$' if chars.peek() == Some(&'{') => out.push_str("\\$"),
                _ => out.push(c),
            }
        }
        out.push('"');
    }
}

// Match the exponent thresholds and zero padding of Nix's JSON printer.
fn json_float(f: f64) -> String {
    if !f.is_finite() {
        return "null".into();
    }
    if f != 0.0 && !(1e-4..1e15).contains(&f.abs()) {
        let sci = format!("{f:e}");
        let (digits, exponent) = sci.split_once('e').unwrap();
        let exp: i32 = exponent.parse().unwrap();
        format!("{digits}e{exp:+03}")
    } else {
        serde_json::to_string(&f).unwrap()
    }
}

// Nix uses six significant digits for ordinary output.
fn format_float(f: f64) -> String {
    let sci = format!("{f:.5e}");
    let Some((mantissa, exponent)) = sci.split_once('e') else {
        return sci;
    };
    let exp: i32 = exponent.parse().unwrap();
    if !(-4..6).contains(&exp) {
        let digits = mantissa.trim_end_matches('0').trim_end_matches('.');
        format!("{digits}e{exp:+03}")
    } else {
        let s = format!("{f:.*}", (5 - exp) as usize);
        if s.contains('.') {
            s.trim_end_matches('0').trim_end_matches('.').into()
        } else {
            s
        }
    }
}

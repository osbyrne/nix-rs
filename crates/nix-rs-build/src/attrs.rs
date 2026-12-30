//! Shell rendering shared by structured builds and development shells.
use serde_json::Value;
use std::collections::BTreeMap;

pub fn is_valid_bash_ident(name: &str) -> bool {
    let mut chars = name.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    (first.is_ascii_alphabetic() || first == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

pub fn escape_shell_arg(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('\'');
    for ch in s.chars() {
        if ch == '\'' {
            out.push_str("'\\''");
        } else {
            out.push(ch);
        }
    }
    out.push('\'');
    out
}

pub fn render_structured_attrs_sh(parsed: &Value, outputs: &BTreeMap<String, String>) -> String {
    let mut sh = String::new();
    if let Some(obj) = parsed.as_object() {
        for (k, v) in obj {
            if k == "outputs" || !is_valid_bash_ident(k) {
                continue;
            }
            match v {
                Value::String(s) => {
                    sh.push_str(&format!("declare {k}={}\n", escape_shell_arg(s)));
                }
                Value::Number(n) => {
                    sh.push_str(&format!(
                        "declare {k}={}\n",
                        escape_shell_arg(&n.to_string())
                    ));
                }
                Value::Bool(b) => {
                    sh.push_str(&format!("declare {k}={}\n", if *b { "'1'" } else { "''" }));
                }
                Value::Array(arr) => {
                    sh.push_str(&format!("declare -a {k}=("));
                    for item in arr {
                        let s = match item {
                            Value::String(s) => s.clone(),
                            Value::Number(n) => n.to_string(),
                            Value::Bool(true) => "1".into(),
                            Value::Bool(false) | Value::Null => String::new(),
                            other => other.to_string(),
                        };
                        sh.push_str(&escape_shell_arg(&s));
                        sh.push(' ');
                    }
                    sh.push_str(")\n");
                }
                Value::Object(map) => {
                    sh.push_str(&format!("declare -A {k}=("));
                    for (mk, mv) in map {
                        let s = match mv {
                            Value::String(s) => s.clone(),
                            Value::Number(n) => n.to_string(),
                            Value::Bool(true) => "1".into(),
                            Value::Bool(false) | Value::Null => String::new(),
                            other => other.to_string(),
                        };
                        sh.push_str(&format!(
                            "[{}]={} ",
                            escape_shell_arg(mk),
                            escape_shell_arg(&s)
                        ));
                    }
                    sh.push_str(")\n");
                }
                Value::Null => {}
            }
        }
    }
    sh.push_str("declare -A outputs=(");
    for (name, path) in outputs {
        sh.push_str(&format!(
            "[{}]={} ",
            escape_shell_arg(name),
            escape_shell_arg(path)
        ));
    }
    sh.push_str(")\n");
    sh
}

use super::*;
use crate::{nixbase32, DEFAULT_STORE_DIR};

impl Derivation {
    pub fn parse(bytes: &[u8]) -> Result<Self, String> {
        Self::parse_in(DEFAULT_STORE_DIR, bytes)
    }

    pub fn parse_in(store: &str, bytes: &[u8]) -> Result<Self, String> {
        let mut parser = Parser { rest: bytes, store };
        parser
            .derivation()
            .map_err(|e| format!("ATerm byte {}: {e}", bytes.len() - parser.rest.len()))
    }

    /// The canonical store representation has no trailing newline.
    pub fn serialize(&self) -> Vec<u8> {
        self.encode(
            false,
            self.input_drvs
                .iter()
                .map(|(path, node)| (path.as_str(), node)),
        )
    }

    pub(super) fn encode<'a>(
        &self,
        mask: bool,
        inputs: impl Iterator<Item = (&'a str, &'a Input)>,
    ) -> Vec<u8> {
        let mut w = Writer(Vec::new());
        if self
            .input_drvs
            .values()
            .any(|i| !i.dynamic_outputs.is_empty())
        {
            w.raw(br#"DrvWithVersion("xp-dyn-drv","#);
        } else {
            w.raw(b"Derive(");
        }
        w.list(&self.outputs, |w, (name, output)| {
            w.raw(b"(");
            w.string(name);
            w.raw(b",");
            let (path, algo, hash) = match output {
                Output::InputAddressed(p) => (p.as_str(), String::new(), String::new()),
                Output::Deferred => ("", String::new(), String::new()),
                Output::Fixed { path, algo, digest } => (path.as_str(), algo.aterm(), hex(digest)),
                Output::Floating(algo) => ("", algo.aterm(), String::new()),
                Output::Impure(algo) => ("", algo.aterm(), "impure".to_owned()),
            };
            w.string(if mask { "" } else { path });
            w.raw(b",");
            w.string(algo);
            w.raw(b",");
            w.string(hash);
            w.raw(b")");
        });
        w.raw(b",");
        w.list(inputs, |w, (path, node)| w.input(path, node));
        w.raw(b",");
        w.list(&self.input_srcs, |w, path| w.string(path.as_str()));
        w.raw(b",");
        w.string(&self.platform);
        w.raw(b",");
        w.string(&self.builder);
        w.raw(b",");
        w.list(&self.args, |w, arg| w.string(arg));
        w.raw(b",");
        w.list(&self.env, |w, (key, value)| {
            w.raw(b"(");
            w.string(key);
            w.raw(b",");
            let masked =
                mask && std::str::from_utf8(key).is_ok_and(|s| self.outputs.contains_key(s));
            w.string(if masked { &[][..] } else { value });
            w.raw(b")");
        });
        w.raw(b")");
        w.0
    }
}

struct Writer(Vec<u8>);

impl Writer {
    fn raw(&mut self, bytes: &[u8]) {
        self.0.extend_from_slice(bytes);
    }

    fn string(&mut self, s: impl AsRef<[u8]>) {
        self.0.push(b'"');
        for &c in s.as_ref() {
            match c {
                b'"' | b'\\' => self.raw(&[b'\\', c]),
                b'\n' => self.raw(br"\n"),
                b'\r' => self.raw(br"\r"),
                b'\t' => self.raw(br"\t"),
                _ => self.0.push(c),
            }
        }
        self.0.push(b'"');
    }

    fn list<T>(&mut self, items: impl IntoIterator<Item = T>, mut write: impl FnMut(&mut Self, T)) {
        self.raw(b"[");
        for (i, item) in items.into_iter().enumerate() {
            if i != 0 {
                self.raw(b",");
            }
            write(self, item);
        }
        self.raw(b"]");
    }

    fn input(&mut self, name: &str, node: &Input) {
        self.raw(b"(");
        self.string(name);
        self.raw(b",");
        let dynamic = !node.dynamic_outputs.is_empty();
        if dynamic {
            self.raw(b"(");
        }
        self.list(&node.outputs, |w, s| w.string(s));
        if dynamic {
            self.raw(b",");
            self.list(&node.dynamic_outputs, |w, (k, v)| w.input(k, v));
            self.raw(b")");
        }
        self.raw(b")");
    }
}

struct Parser<'a> {
    rest: &'a [u8],
    store: &'a str,
}

impl Parser<'_> {
    fn eat(&mut self, token: &str) -> bool {
        if let Some(rest) = self.rest.strip_prefix(token.as_bytes()) {
            self.rest = rest;
            true
        } else {
            false
        }
    }

    fn expect(&mut self, token: &str) -> Result<(), String> {
        if self.eat(token) {
            Ok(())
        } else {
            Err(format!("expected '{token}'"))
        }
    }

    fn string(&mut self) -> Result<Vec<u8>, String> {
        self.expect("\"")?;
        let mut s = Vec::new();
        loop {
            let n = self
                .rest
                .iter()
                .position(|&b| matches!(b, b'"' | b'\\'))
                .ok_or("unterminated string")?;
            s.extend_from_slice(&self.rest[..n]);
            let sep = self.rest[n];
            self.rest = &self.rest[n + 1..];
            if sep == b'"' {
                return Ok(s);
            }
            let (&b, rest) = self.rest.split_first().ok_or("unfinished escape")?;
            self.rest = rest;
            s.push(match b {
                b'n' => b'\n',
                b'r' => b'\r',
                b't' => b'\t',
                c => c,
            });
        }
    }

    fn text(&mut self) -> Result<String, String> {
        String::from_utf8(self.string()?).map_err(|e| e.to_string())
    }

    fn path(&mut self) -> Result<StorePath, String> {
        StorePath::parse_in(self.store, &self.text()?).map_err(|e| e.to_string())
    }

    fn list<T, C: Default + Extend<T>>(
        &mut self,
        mut item: impl FnMut(&mut Self) -> Result<T, String>,
    ) -> Result<C, String> {
        let mut items = C::default();
        self.expect("[")?;
        if !self.eat("]") {
            loop {
                items.extend([item(self)?]);
                if self.eat("]") {
                    break;
                }
                self.expect(",")?;
            }
        }
        Ok(items)
    }

    fn input(&mut self, dynamic: bool, depth: usize) -> Result<Input, String> {
        if depth > 64 {
            return Err("dynamic input nesting too deep".into());
        }
        let nested = dynamic && self.eat("(");
        let outputs = self.list(Self::text)?;
        let mut dynamic_outputs = BTreeMap::new();
        if nested {
            self.expect(",")?;
            dynamic_outputs = self.list(|p| {
                p.expect("(")?;
                let key = p.text()?;
                p.expect(",")?;
                let child = p.input(true, depth + 1)?;
                p.expect(")")?;
                Ok((key, child))
            })?;
            self.expect(")")?;
        }
        Ok(Input {
            outputs,
            dynamic_outputs,
        })
    }

    fn output(&mut self) -> Result<(String, Output), String> {
        self.expect("(")?;
        let name = self.text()?;
        self.expect(",")?;
        let path = self.text()?;
        self.expect(",")?;
        let algorithm = self.text()?;
        self.expect(",")?;
        let hash = self.text()?;
        self.expect(")")?;
        let path = if path.is_empty() {
            None
        } else {
            Some(StorePath::parse_in(self.store, &path).map_err(|e| e.to_string())?)
        };
        let output = if algorithm.is_empty() {
            if !hash.is_empty() {
                return Err("hash without algorithm".into());
            }
            path.map_or(Output::Deferred, Output::InputAddressed)
        } else {
            let (algo, size) = ContentAlgorithm::parse(&algorithm)?;
            match (path, hash.as_str()) {
                (None, "") => Output::Floating(algo),
                (None, "impure") => Output::Impure(algo),
                (Some(path), hash) if !hash.is_empty() && hash != "impure" => Output::Fixed {
                    path,
                    algo,
                    digest: digest(hash, size)?,
                },
                _ => return Err("invalid content-addressed output path".into()),
            }
        };
        Ok((name, output))
    }

    fn derivation(&mut self) -> Result<Derivation, String> {
        let dynamic = self.eat(r#"DrvWithVersion("xp-dyn-drv","#);
        if !dynamic {
            self.expect("Derive(")?;
        }
        let outputs = self.list(Self::output)?;
        self.expect(",")?;
        let input_drvs = self.list(|p| {
            p.expect("(")?;
            let path = p.path()?;
            p.expect(",")?;
            let node = p.input(dynamic, 0)?;
            p.expect(")")?;
            Ok((path, node))
        })?;
        self.expect(",")?;
        let input_srcs = self.list(Self::path)?;
        self.expect(",")?;
        let platform = self.string()?;
        self.expect(",")?;
        let builder = self.string()?;
        self.expect(",")?;
        let args = self.list(Self::string)?;
        self.expect(",")?;
        let env = self.list(|p| {
            p.expect("(")?;
            let key = p.string()?;
            p.expect(",")?;
            let value = p.string()?;
            p.expect(")")?;
            Ok((key, value))
        })?;
        self.expect(")")?;
        if !self.rest.is_empty() {
            return Err("trailing data".into());
        }
        Ok(Derivation {
            outputs,
            input_drvs,
            input_srcs,
            platform,
            builder,
            args,
            env,
        })
    }
}

// Nix accepts unprefixed base16, Nix32 and base64. It always writes base16.
fn digest(s: &str, size: usize) -> Result<Vec<u8>, String> {
    let bytes = if s.len() == size * 2 && s.is_ascii() {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).map_err(|e| e.to_string()))
            .collect::<Result<Vec<_>, _>>()?
    } else if s.len() == (size * 8).div_ceil(5) {
        nixbase32::decode(s).map_err(|e| e.to_string())?
    } else {
        STANDARD.decode(s).map_err(|e| e.to_string())?
    };
    if bytes.len() != size {
        return Err("wrong digest length".into());
    }
    Ok(bytes)
}

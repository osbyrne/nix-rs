//! Streaming ATerm parser and canonical serializer for Nix store derivations.

use super::*;
use crate::hash::{decode_hex, encode_hex_buf};
use crate::{nixbase32, Sha256Digest, DEFAULT_STORE_DIR};
use std::io;

/// Stream the canonical ATerm representation of `drv` directly into `out`.
pub fn encode_into<W: io::Write + ?Sized>(drv: &Derivation, out: &mut W) -> io::Result<()> {
    drv.encode_into(out)
}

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

    /// Stream the canonical store representation (no trailing newline) into `out`.
    pub fn encode_into<W: io::Write + ?Sized>(&self, out: &mut W) -> io::Result<()> {
        let dynamic = self.input_drvs.values().any(Input::has_dynamic_outputs);
        let mut w = Writer(out);
        w.write_header_and_outputs(self, dynamic, false)?;
        w.raw(b",")?;
        w.list(self.input_drvs.iter(), |w, (path, node)| {
            w.input(path.as_str().as_bytes(), node, dynamic)
        })?;
        w.write_tail(self, false)
    }

    /// The canonical store representation has no trailing newline.
    pub fn serialize(&self) -> Vec<u8> {
        let mut buf = Vec::with_capacity(512);
        self.encode_into(&mut buf)
            .unwrap_or_else(|_| unreachable!("writing ATerm to Vec cannot fail"));
        buf
    }

    /// Stream a modulo-hashed derivation (with `inputDrvs` keyed by `Sha256Digest`
    /// and formatted on the stack with zero 64-byte hex key allocations).
    pub(super) fn encode_modulo_into<W: io::Write + ?Sized>(
        &self,
        mask: bool,
        inputs: &BTreeMap<Sha256Digest, OutputSet>,
        out: &mut W,
    ) -> io::Result<()> {
        let mut w = Writer(out);
        w.write_header_and_outputs(self, false, mask)?;
        w.raw(b",")?;
        w.list(inputs.iter(), |w, (digest, outputs)| {
            let hex_bytes = digest.to_hex_bytes();
            w.raw(b"(")?;
            w.string(&hex_bytes)?;
            w.raw(b",")?;
            w.list(outputs.iter(), |w, s| w.string(s.as_bytes()))?;
            w.raw(b")")
        })?;
        w.write_tail(self, mask)
    }
}

struct Writer<'a, W: io::Write + ?Sized>(&'a mut W);

impl<W: io::Write + ?Sized> Writer<'_, W> {
    #[inline]
    fn raw(&mut self, bytes: &[u8]) -> io::Result<()> {
        self.0.write_all(bytes)
    }

    fn string(&mut self, s: &[u8]) -> io::Result<()> {
        self.raw(b"\"")?;
        let mut start = 0;
        for (i, &c) in s.iter().enumerate() {
            let esc: &[u8] = match c {
                b'"' => br#"\""#,
                b'\\' => br"\\",
                b'\n' => br"\n",
                b'\r' => br"\r",
                b'\t' => br"\t",
                _ => continue,
            };
            if start < i {
                self.raw(&s[start..i])?;
            }
            self.raw(esc)?;
            start = i + 1;
        }
        if start < s.len() {
            self.raw(&s[start..])?;
        }
        self.raw(b"\"")
    }

    fn content_algo(&mut self, algo: ContentAlgorithm) -> io::Result<()> {
        self.raw(b"\"")?;
        let prefix = algo.method.aterm_prefix();
        if !prefix.is_empty() {
            self.raw(prefix.as_bytes())?;
        }
        self.raw(algo.algorithm.as_str().as_bytes())?;
        self.raw(b"\"")
    }

    fn hex_string(&mut self, bytes: &[u8]) -> io::Result<()> {
        let mut stack = [0u8; 128];
        self.raw(b"\"")?;
        if bytes.len() * 2 <= stack.len() {
            let hex = encode_hex_buf(bytes, &mut stack);
            self.raw(hex)?;
        } else {
            for chunk in bytes.chunks(64) {
                let hex = encode_hex_buf(chunk, &mut stack);
                self.raw(hex)?;
            }
        }
        self.raw(b"\"")
    }

    fn list<T>(
        &mut self,
        items: impl IntoIterator<Item = T>,
        mut write: impl FnMut(&mut Self, T) -> io::Result<()>,
    ) -> io::Result<()> {
        self.raw(b"[")?;
        for (i, item) in items.into_iter().enumerate() {
            if i != 0 {
                self.raw(b",")?;
            }
            write(self, item)?;
        }
        self.raw(b"]")
    }

    fn write_header_and_outputs(
        &mut self,
        drv: &Derivation,
        dynamic: bool,
        mask: bool,
    ) -> io::Result<()> {
        if dynamic {
            self.raw(br#"DrvWithVersion("xp-dyn-drv","#)?;
        } else {
            self.raw(b"Derive(")?;
        }
        self.list(drv.outputs.iter(), |w, (name, output)| {
            w.raw(b"(")?;
            w.string(name.as_bytes())?;
            w.raw(b",")?;
            match output {
                Output::InputAddressed(p) => {
                    w.string(if mask { b"" } else { p.as_str().as_bytes() })?;
                    w.raw(b",\"\",\"\")")?;
                }
                Output::Deferred => {
                    w.raw(b"\"\",\"\",\"\")")?;
                }
                Output::Fixed(fixed) => {
                    w.string(if mask {
                        b""
                    } else {
                        fixed.path.as_str().as_bytes()
                    })?;
                    w.raw(b",")?;
                    w.content_algo(fixed.algo)?;
                    w.raw(b",")?;
                    w.hex_string(&fixed.digest)?;
                    w.raw(b")")?;
                }
                Output::Floating(algo) => {
                    w.raw(b"\"\",")?;
                    w.content_algo(*algo)?;
                    w.raw(b",\"\")")?;
                }
                Output::Impure(algo) => {
                    w.raw(b"\"\",")?;
                    w.content_algo(*algo)?;
                    w.raw(b",\"impure\")")?;
                }
            }
            Ok(())
        })
    }

    fn write_tail(&mut self, drv: &Derivation, mask: bool) -> io::Result<()> {
        self.raw(b",")?;
        self.list(drv.input_srcs.iter(), |w, path| {
            w.string(path.as_str().as_bytes())
        })?;
        self.raw(b",")?;
        self.string(&drv.platform)?;
        self.raw(b",")?;
        self.string(&drv.builder)?;
        self.raw(b",")?;
        self.list(drv.args.iter(), |w, arg| w.string(arg))?;
        self.raw(b",")?;
        self.list(drv.env.iter(), |w, (key, value)| {
            w.raw(b"(")?;
            w.string(key)?;
            w.raw(b",")?;
            let masked =
                mask && std::str::from_utf8(key).is_ok_and(|s| drv.outputs.contains_key(s));
            w.string(if masked { b"" } else { value.as_slice() })?;
            w.raw(b")")
        })?;
        self.raw(b")")
    }

    fn input(&mut self, name: &[u8], node: &Input, dynamic: bool) -> io::Result<()> {
        self.raw(b"(")?;
        self.string(name)?;
        self.raw(b",")?;
        if dynamic {
            // In `DrvWithVersion("xp-dyn-drv", ...)`, every inputDrvs node at every
            // nesting level is uniformly serialized as a 2-tuple `(outputs, dynamic_outputs)`.
            self.raw(b"(")?;
            self.list(node.outputs.iter(), |w, s| w.string(s.as_bytes()))?;
            self.raw(b",")?;
            if let Some(children) = node.dynamic_outputs_map() {
                self.list(children.iter(), |w, (k, v)| w.input(k.as_bytes(), v, true))?;
            } else {
                self.raw(b"[]")?;
            }
            self.raw(b"))")
        } else {
            self.list(node.outputs.iter(), |w, s| w.string(s.as_bytes()))?;
            self.raw(b")")
        }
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

    fn output_name(&mut self) -> Result<String, String> {
        let name = self.text()?;
        if name.is_empty() {
            return Err("empty output name".into());
        }
        Ok(name)
    }

    fn path(&mut self) -> Result<StorePath, String> {
        StorePath::parse_in(self.store, &self.text()?).map_err(|e| e.to_string())
    }

    fn list_vec<T>(
        &mut self,
        mut item: impl FnMut(&mut Self) -> Result<T, String>,
    ) -> Result<Vec<T>, String> {
        let mut items = Vec::new();
        self.expect("[")?;
        if !self.eat("]") {
            loop {
                items.push(item(self)?);
                if self.eat("]") {
                    break;
                }
                self.expect(",")?;
            }
        }
        Ok(items)
    }

    fn unique_set<T: Ord>(
        &mut self,
        dup_err: &str,
        mut item: impl FnMut(&mut Self) -> Result<T, String>,
    ) -> Result<BTreeSet<T>, String> {
        let mut items = BTreeSet::new();
        self.expect("[")?;
        if !self.eat("]") {
            loop {
                let value = item(self)?;
                if !items.insert(value) {
                    return Err(dup_err.into());
                }
                if self.eat("]") {
                    break;
                }
                self.expect(",")?;
            }
        }
        Ok(items)
    }

    fn unique_map<K: Ord, V>(
        &mut self,
        dup_err: &str,
        mut item: impl FnMut(&mut Self) -> Result<(K, V), String>,
    ) -> Result<BTreeMap<K, V>, String> {
        let mut items = BTreeMap::new();
        self.expect("[")?;
        if !self.eat("]") {
            loop {
                let (k, v) = item(self)?;
                if items.insert(k, v).is_some() {
                    return Err(dup_err.into());
                }
                if self.eat("]") {
                    break;
                }
                self.expect(",")?;
            }
        }
        Ok(items)
    }

    fn output_set(&mut self) -> Result<OutputSet, String> {
        self.expect("[")?;
        if self.eat("]") {
            return Ok(OutputSet::empty());
        }
        let first = self.output_name()?;
        if self.eat("]") {
            return Ok(OutputSet::single(first));
        }
        let mut set = BTreeSet::new();
        set.insert(first);
        loop {
            self.expect(",")?;
            let name = self.output_name()?;
            if !set.insert(name) {
                return Err("duplicate input derivation output name".into());
            }
            if self.eat("]") {
                break;
            }
        }
        Ok(OutputSet::from_set(set))
    }

    fn input(&mut self, dynamic: bool, depth: usize) -> Result<Input, String> {
        if depth > crate::limits::ATERM_DEPTH {
            return Err("dynamic input nesting too deep".into());
        }
        if dynamic {
            self.expect("(")?;
            let outputs = self.output_set()?;
            self.expect(",")?;
            let children = self.unique_map("duplicate dynamic output key", |p| {
                p.expect("(")?;
                let key = p.output_name()?;
                p.expect(",")?;
                let child = p.input(true, depth + 1)?;
                p.expect(")")?;
                Ok((key, child))
            })?;
            self.expect(")")?;
            Ok(Input {
                outputs,
                dynamic_outputs: if children.is_empty() {
                    None
                } else {
                    Some(Box::new(children))
                },
            })
        } else {
            let outputs = self.output_set()?;
            Ok(Input {
                outputs,
                dynamic_outputs: None,
            })
        }
    }

    fn output(&mut self) -> Result<(String, Output), String> {
        self.expect("(")?;
        let name = self.output_name()?;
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
            let algo = ContentAlgorithm::parse(&algorithm)?;
            let size = algo.digest_len();
            match (path, hash.as_str()) {
                (None, "") => Output::Floating(algo),
                (None, "impure") => Output::Impure(algo),
                (Some(path), hash) if !hash.is_empty() && hash != "impure" => {
                    Output::fixed(path, algo, digest(hash, size)?)
                }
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
        let outputs = self.unique_map("duplicate output name", Self::output)?;
        self.expect(",")?;
        let input_drvs = self.unique_map("duplicate input derivation path", |p| {
            p.expect("(")?;
            let path = p.path()?;
            p.expect(",")?;
            let node = p.input(dynamic, 0)?;
            p.expect(")")?;
            Ok((path, node))
        })?;
        self.expect(",")?;
        let input_srcs = self.unique_set("duplicate input source path", Self::path)?;
        self.expect(",")?;
        let platform = self.string()?;
        self.expect(",")?;
        let builder = self.string()?;
        self.expect(",")?;
        let args = self.list_vec(Self::string)?;
        self.expect(",")?;
        let env = self.unique_map("duplicate environment key", |p| {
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
        decode_hex(s)?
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

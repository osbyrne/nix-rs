//! Nix string contexts, strings with contexts, and lexical path normalization.

use nix_rs_core::{
    hash::HashAlgorithm, make_fixed_output_path, nar, FileIngestionMethod, StorePath,
};
use std::collections::BTreeSet;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;

/// One dependency recorded in a Nix string context.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(super) enum ContextElement {
    /// Direct store path reference (e.g. `builtins.toFile` or copied path).
    Plain(StorePath),
    /// A specific output of a derivation (`!<output>!<drvPath>`).
    Built { drv_path: StorePath, output: String },
    /// All outputs and derivation closure (`=<drvPath>`).
    DrvDeep(StorePath),
}

/// Set of store/derivation references attached to a Nix string.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(super) struct StringContext(Option<Arc<BTreeSet<ContextElement>>>);

impl StringContext {
    pub(super) fn is_empty(&self) -> bool {
        self.0.is_none()
    }

    pub(super) fn iter(&self) -> impl Iterator<Item = &ContextElement> {
        self.0.as_deref().into_iter().flatten()
    }

    pub(super) fn from_single(elem: ContextElement) -> Self {
        Self(Some(Arc::new(BTreeSet::from([elem]))))
    }

    pub(super) fn insert(&mut self, elem: ContextElement) {
        Arc::make_mut(self.0.get_or_insert_with(Default::default)).insert(elem);
    }

    pub(super) fn extend_from(&mut self, other: &Self) {
        if let Some(add) = &other.0 {
            match &mut self.0 {
                None => self.0 = Some(add.clone()),
                Some(set) if !Arc::ptr_eq(set, add) => {
                    Arc::make_mut(set).extend(add.iter().cloned())
                }
                _ => {}
            }
        }
    }
}

/// Runtime Nix string carrying its UTF-8 text and optional store context.
#[derive(Clone, Debug)]
pub(super) struct NixString {
    pub(super) text: Arc<str>,
    pub(super) context: StringContext,
}

impl NixString {
    pub(super) fn plain(text: impl Into<Arc<str>>) -> Self {
        Self {
            text: text.into(),
            context: StringContext::default(),
        }
    }

    pub(super) fn with_context(text: impl Into<Arc<str>>, context: StringContext) -> Self {
        Self {
            text: text.into(),
            context,
        }
    }
}

/// Lexically normalize a Nix path relative to `base_dir` (collapsing `//`, `.`,
/// `..` and stripping trailing slashes except for `/`).
pub(super) fn normalize_path(base_dir: &Path, raw: &str) -> Result<PathBuf, String> {
    if raw.contains('\0') {
        return Err("path cannot contain NUL bytes".into());
    }
    let joined = if raw.starts_with('/') {
        PathBuf::from(raw)
    } else if let Some(rest) = raw.strip_prefix("~/") {
        let home = std::env::var_os("HOME")
            .ok_or_else(|| "HOME is not set for home-relative path".to_string())?;
        PathBuf::from(home).join(rest)
    } else {
        base_dir.join(raw)
    };
    Ok(clean_path(&joined))
}

pub(super) fn clean_path(path: &Path) -> PathBuf {
    let mut parts: Vec<&std::ffi::OsStr> = Vec::new();
    let mut rooted = false;
    for comp in path.components() {
        match comp {
            Component::RootDir => {
                rooted = true;
                parts.clear();
            }
            Component::CurDir => {}
            Component::ParentDir => {
                if !parts.is_empty() {
                    parts.pop();
                } else if !rooted {
                    parts.push(std::ffi::OsStr::new(".."));
                }
            }
            Component::Normal(p) => parts.push(p),
            Component::Prefix(_) => {}
        }
    }
    let mut out = PathBuf::new();
    if rooted {
        out.push("/");
    }
    for part in parts {
        out.push(part);
    }
    if out.as_os_str().is_empty() {
        out.push(if rooted { "/" } else { "." });
    }
    out
}

/// Compute the store path for a local path coerced into a string with context,
/// matching Nix's `addToStore` content-addressed NAR hash without writing to
/// `/nix/store`.
pub(super) fn path_to_store_string(store_dir: &str, path: &Path) -> Result<NixString, String> {
    let name = path
        .file_name()
        .and_then(|s| s.to_str())
        .ok_or_else(|| format!("invalid path name '{}'", path.display()))?;
    named_store_string(store_dir, path, name)
}

pub(super) fn named_store_string(store_dir: &str, path: &Path, name: &str) -> Result<NixString, String> {
    let hash = HashAlgorithm::Sha256
        .hash_with(|sink| nar::encode(path, sink))
        .map_err(|e| format!("cannot hash path '{}': {e}", path.display()))?;
    let store_path = make_fixed_output_path(
        store_dir,
        name,
        FileIngestionMethod::Recursive,
        &hash,
    )
    .map_err(|e| format!("invalid store path name '{name}': {e}"))?;
    let text: Arc<str> = store_path.as_str().into();
    let context = StringContext::from_single(ContextElement::Plain(store_path));
    Ok(NixString::with_context(text, context))
}

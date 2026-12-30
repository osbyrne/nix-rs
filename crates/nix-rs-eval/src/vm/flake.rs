//! Evaluate the flake fixed point using ordinary VM functions and thunks.
//! The private source primitive is only passed to the driver, never installed
//! in the environment of an imported module.
use super::{context::ContextElement, *};
use nix_rs_core::{make_fixed_output_path, FileIngestionMethod, StorePath};
use nix_rs_fetcher::flake::{parse_url, Source};
use serde_json::{json, Value as Json};
use std::io;
use std::sync::RwLock;

pub(super) struct Sources {
    store_dir: String,
    pub request: Json,
    offline: bool,
    trees: RwLock<Vec<Arc<Source>>>,
    mounts: RwLock<FxHashMap<PathBuf, (PathBuf, bool)>>,
}

/// Apply a Nix function `request: outputs: ...` to a flake's outputs.
/// Request data is passed as values so names and URLs never become Nix code.
pub fn evaluate_flake(
    root: Source,
    config: &EvalConfig,
    offline: bool,
    request: Json,
    projection: &str,
) -> std::result::Result<String, String> {
    evaluate_flake_with_artifacts(root, config, offline, request, projection).map(|o| o.rendered)
}

/// Apply a Nix function `request: outputs: ...` to a flake's outputs and
/// return both the rendered output and any synthesized store artifacts
/// (derivations, copied paths, `builtins.toFile` files).
pub fn evaluate_flake_with_artifacts(
    root: Source,
    config: &EvalConfig,
    offline: bool,
    request: Json,
    projection: &str,
) -> std::result::Result<EvalOutput, String> {
    let source = format!(
        "let project = ({projection}); in fetch: request: project request (({}) fetch request)",
        include_str!("flake.nix")
    );
    let ast = crate::parse(&source).map_err(|e| e.to_string())?;
    let sources = Sources {
        store_dir: config.store_dir.clone(),
        request,
        offline,
        trees: RwLock::new(vec![Arc::new(root)]),
        mounts: RwLock::default(),
    };
    run_program_with_artifacts(&crate::compile(&ast), config, Some(sources))
}

impl Sources {
    pub(super) fn mounted_store_paths(&self) -> Vec<(StorePath, PathBuf, bool)> {
        self.mounts
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .iter()
            .filter_map(|(store, (root, is_git))| {
                StorePath::parse_in(&self.store_dir, store.to_str()?)
                    .ok()
                    .map(|sp| (sp, root.clone(), *is_git))
            })
            .collect()
    }

    fn mount(&self, tree: &Source) -> Result<StorePath> {
        if let Some(store) = tree.root.to_str().and_then(|s| StorePath::parse_in(&self.store_dir, s).ok()) {
            self.mounts
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .insert(store.as_str().into(), (tree.root.clone(), tree.is_git()));
            return Ok(store);
        }
        let hash = tree.hash().map_err(|e| e.to_string())?;
        let store = make_fixed_output_path(&self.store_dir, "source", FileIngestionMethod::Recursive, &hash).map_err(|e| e.to_string())?;
        self.mounts
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(store.as_str().into(), (tree.root.clone(), tree.is_git()));
        Ok(store)
    }

    fn physical(&self, path: &Path) -> PathBuf {
        self.mounts
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .iter()
            .find_map(|(store, (root, _))| path.strip_prefix(store).ok().map(|rel| root.join(rel)))
            .unwrap_or_else(|| path.to_owned())
    }
}

impl WorkerVm<'_, '_> {
    /// If `resolved` is the root of a mounted flake source tree, coerce it
    /// using the logical store-path basename (`<hash>-source`) and the tree's
    /// (potentially Git-filtered) NAR hash so `src = ./.` matches upstream Nix
    /// bit-for-bit.
    pub(super) fn flake_root_to_store_string(
        &self,
        resolved: &Path,
    ) -> Result<Option<(NixString, bool)>> {
        let Some(sources) = &self.shared.flakes else {
            return Ok(None);
        };
        let tree = sources
            .trees
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .iter()
            .find(|tree| tree.root == resolved)
            .cloned();
        let Some(tree) = tree else {
            return Ok(None);
        };
        let mounted = sources.mount(&tree)?;
        let hash = tree.hash().map_err(|e| e.to_string())?;
        let sp = make_fixed_output_path(
            &self.shared.store_dir,
            mounted.base_name(),
            FileIngestionMethod::Recursive,
            &hash,
        )
        .map_err(|e| format!("invalid store path name '{}': {e}", mounted.base_name()))?;
        let ns = NixString::with_context(
            sp.as_str().to_owned(),
            StringContext::from_single(ContextElement::Plain(sp)),
        );
        Ok(Some((ns, tree.is_git())))
    }

    // Preserve the distinction between displaying a path in its source
    // and interpolating it (which copies the selected subtree).
    pub(super) fn logical_path(&self, path: &Path) -> Result<PathBuf> {
        if let Some(sources) = &self.shared.flakes {
            let tree = sources
                .trees
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .iter()
                .find(|tree| path.starts_with(&tree.root))
                .cloned();
            if let Some(tree) = tree {
                let relative = path
                    .strip_prefix(&tree.root)
                    .map_err(|_| "invalid flake prefix")?;
                let mut logical = PathBuf::from(sources.mount(&tree)?.as_str());
                if !relative.as_os_str().is_empty() {
                    logical.push(relative);
                }
                return Ok(logical);
            }
        }
        Ok(path.to_owned())
    }

    pub(super) fn source_hash(&mut self, id: usize, path: bool) -> Result<()> {
        let sources = self.shared.flakes.as_ref().ok_or("missing flake sources")?;
        let tree = sources
            .trees
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)[id]
            .clone();
        if path {
            let store = sources.mount(&tree)?;
            self.push_nix_string(NixString::with_context(
                store.as_str().to_owned(),
                StringContext::from_single(ContextElement::Plain(store)),
            ));
        } else {
            self.push_string(tree.hash().map_err(|e| e.to_string())?.to_sri());
        }
        Ok(())
    }

    pub(super) fn flake_source(&mut self, request: &str) -> Result<()> {
        let req: Json = serde_json::from_str(request).map_err(|e| e.to_string())?;
        let sources = self.shared.flakes.as_ref().ok_or("missing flake sources")?;
        let (id, source) = if req["root"] == true {
            (
                0,
                sources
                    .trees
                    .read()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)[0]
                    .clone(),
            )
        } else {
            let parent = usize::try_from(req["parent"].as_u64().ok_or("missing flake parent")?)
                .map_err(|_| "invalid flake parent")?;
            let base = sources
                .trees
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .get(parent)
                .cloned()
                .ok_or("invalid flake parent")?;
            let mut attrs = if let Some(url) = req["url"].as_str() {
                parse_url(url).map_err(|e| e.to_string())?
            } else {
                req["locked"].clone()
            };
            if let Some(path) = attrs["path"].as_str().filter(|p| p.starts_with('/')) {
                attrs["path"] = json!(sources.physical(Path::new(path)));
            }
            let tree = base
                .fetch_input(&attrs, sources.offline)
                .map_err(|e| format!("cannot fetch flake input: {e}"))?;
            let mut trees = sources
                .trees
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if trees.len() >= crate::limits::IMPORTS {
                return Err("flake input limit exceeded".into());
            }
            let id = trees.len();
            let source = Arc::new(tree);
            trees.push(source.clone());
            (id, source)
        };
        let mut info = source.metadata.clone();
        if let Some(rev) = info["rev"].as_str() {
            info["shortRev"] = json!(rev.chars().take(7).collect::<String>());
        }
        let info = self.import_json_value(info)?.set()?;
        let mut info = self.set_attrs(info).to_builder();
        info.insert(
            "outPath".into(),
            self.thunk(ThunkExpr::SourceHash(id, true)),
        );
        info.insert(
            "narHash".into(),
            self.thunk(ThunkExpr::SourceHash(id, false)),
        );
        let lock = if req["readLock"] == true {
            source.lock()?
        } else {
            None
        };
        let file = source.root.join(&source.dir).join("flake.nix");
        let mut data = AttrBuilder::new();
        data.insert("id".into(), self.int(id as i64));
        data.insert("file".into(), self.import_json_value(json!(file))?);
        data.insert("dir".into(), self.import_json_value(json!(source.dir))?);
        data.insert("info".into(), Value::Set(self.alloc_set(info)));
        data.insert("lock".into(), self.import_json_value(json!(lock))?);
        self.push_set(data);
        Ok(())
    }

    pub(super) fn resolve_source_path(&self, path: &Path) -> Result<PathBuf> {
        if search_path::corepkg_source(path).is_some() {
            return Ok(path.to_owned());
        }
        let Some(sources) = &self.shared.flakes else {
            return Ok(path.to_owned());
        };
        let path = sources.physical(path);
        if !self.shared.impure {
            let trees = sources
                .trees
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let allowed = |p: &Path| trees.iter().any(|s| p.starts_with(&s.root));
            if !allowed(&path) || path.canonicalize().is_ok_and(|p| !allowed(&p)) {
                return Err(format!(
                    "access to '{}' outside flake sources is forbidden in pure evaluation",
                    path.display()
                )
                .into());
            }
        }
        Ok(path)
    }

    pub(super) fn read_source(&self, path: &Path) -> io::Result<Vec<u8>> {
        if let Some(src) = search_path::corepkg_source(path) {
            return Ok(src.as_bytes().to_vec());
        }
        if let Some(sources) = &self.shared.flakes {
            let trees = sources
                .trees
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            for tree in trees.iter() {
                if let Ok(rel) = path.strip_prefix(&tree.root) {
                    return tree.tree.read_file(rel);
                }
            }
        }
        fs::read(path)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn recursive_self_follows_and_lazy_locked_inputs() {
        let root = std::env::temp_dir().join(format!("nix-rs-flake-vm-{}", std::process::id()));
        fs::create_dir_all(root.join("child")).unwrap();
        fs::write(
            root.join("flake.nix"),
            r#"{
            inputs.a.url = "path:./child";
            inputs.b.follows = "a";
            inputs.unused.url = "path:./missing";
            outputs = { self, a, b, ... }: {
                x = a.v; answer = self.x + b.v;
            };
        }"#,
        )
        .unwrap();
        fs::write(
            root.join("child/flake.nix"),
            "{ outputs = { self }: { v = import ./v.nix; }; }",
        )
        .unwrap();
        fs::write(root.join("child/v.nix"), "21").unwrap();
        let evaluate = || {
            let source = Source::local(root.clone(), String::new(), false, json!({})).unwrap();
            let tree = source.tree.clone();
            let result = evaluate_flake(
                source,
                &EvalConfig::default(),
                true,
                json!({"readLock":true,"noUpdate":false}),
                "request: outputs: outputs.answer",
            )
            .unwrap();
            assert_eq!(result, "42");
            assert!(!tree
                .accesses()
                .iter()
                .any(|a| matches!(a, nix_rs_fetcher::Access::NarHash(_))));
        };
        evaluate();
        let node = |path: &str| {
            let attrs = json!({"type":"path","path":path});
            json!({"locked":attrs,"original":attrs,"parent":[]})
        };
        fs::write(root.join("flake.lock"),json!({"version":7,"root":"r","nodes":{
            "r":{"inputs":{"a":"dep","b":["a"],"unused":"absent"}},"dep":node("./child"),"absent":node("./missing")
        }}).to_string()).unwrap();
        evaluate();
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn evaluate_flake_with_artifacts_collects_derivations_paths_and_to_file() {
        let root = std::env::temp_dir().join(format!(
            "nix-rs-flake-artifacts-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("stdenv")).unwrap();
        fs::write(root.join("stdenv/setup"), "export SETUP_OK=1\n").unwrap();
        fs::write(
            root.join("flake.nix"),
            r#"{
              outputs = { self }: {
                devShells.x86_64-linux.default = derivation {
                  name = "artifact-shell";
                  system = "x86_64-linux";
                  builder = "/bin/bash";
                  stdenv = ./stdenv;
                  note = builtins.toFile "note.txt" "hello artifact";
                };
              };
            }"#,
        )
        .unwrap();
        let source = Source::local(root.clone(), String::new(), false, json!({})).unwrap();
        let out = evaluate_flake_with_artifacts(
            source,
            &EvalConfig::default().with_output(Output::Raw),
            true,
            json!({"readLock": false, "noUpdate": false}),
            "request: outputs: outputs.devShells.x86_64-linux.default.drvPath",
        )
        .unwrap();
        let drv_path = StorePath::parse(&out.rendered).unwrap();
        let drv = out
            .artifacts
            .derivations
            .get(&drv_path)
            .expect("devShell derivation should be captured");
        assert_eq!(drv.env.get(b"name".as_slice()), Some(&b"artifact-shell".to_vec()));
        let stdenv_sp = StorePath::parse(
            std::str::from_utf8(drv.env.get(b"stdenv".as_slice()).unwrap()).unwrap(),
        )
        .unwrap();
        assert_eq!(
            out.artifacts.copied_paths.get(&stdenv_sp),
            Some(&root.join("stdenv"))
        );
        let note_sp = StorePath::parse(
            std::str::from_utf8(drv.env.get(b"note".as_slice()).unwrap()).unwrap(),
        )
        .unwrap();
        assert_eq!(
            out.artifacts.text_files.get(&note_sp).map(Vec::as_slice),
            Some(b"hello artifact".as_slice())
        );
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn flake_dot_path_uses_logical_source_name_and_tracks_git_filter() {
        let root = std::env::temp_dir().join(format!(
            "nix-rs-flake-dot-git-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();
        fs::write(root.join("hello.txt"), "hi\n").unwrap();
        fs::write(root.join("untracked.txt"), "ignored\n").unwrap();
        fs::write(
            root.join("flake.nix"),
            r#"{
              outputs = { self }: {
                packages.x86_64-linux.default = derivation {
                  name = "dot-test";
                  system = "x86_64-linux";
                  builder = "/bin/sh";
                  src = ./.;
                };
              };
            }"#,
        )
        .unwrap();

        let status = std::process::Command::new("git")
            .current_dir(&root)
            .args(["init", "-q"])
            .status()
            .unwrap();
        assert!(status.success());
        let status = std::process::Command::new("git")
            .current_dir(&root)
            .args(["add", "flake.nix", "hello.txt"])
            .status()
            .unwrap();
        assert!(status.success());

        let source = Source::local(root.clone(), String::new(), true, json!({})).unwrap();
        let expected_hash = source.hash().unwrap();
        let mounted = nix_rs_fetcher::flake::store_path(&expected_hash).unwrap();
        let expected_dot = make_fixed_output_path(
            nix_rs_core::DEFAULT_STORE_DIR,
            mounted.base_name(),
            FileIngestionMethod::Recursive,
            &expected_hash,
        )
        .unwrap();

        let out = evaluate_flake_with_artifacts(
            source,
            &EvalConfig::default().with_output(Output::Raw),
            true,
            json!({"readLock": false, "noUpdate": false}),
            "request: outputs: outputs.packages.x86_64-linux.default.drvPath",
        )
        .unwrap();
        let drv_path = StorePath::parse(&out.rendered).unwrap();
        let drv = out.artifacts.derivations.get(&drv_path).unwrap();
        let src_sp = StorePath::parse(
            std::str::from_utf8(drv.env.get(b"src".as_slice()).unwrap()).unwrap(),
        )
        .unwrap();
        assert_eq!(src_sp, expected_dot);
        assert!(out.artifacts.git_filtered_paths.contains(&src_sp));
        assert_eq!(out.artifacts.copied_paths.get(&src_sp), Some(&root));
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn corepkg_fetchurl_resolves_in_pure_mode() {
        let ast = crate::parse(
            r#"(import <nix/fetchurl.nix> {
                url = "https://example.com/file.txt";
                sha256 = "0000000000000000000000000000000000000000000000000000";
            }).builder"#,
        )
        .unwrap();
        let prog = crate::compile(&ast);
        let out = evaluate_with_config(&prog, &EvalConfig::default().with_output(Output::Raw))
            .unwrap();
        assert_eq!(out, "builtin:fetchurl");
    }
}

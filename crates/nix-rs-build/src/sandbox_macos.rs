//! Seatbelt uses the host filesystem namespace. Keep the profile outside the
//! writable build and output paths and pass it as a file even for large closures.

use super::{extract_store_path_prefix, SandboxConfig, SandboxRequest};
use std::collections::BTreeSet;
use std::ffi::OsStr;
use std::fmt::Write;
use std::fs;
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::path::{Component, Path};
use std::process::Command;

const BASE: &str = r#"(version 1)
(deny default)
(allow process-fork sysctl-read)
(allow network-bind network-inbound (local ip "localhost:*"))
(allow network-outbound (remote ip "localhost:*"))
(allow signal (target same-sandbox))
(allow mach-lookup (global-name "com.apple.system.opendirectoryd.libinfo"))
(allow file-read-metadata (literal "/etc") (literal "/var") (literal "/dev"))
(allow file-read* file-map-executable
    (subpath "/usr/lib") (subpath "/System/Library")
    (subpath "/System/Volumes/Preboot/Cryptexes/OS/usr/lib")
    (subpath "/System/Volumes/Preboot/Cryptexes/OS/System/Library"))
(allow file-read* (subpath "/usr/share/locale") (subpath "/usr/share/zoneinfo")
    (literal "/dev/random") (literal "/dev/urandom") (literal "/dev/zero"))
(allow file-read* file-write-data
    (literal "/dev/null") (literal "/dev/stdin") (literal "/dev/stdout")
    (literal "/dev/stderr") (subpath "/dev/fd"))
"#;

const SHELL: &str = r#"(allow file-read* (literal "/private/var/select/sh"))
(allow file-read* file-map-executable process-exec
    (literal "/bin/sh") (literal "/bin/bash") (literal "/bin/dash") (literal "/bin/zsh"))
"#;

const NETWORK: &str = r#"(allow system-socket)
(allow network* (local ip) (remote ip))
(allow network-outbound (remote unix-socket (path-literal "/private/var/run/mDNSResponder")))
(allow mach-lookup (global-name "com.apple.trustd") (global-name "com.apple.trustd.agent"))
(allow file-read* (literal "/private/etc/hosts") (literal "/private/etc/resolv.conf")
    (literal "/private/var/run/resolv.conf") (literal "/private/etc/ssl/cert.pem"))
"#;

fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}

fn quoted(path: &Path) -> io::Result<String> {
    let name = path
        .to_str()
        .ok_or_else(|| invalid("non-UTF-8 Seatbelt path"))?;
    if !path.is_absolute()
        || path.components().any(|c| c == Component::ParentDir)
        || name.chars().any(char::is_control)
    {
        return Err(invalid(
            "expected absolute Seatbelt path without '..' or control characters",
        ));
    }
    Ok(format!(
        "\"{}\"",
        name.replace('\\', "\\\\").replace('"', "\\\"")
    ))
}

fn profile(config: &SandboxConfig, req: &SandboxRequest<'_>, root: &Path) -> io::Result<String> {
    let mut rules = String::from(BASE);
    if config.auto_discover_sh {
        rules.push_str(SHELL);
    }
    if config.allow_network_for_fixed_output && req.is_fixed_output && !req.drv.outputs.is_empty() {
        rules.push_str(NETWORK);
    }

    // Allow creation of the declared outputs, but keep their parent intact
    // for the unsandboxed verifier that consumes it after the builder exits.
    let staging = root.join("store");
    let mut ancestors = BTreeSet::from([staging.clone()]);
    for output in req.drv.outputs.values() {
        let Some(path) = output.fixed_path() else {
            return Err(invalid("Seatbelt requires predetermined output paths"));
        };
        writeln!(
            rules,
            "(allow file-read* file-map-executable process-exec file-write* (subpath {}))",
            quoted(&staging.join(path.base_name()))?
        )
        .map_err(io::Error::other)?;
    }

    let mut grant = |path: &Path, writable: bool| -> io::Result<()> {
        // Resolve aliases in the parent, but never turn a store symlink into
        // a grant for its target (which could even be the filesystem root).
        let name = path
            .file_name()
            .ok_or_else(|| invalid("invalid Seatbelt grant"))?;
        let parent = fs::canonicalize(
            path.parent()
                .ok_or_else(|| invalid("missing sandbox path parent"))?,
        )?;
        let resolved = parent.join(name);
        let filter = if fs::symlink_metadata(&resolved)?.is_dir() {
            "subpath"
        } else {
            "literal"
        };
        let write = if writable { " file-write*" } else { "" };
        writeln!(
            rules,
            "(allow file-read* file-map-executable process-exec{write} ({filter} {}))",
            quoted(&resolved)?
        )
        .map_err(io::Error::other)?;
        ancestors.extend(parent.ancestors().map(Path::to_owned));
        Ok(())
    };

    let build = root.join("build");
    grant(&build, true)?;
    let store_dir = req.store.store_dir();
    let prefix = format!("{}/", store_dir.trim_end_matches('/'));
    let mut extra = Vec::new();
    for mapping in &config.sandbox_paths {
        if mapping.source != mapping.target || !mapping.source.is_absolute() {
            return Err(invalid(
                "Seatbelt requires identical absolute sandbox source and target paths",
            ));
        }
        grant(&mapping.source, !mapping.read_only)?;
        if let Some(sp) = extract_store_path_prefix(&mapping.source, store_dir, &prefix) {
            extra.push(sp);
        }
    }
    let closure = req.store.compute_closure(extra).map_err(io::Error::other)?;
    for input in req.input_mounts.values().chain(closure.values()) {
        grant(input, false)?;
    }
    let build = quoted(&build.join(""))?;
    writeln!(
        rules,
        "(allow network-bind network-inbound (local unix-socket (path-prefix {build})))"
    )
    .map_err(io::Error::other)?;
    writeln!(
        rules,
        "(allow network-outbound (remote unix-socket (path-prefix {build})))"
    )
    .map_err(io::Error::other)?;
    for parent in ancestors {
        writeln!(
            rules,
            "(allow file-read-metadata (literal {}))",
            quoted(&parent)?
        )
        .map_err(io::Error::other)?;
    }
    rules.push_str("(deny file-write-setugid)\n");
    Ok(rules)
}

pub(super) fn command(
    config: &SandboxConfig,
    req: &SandboxRequest<'_>,
    root: &Path,
) -> io::Result<Command> {
    let builder = Path::new(OsStr::from_bytes(&req.drv.builder));
    // The builder is the first non-option to sandbox-exec. It must not be
    // parsed as another profile or override, or searched for via PATH.
    if !builder.is_absolute() {
        return Err(invalid("Seatbelt requires an absolute builder path"));
    }
    let file = root.join("sandbox.sb");
    fs::write(&file, profile(config, req, root)?)?;
    let mut command = Command::new("/usr/bin/sandbox-exec");
    command.arg("-f").arg(file).arg("--").arg(builder);
    Ok(command)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{LocalBuildStore, SandboxMode, SandboxPathMapping};
    use nix_rs_core::{
        derivation::{Derivation, Output},
        make_text_path, DEFAULT_STORE_DIR,
    };
    use std::collections::BTreeMap;
    use std::os::unix::fs::symlink;

    #[test]
    fn path_literals_cannot_inject_rules() {
        assert_eq!(
            quoted(Path::new(r#"/tmp/a\b") (allow default) ;"#)).unwrap(),
            r#""/tmp/a\\b\") (allow default) ;""#
        );
        for name in ["relative", "/tmp/../etc", "/tmp/a\nb", "/tmp/a\0b"] {
            assert!(quoted(Path::new(name)).is_err());
        }
        assert!(quoted(Path::new(OsStr::from_bytes(b"/tmp/\xff"))).is_err());
    }

    fn with_request(builder: &[u8], check: impl FnOnce(SandboxRequest<'_>, &Path)) {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        fs::create_dir(root.join("build")).unwrap();
        fs::create_dir(root.join("store")).unwrap();
        let store =
            LocalBuildStore::open_directory(root.join("inputs"), DEFAULT_STORE_DIR).unwrap();
        let path = |name| make_text_path(DEFAULT_STORE_DIR, name, b"data", &[]).unwrap();
        let dir = store.local_physical_path(&path("input"));
        fs::create_dir(&dir).unwrap();
        let link = store.local_physical_path(&path("link"));
        symlink("/", &link).unwrap();
        let mounts = BTreeMap::from([(path("input"), dir), (path("link"), link)]);
        let drv = Derivation {
            outputs: BTreeMap::from([("out".into(), Output::InputAddressed(path("output")))]),
            input_drvs: BTreeMap::new(),
            input_srcs: mounts.keys().cloned().collect(),
            platform: b"aarch64-darwin".to_vec(),
            builder: builder.to_vec(),
            args: vec![],
            env: BTreeMap::new(),
        };
        check(
            SandboxRequest {
                drv_path: &path("test.drv"),
                drv: &drv,
                store: &store,
                input_mounts: &mounts,
                allocated_cores: 1,
                is_fixed_output: false,
                timeout: None,
                max_silent_time: None,
                cancel: Default::default(),
                on_log_line: None,
            },
            &root,
        );
    }

    #[test]
    fn launcher_uses_private_profile_and_least_privilege_paths() {
        with_request(b"/bin/sh", |req, root| {
            let config = SandboxConfig::default();
            let cmd = command(&config, &req, root).unwrap();
            let file = root.join("sandbox.sb");
            assert_eq!(cmd.get_program(), "/usr/bin/sandbox-exec");
            assert_eq!(
                cmd.get_args().collect::<Vec<_>>(),
                [
                    OsStr::new("-f"),
                    file.as_os_str(),
                    OsStr::new("--"),
                    OsStr::new("/bin/sh")
                ]
            );
            let rules = fs::read_to_string(file).unwrap();
            assert!(rules.starts_with("(version 1)\n(deny default)\n"));
            assert!(rules.contains(SHELL));
            assert!(!rules.contains("(allow network*"));
            assert!(rules.contains(r#"(remote ip "localhost:*")"#));
            assert!(rules.contains(&format!(
                "unix-socket (path-prefix {})",
                quoted(&root.join("build/")).unwrap()
            )));
            let Output::InputAddressed(out) = &req.drv.outputs["out"] else {
                unreachable!()
            };
            for dir in [root.join("build"), root.join("store").join(out.base_name())] {
                assert!(
                    rules.contains(&format!("file-write* (subpath {}))", quoted(&dir).unwrap()))
                );
            }
            for input in req.input_mounts.values() {
                let kind = if input.is_symlink() {
                    "literal"
                } else {
                    "subpath"
                };
                assert!(rules.contains(&format!(
                    "process-exec ({kind} {}))",
                    quoted(input).unwrap()
                )));
            }
            for path in [
                Path::new("/"),
                root,
                &root.join("store"),
                req.store.physical_store_dir(),
            ] {
                assert!(!rules.contains(&format!("(subpath {})", quoted(path).unwrap())));
            }
            assert_eq!(rules, profile(&config, &req, root).unwrap());
        });
    }

    #[test]
    fn network_requires_fixed_output_and_explicit_permission() {
        with_request(b"/bin/sh", |mut req, root| {
            for fixed in [false, true] {
                req.is_fixed_output = fixed;
                for permitted in [false, true] {
                    let config = SandboxConfig {
                        allow_network_for_fixed_output: permitted,
                        auto_discover_sh: false,
                        ..SandboxConfig::default()
                    };
                    let rules = profile(&config, &req, root).unwrap();
                    assert_eq!(rules.contains(NETWORK), fixed && permitted);
                    assert!(!rules.contains(SHELL));
                }
            }
        });
    }

    #[test]
    fn extra_paths_respect_read_only_and_remapping_fails_closed() {
        with_request(b"/bin/sh", |req, root| {
            let extra = root.join("extra \"path\"");
            fs::create_dir(&extra).unwrap();
            let mut config = SandboxConfig::default();
            config.sandbox_paths.push(SandboxPathMapping {
                target: extra.clone(),
                source: extra.clone(),
                read_only: true,
            });
            for read_only in [true, false] {
                config.sandbox_paths[0].read_only = read_only;
                let rules = profile(&config, &req, root).unwrap();
                let grant = rules
                    .lines()
                    .find(|line| line.contains(&quoted(&extra).unwrap()))
                    .unwrap();
                assert_eq!(grant.contains("file-write*"), !read_only);
            }
            config.sandbox_paths[0].target = "/other".into();
            assert!(command(&config, &req, root).is_err());
        });
    }

    #[test]
    fn reject_builder_options_and_wrong_platform_modes() {
        with_request(b"-p", |req, root| {
            let mut config = SandboxConfig::default();
            assert!(command(&config, &req, root).is_err());
            #[cfg(target_os = "linux")]
            {
                assert_eq!(config.mode, SandboxMode::LinuxNamespaces);
                config.mode = SandboxMode::DarwinSeatbelt;
            }
            #[cfg(target_os = "macos")]
            {
                assert_eq!(config.mode, SandboxMode::DarwinSeatbelt);
                config.mode = SandboxMode::LinuxNamespaces;
            }
            assert!(matches!(
                super::super::run_builder(&config, &req),
                Err(e) if matches!(*e, crate::BuildError::SandboxSetup { .. })
            ));
        });
    }
}

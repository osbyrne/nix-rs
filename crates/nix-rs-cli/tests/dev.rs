#![forbid(unsafe_code)]
#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]

use serde_json::Value;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::{Command, Output};

fn nix_rs(dir: &Path, cache_dir: &Path) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_nix-rs"));
    cmd.current_dir(dir)
        .env_remove("NIX_RS_SHADOW")
        .env_remove("NIX_RS_NATIVE")
        .env("NIX_RS_BOOTSTRAP_NIX", "/does/not/exist")
        .env("XDG_CACHE_HOME", cache_dir);
    cmd
}

fn success(out: Output) -> String {
    assert!(
        out.status.success(),
        "command failed ({:?}):\nstdout:\n{}\nstderr:\n{}",
        out.status.code(),
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).unwrap()
}

fn create_rich_devshell_flake(dir: &Path) {
    fs::create_dir_all(dir.join("stdenv")).unwrap();
    fs::create_dir_all(dir.join("tool/bin")).unwrap();

    let tool = dir.join("tool/bin/hello-dev-tool");
    fs::write(&tool, "#!/bin/sh\necho \"hello-from-dev-tool:$*\"\n").unwrap();
    fs::set_permissions(&tool, fs::Permissions::from_mode(0o755)).unwrap();

    fs::write(
        dir.join("stdenv/setup"),
        r#"export PATH="$toolPkg/bin:$PATH"
export XDG_DATA_DIRS="$toolPkg/share"
declare -a MY_LIST=("alpha" "beta gamma")
declare -A MY_ASSOC=([k1]="v1" [k2]="v 2")
my_dev_fn() {
    echo "fn-called:$1"
}
buildPhase() {
    echo "custom-build-phase-ok:$FOO"
}
"#,
    )
    .unwrap();

    fs::write(
        dir.join("flake.nix"),
        r#"{
  outputs = { self }:
  let
    sys = "x86_64-linux";
  in {
    devShells.${sys} = {
      default = derivation {
        name = "rich-devshell";
        system = sys;
        builder = "/bin/bash";
        outputs = [ "out" ];
        stdenv = ./stdenv;
        toolPkg = ./tool;
        FOO = "bar'baz";
        REDIRECT_ME = "/nix/store/00000000000000000000000000000000-redirect-target/lib";
        shellHook = ''
          export HOOK_RAN="stdenv-hook-ok"
        '';
      };

      minimal = derivation {
        name = "minimal-fast-shell";
        system = sys;
        builder = "/bin/sh";
        outputs = [ "out" ];
        FAST_VAR = "zero-subprocess";
        shellHook = ''
          export MIN_HOOK="fast-hook-ok"
        '';
      };
    };
  };
}
"#,
    )
    .unwrap();
}

#[test]
fn print_dev_env_stdenv_fast_path_json_and_cache() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path().join("proj");
    let cache = temp.path().join("cache");
    fs::create_dir_all(&dir).unwrap();
    create_rich_devshell_flake(&dir);

    // 1. Cold `print-dev-env` with stdenv/setup, arrays, assoc arrays, functions, redirects.
    let script = success(
        nix_rs(&dir, &cache)
            .args([
                "--no-warn-dirty",
                "--extra-experimental-features",
                "nix-command flakes",
                "print-dev-env",
                "--offline",
                "--system",
                "x86_64-linux",
                "--redirect",
                "/nix/store/00000000000000000000000000000000-redirect-target",
                "/tmp/mutable-target",
                ".",
            ])
            .output()
            .unwrap(),
    );
    assert!(script.starts_with("unset shellHook\n"));
    assert!(!script.contains("/homeless-shelter"));

    // Verify sourcing the emitted script in bash produces a complete working environment.
    let script_file = temp.path().join("env.sh");
    fs::write(&script_file, &script).unwrap();
    let probe = Command::new("bash")
        .current_dir(&dir)
        .env("HOME", "/tmp/preserved-home")
        .args([
            "-e",
            "-c",
            &format!(
                r#"source '{}'
test "$HOME" = "/tmp/preserved-home"
test "$FOO" = "bar'baz"
test "$HOOK_RAN" = "stdenv-hook-ok"
test "$IN_NIX_SHELL" = "impure"
test "$REDIRECT_ME" = "/tmp/mutable-target/lib"
test "$out" = "{}/outputs/out"
test "${{MY_LIST[0]}}" = "alpha"
test "${{MY_LIST[1]}}" = "beta gamma"
test "${{MY_ASSOC[k1]}}" = "v1"
test "${{MY_ASSOC[k2]}}" = "v 2"
test -d "$NIX_BUILD_TOP"
case "$NIX_BUILD_TOP" in */nix-shell.*) ;; *) exit 99 ;; esac
rm -rf "$NIX_BUILD_TOP"
fn_out=$(my_dev_fn arg1)
test "$fn_out" = "fn-called:arg1"
tool_out=$(hello-dev-tool ok)
test "$tool_out" = "hello-from-dev-tool:ok"
echo "SOURCED_OK"
"#,
                script_file.display(),
                dir.display()
            ),
        ])
        .output()
        .unwrap();
    assert_eq!(success(probe).trim(), "SOURCED_OK");

    // Verify dev-env cache was populated on disk.
    let dev_env_cache_dir = cache.join("nix-rs/dev-env");
    let cache_entries: Vec<_> = fs::read_dir(&dev_env_cache_dir)
        .unwrap()
        .flatten()
        .collect();
    assert!(
        !cache_entries.is_empty(),
        "expected cached dev-env JSON in {}",
        dev_env_cache_dir.display()
    );

    // 2. Warm `--json` output matches upstream schema.
    let json_text = success(
        nix_rs(&dir, &cache)
            .args([
                "print-dev-env",
                "--offline",
                "--system",
                "x86_64-linux",
                "--json",
                "--pretty",
                ".",
            ])
            .output()
            .unwrap(),
    );
    let parsed: Value = serde_json::from_str(&json_text).unwrap();
    assert_eq!(parsed["variables"]["FOO"]["type"], "exported");
    assert_eq!(parsed["variables"]["FOO"]["value"], "bar'baz");
    assert_eq!(parsed["variables"]["MY_LIST"]["type"], "array");
    assert_eq!(parsed["variables"]["MY_ASSOC"]["type"], "associative");
    assert!(parsed["bashFunctions"]["my_dev_fn"]
        .as_str()
        .unwrap()
        .contains("fn-called"));

    // 3. Minimal non-stdenv devShell takes the zero-subprocess fast path.
    let min_script = success(
        nix_rs(&dir, &cache)
            .args([
                "print-dev-env",
                "--offline",
                "--system",
                "x86_64-linux",
                ".#minimal",
            ])
            .output()
            .unwrap(),
    );
    let min_file = temp.path().join("min.sh");
    fs::write(&min_file, &min_script).unwrap();
    let min_probe = Command::new("bash")
        .args([
            "-e",
            "-c",
            &format!(
                r#"source '{}'
rm -rf "$NIX_BUILD_TOP"
echo "$FAST_VAR|$MIN_HOOK|$IN_NIX_SHELL"
"#,
                min_file.display()
            ),
        ])
        .output()
        .unwrap();
    assert_eq!(
        success(min_probe).trim(),
        "zero-subprocess|fast-hook-ok|impure"
    );
}

#[test]
fn print_dev_env_verified_with_direnv_exec() {
    if Command::new("direnv").arg("--version").output().is_err() {
        return;
    }
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path().join("direnv-proj");
    let cache = temp.path().join("cache");
    let config_dir = temp.path().join("config");
    let data_dir = temp.path().join("data");
    fs::create_dir_all(&dir).unwrap();
    create_rich_devshell_flake(&dir);

    let nix_rs_bin = env!("CARGO_BIN_EXE_nix-rs");
    // Mirror `direnv`'s `use_flake` / `nix-direnv` pattern using `nix-rs print-dev-env --profile`.
    fs::write(
        dir.join(".envrc"),
        format!(
            r#"mkdir -p "$(direnv_layout_dir)"
result="$("{nix_rs_bin}" --no-warn-dirty --extra-experimental-features "nix-command flakes" print-dev-env --offline --system x86_64-linux --profile "$(direnv_layout_dir)/flake-profile" .)"
eval "$result"
if [[ -n ${{NIX_BUILD_TOP+x}} && $NIX_BUILD_TOP == */nix-shell.* && -d $NIX_BUILD_TOP ]]; then
  rm -rf "$NIX_BUILD_TOP"
fi
"#
        ),
    )
    .unwrap();

    let direnv_cmd = || {
        let mut cmd = Command::new("direnv");
        cmd.current_dir(&dir)
            .env("XDG_CACHE_HOME", &cache)
            .env("XDG_CONFIG_HOME", &config_dir)
            .env("XDG_DATA_HOME", &data_dir)
            .env("NIX_RS_BOOTSTRAP_NIX", "/does/not/exist")
            .env_remove("NIX_RS_SHADOW")
            .env_remove("NIX_RS_NATIVE");
        cmd
    };

    success(direnv_cmd().args(["allow", "."]).output().unwrap());

    let out = success(
        direnv_cmd()
            .args([
                "exec",
                ".",
                "bash",
                "-e",
                "-c",
                r#"echo "$FOO|$HOOK_RAN|$IN_NIX_SHELL|$(hello-dev-tool via-direnv)""#,
            ])
            .output()
            .unwrap(),
    );
    assert_eq!(
        out.trim(),
        "bar'baz|stdenv-hook-ok|impure|hello-from-dev-tool:via-direnv"
    );

    // Profile generation symlink should have been created by `--profile`.
    let profile_link = dir.join(".direnv/flake-profile");
    assert!(
        fs::symlink_metadata(&profile_link).is_ok(),
        "expected direnv profile symlink at {}",
        profile_link.display()
    );
}

#[test]
fn develop_command_phases_env_filtering_and_saved_profile() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path().join("dev-proj");
    let cache = temp.path().join("cache");
    fs::create_dir_all(&dir).unwrap();
    create_rich_devshell_flake(&dir);

    let profile = temp.path().join("saved-env-profile");

    // 1. `develop --profile ... -c ...` executes inside devShell and saves profile.
    let out = success(
        nix_rs(&dir, &cache)
            .env("OUTER_KEEP", "kept-val")
            .env("OUTER_DROP", "dropped-val")
            .env("OUTER_UNSET", "unset-val")
            .args([
                "develop",
                "--offline",
                "--system",
                "x86_64-linux",
                "--profile",
                profile.to_str().unwrap(),
                "-i",
                "-k",
                "PATH",
                "-k",
                "OUTER_KEEP",
                "-u",
                "OUTER_UNSET",
                ".",
                "-c",
                "bash",
                "-c",
                r#"echo "$FOO|$HOOK_RAN|${OUTER_KEEP:-}|${OUTER_DROP:-}|${OUTER_UNSET:-}|$(hello-dev-tool dev)""#,
            ])
            .output()
            .unwrap(),
    );
    assert_eq!(
        out.trim(),
        "bar'baz|stdenv-hook-ok|kept-val|||hello-from-dev-tool:dev"
    );

    // 2. Non-zero exit code from `-c` command propagates verbatim without `nix-rs error:`.
    let fail = nix_rs(&dir, &cache)
        .args([
            "develop",
            "--offline",
            "--system",
            "x86_64-linux",
            ".#minimal",
            "-c",
            "bash",
            "-c",
            "exit 42",
        ])
        .output()
        .unwrap();
    assert_eq!(fail.status.code(), Some(42));
    assert!(
        !String::from_utf8_lossy(&fail.stderr).contains("nix-rs error:"),
        "unexpected wrapper error on stderr: {}",
        String::from_utf8_lossy(&fail.stderr)
    );

    // 3. `--build` executes the devShell's `buildPhase`.
    let phase_out = success(
        nix_rs(&dir, &cache)
            .args([
                "develop",
                "--offline",
                "--system",
                "x86_64-linux",
                "--build",
                ".",
            ])
            .output()
            .unwrap(),
    );
    assert_eq!(phase_out.trim(), "custom-build-phase-ok:bar'baz");

    // 4. Saved profile can be loaded directly by `nix-rs develop <profile>` even after flake.nix is gone!
    fs::remove_file(dir.join("flake.nix")).unwrap();
    let from_profile = success(
        nix_rs(&dir, &cache)
            .args([
                "develop",
                profile.to_str().unwrap(),
                "-c",
                "bash",
                "-c",
                r#"echo "$FOO|$HOOK_RAN""#,
            ])
            .output()
            .unwrap(),
    );
    assert_eq!(from_profile.trim(), "bar'baz|stdenv-hook-ok");
}

#[test]
#[cfg(target_os = "linux")]
fn print_dev_env_realizes_unbuilt_local_input_drv_and_supports_file_expr() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path().join("dep-proj");
    let cache = temp.path().join("cache");
    let store_root = temp.path().join("local-store-root");
    fs::create_dir_all(&dir).unwrap();

    // Unique name per PID so the input derivation output is guaranteed not in `/nix/store`.
    let unique = format!("nix-rs-p605-input-{}", std::process::id());
    fs::write(
        dir.join("flake.nix"),
        format!(
            r#"{{
  outputs = {{ self }}:
  let
    helper = derivation {{
      name = "{unique}";
      system = "x86_64-linux";
      builder = "/bin/sh";
      args = [ "-e" "-c" ''printf 'realized-by-native-build\n' > "$out"'' ];
    }};
  in {{
    devShells.x86_64-linux.default = derivation {{
      name = "dep-devshell";
      system = "x86_64-linux";
      builder = "/bin/sh";
      outputs = [ "out" ];
      HELPER_FILE = helper;
      shellHook = "export HELPER_READY=yes";
    }};
  }};
}}
"#
        ),
    )
    .unwrap();

    let out = success(
        nix_rs(&dir, &cache)
            .args([
                "develop",
                "--offline",
                "--system",
                "x86_64-linux",
                "--store",
                &format!("local?root={}", store_root.display()),
                ".",
                "-c",
                "bash",
                "-e",
                "-c",
                r#"echo "$HELPER_READY:$(cat "$HELPER_FILE")""#,
            ])
            .output()
            .unwrap(),
    );
    assert_eq!(out.trim(), "yes:realized-by-native-build");

    // Test `-f shell.nix` with function auto-call + `--argstr` (used by `nix-direnv`'s `use nix`).
    fs::write(
        dir.join("shell.nix"),
        r#"{ greeting ? "default" }:
derivation {
  name = "file-shell";
  system = "x86_64-linux";
  builder = "/bin/sh";
  outputs = [ "out" ];
  GREETING = greeting;
}
"#,
    )
    .unwrap();
    let file_out = success(
        nix_rs(&dir, &cache)
            .args([
                "develop",
                "--offline",
                "--impure",
                "-f",
                "shell.nix",
                "--argstr",
                "greeting",
                "hello-file-shell",
                "-c",
                "bash",
                "-c",
                r#"echo "$GREETING""#,
            ])
            .output()
            .unwrap(),
    );
    assert_eq!(file_out.trim(), "hello-file-shell");

    // Registry installables remain passthrough.
    let reg = nix_rs(&dir, &cache)
        .args(["print-dev-env", "nixpkgs#hello"])
        .output()
        .unwrap();
    assert!(!reg.status.success());
    assert!(String::from_utf8_lossy(&reg.stderr).contains("NIX_RS_BOOTSTRAP_NIX"));
}

#[test]
fn print_dev_env_supports_structured_attrs_and_pass_as_file() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path().join("sa-proj");
    let cache = temp.path().join("cache");
    fs::create_dir_all(&dir).unwrap();

    fs::write(
        dir.join("flake.nix"),
        r#"{
  outputs = { self }: {
    devShells.x86_64-linux = {
      structured = derivation {
        name = "structured-shell";
        system = "x86_64-linux";
        builder = "/bin/bash";
        __structuredAttrs = true;
        outputs = [ "out" ];
        myList = [ "x" "y z" ];
        myMap = { alpha = "1"; beta = "2"; };
        shellHook = "export SA_HOOK=ok";
      };

      passfile = derivation {
        name = "passfile-shell";
        system = "x86_64-linux";
        builder = "/bin/bash";
        outputs = [ "out" ];
        passAsFile = [ "bigPayload" ];
        bigPayload = "payload-contents-123";
        shellHook = "export PF_HOOK=ok";
      };
    };
  };
}
"#,
    )
    .unwrap();

    // 1. __structuredAttrs = true (arrays/assoc available directly when sourcing print-dev-env
    //    and via `$NIX_ATTRS_SH_FILE` in child processes spawned by `develop -c`).
    let sa_script = success(
        nix_rs(&dir, &cache)
            .args([
                "print-dev-env",
                "--offline",
                "--system",
                "x86_64-linux",
                ".#structured",
            ])
            .output()
            .unwrap(),
    );
    let sa_script_path = temp.path().join("sa.sh");
    fs::write(&sa_script_path, &sa_script).unwrap();
    let sa_sourced = success(
        Command::new("bash")
            .args([
                "-e",
                "-c",
                &format!(
                    r#"source '{}'
test -f "$NIX_ATTRS_JSON_FILE"
test -f "$NIX_ATTRS_SH_FILE"
echo "$SA_HOOK|${{myList[1]}}|${{myMap[beta]}}"
rm -rf "$NIX_BUILD_TOP"
"#,
                    sa_script_path.display()
                ),
            ])
            .output()
            .unwrap(),
    );
    assert_eq!(sa_sourced.trim(), "ok|y z|2");

    let sa_out = success(
        nix_rs(&dir, &cache)
            .args([
                "develop",
                "--offline",
                "--system",
                "x86_64-linux",
                ".#structured",
                "-c",
                "bash",
                "-e",
                "-c",
                r#"test -f "$NIX_ATTRS_JSON_FILE"
test -f "$NIX_ATTRS_SH_FILE"
source "$NIX_ATTRS_SH_FILE"
echo "$SA_HOOK|${myList[1]}|${myMap[beta]}""#,
            ])
            .output()
            .unwrap(),
    );
    assert_eq!(sa_out.trim(), "ok|y z|2");

    // 2. passAsFile
    let pf_out = success(
        nix_rs(&dir, &cache)
            .args([
                "print-dev-env",
                "--offline",
                "--system",
                "x86_64-linux",
                "--json",
                ".#passfile",
            ])
            .output()
            .unwrap(),
    );
    let parsed: Value = serde_json::from_str(&pf_out).unwrap();
    assert!(parsed["variables"]["bigPayloadPath"]["value"]
        .as_str()
        .is_some());
    assert_eq!(parsed["variables"]["shellHook"]["value"], "export PF_HOOK=ok");
}

#[test]
fn rejects_phase_injection_before_running_hooks() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    create_rich_devshell_flake(dir);
    let output = nix_rs(dir, dir).args(["develop", "--phase", "$(touch injected)", ".#minimal"]).output().unwrap();
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("invalid --phase"));
    assert!(!dir.join("injected").exists());
}

#[test]
fn control_chars_multiline_hook_and_global_arrays_survive_capture() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    create_rich_devshell_flake(dir);
    let setup = dir.join("stdenv/setup");
    let mut script = fs::read_to_string(&setup).unwrap();
    script.push_str(r#"export CONTROL=$'\001\007\013\033[31mred\037\n\n'
shellHook=$'export LINE_ONE=one\nexport LINE_TWO=two\n\n'
"#);
    fs::write(setup,script).unwrap();
    let capture = |format: &str| success(nix_rs(dir,dir).args(["print-dev-env","--offline","--system","x86_64-linux",format,"."]).output().unwrap());
    let json: Value = serde_json::from_str(&capture("--json")).unwrap();
    assert_eq!(json["variables"]["CONTROL"]["value"], "\x01\x07\x0b\x1b[31mred\x1f\n\n");
    assert_eq!(json["variables"]["shellHook"]["value"], "export LINE_ONE=one\nexport LINE_TWO=two\n\n");
    fs::write(dir.join("env.sh"),capture("--no-pretty")).unwrap();
    let result = Command::new("bash").current_dir(dir).args(["-c", r#"load() { source ./env.sh; }; load; printf '%s' "$LINE_ONE:$LINE_TWO:${MY_LIST[1]}:${MY_ASSOC[k2]}""#]).output().unwrap();
    assert_eq!(success(result),"one:two:beta gamma:v 2");
}

#!/bin/sh
# Run only against a trusted checkout. The stage-2 derivation uses the host
# toolchain and its offline caches, with all outputs in a disposable store.
set -eu
cd "$(dirname "$0")/.."
stage1=$PWD/target/debug/nix-rs
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mkdir "$work/bin"
for tool in forge cargo rustc rustdoc rustup cc gcc clang ar as ld ranlib nm strip \
    sh bash cp chmod mkdir rm ln mv cat dirname basename readlink realpath \
    uname env grep sed awk tr cut head tail sort find xargs git pkg-config; do
    if bin=$(command -v "$tool"); then
        ln -s "$bin" "$work/bin/$tool"
    fi
done
frontend=forge
if ! command -v forge >/dev/null; then frontend=cargo; fi
export frontend
export NIX_RS_NO_BOOTSTRAP=1
export source_root="$PWD" tool_path="$work/bin" stage_target="$work/target"
export CARGO_HOME="${CARGO_HOME:-$HOME/.cargo}" RUSTUP_HOME="${RUSTUP_HOME:-$HOME/.rustup}"
PATH="$tool_path" "$stage1" build --offline --no-substitute --no-sandbox --impure \
    --store "$work/store" --out-link "$work/stage2" --print-build-logs --expr '
  derivation {
    name = "nix-rs-stage2";
    system = builtins.currentSystem;
    builder = "/bin/sh";
    PATH = builtins.getEnv "tool_path";
    HOME = builtins.getEnv "HOME";
    CARGO_HOME = builtins.getEnv "CARGO_HOME";
    RUSTUP_HOME = builtins.getEnv "RUSTUP_HOME";
    CARGO_TARGET_DIR = builtins.getEnv "stage_target";
    NIX_RS_NO_BOOTSTRAP = "1";
    src = builtins.getEnv "source_root";
    frontend = builtins.getEnv "frontend";
    args = [ "-ec" "cd \"$src\"; \"$frontend\" build --offline --locked -p nix-rs-cli; cp \"$CARGO_TARGET_DIR/debug/nix-rs\" \"$out\"" ];
  }'
test "$(PATH=/missing "$work/stage2" eval --expr '6 * 7')" = 42
test "$(PATH=/missing "$stage1" --version)" = "$(PATH=/missing "$work/stage2" --version)"
PATH=/missing "$work/stage2" internal status --json

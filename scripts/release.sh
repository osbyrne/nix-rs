#!/usr/bin/env bash
set -euo pipefail

usage() {
  cat <<'EOF'
Usage: scripts/release.sh <version> [--commit] [--tag]

Bumps [workspace.package].version in Cargo.toml, regenerates Cargo.lock
offline, and verifies `cargo check --workspace --locked` before committing
or tagging a release.

Arguments:
  <version>   Semver version (e.g. 0.1.3 or v0.1.3)
  --commit    Stage Cargo.toml and Cargo.lock and create a release commit
  --tag       Create an annotated git tag v<version> (implies --commit)
EOF
}

if [ $# -lt 1 ]; then
  usage >&2
  exit 2
fi

RAW_VERSION=""
DO_COMMIT=0
DO_TAG=0

for arg in "$@"; do
  case "$arg" in
    -h|--help)
      usage
      exit 0
      ;;
    --commit)
      DO_COMMIT=1
      ;;
    --tag)
      DO_COMMIT=1
      DO_TAG=1
      ;;
    -*)
      echo "Unknown option: $arg" >&2
      usage >&2
      exit 2
      ;;
    *)
      if [ -n "$RAW_VERSION" ]; then
        echo "Unexpected extra argument: $arg" >&2
        usage >&2
        exit 2
      fi
      RAW_VERSION="$arg"
      ;;
  esac
done

VERSION="${RAW_VERSION#v}"
if ! [[ "$VERSION" =~ ^[0-9]+\.[0-9]+\.[0-9]+([+-][0-9A-Za-z.-]+)?$ ]]; then
  echo "Invalid semver version: $RAW_VERSION" >&2
  exit 2
fi

REPO_ROOT="$(git rev-parse --show-toplevel)"
cd "$REPO_ROOT"

if [ "$DO_COMMIT" -eq 1 ] && [ -n "$(git status --porcelain -- Cargo.toml Cargo.lock)" ]; then
  echo "Cargo.toml or Cargo.lock has uncommitted changes; commit or stash them first." >&2
  exit 1
fi

python3 - "$VERSION" <<'PY'
import pathlib, re, sys

version = sys.argv[1]
path = pathlib.Path("Cargo.toml")
text = path.read_text(encoding="utf-8")

section_re = re.compile(r"(?ms)(^\[workspace\.package\]\n.*?)(^version\s*=\s*\")([^\"]+)(\")")
new_text, count = section_re.subn(rf"\g<1>\g<2>{version}\g<4>", text, count=1)
if count != 1:
    sys.exit("Failed to locate [workspace.package].version in Cargo.toml")

path.write_text(new_text, encoding="utf-8")
PY

# Sync workspace crate versions in Cargo.lock without touching external dependencies.
cargo metadata --format-version=1 --offline >/dev/null

# Verify the lockfile is now strictly valid under --locked (matching release.yml).
cargo metadata --locked --format-version=1 >/dev/null
cargo check --workspace --locked

if [ "$DO_COMMIT" -eq 1 ]; then
  git add Cargo.toml Cargo.lock
  git commit -m "chore(release): v${VERSION}"
fi

if [ "$DO_TAG" -eq 1 ]; then
  git tag -a "v${VERSION}" -m "nix-rs v${VERSION}"
  echo "Created commit and tag v${VERSION}. Run 'git push origin main v${VERSION}' to publish."
else
  echo "Updated Cargo.toml and Cargo.lock to v${VERSION} and verified --locked."
fi

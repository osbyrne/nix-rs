#!/usr/bin/env python3
"""Run the CLI integration tests in a temporary Linux root with no upstream Nix."""

import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile


def binaries():
    build = subprocess.run(
        [shutil.which("forge") or "cargo", "test", "-p", "nix-rs-cli",
         "--test", "standalone", "--test", "daemon", "--no-run", "--message-format=json"],
        stdout=subprocess.PIPE, text=True, check=True,
    )
    artifacts = {}
    for message in map(json.loads, build.stdout.splitlines()):
        if message.get("executable"):
            artifacts[message["target"]["name"]] = message["executable"]
    return [artifacts[name] for name in ("nix-rs", "standalone", "daemon")]


def install(root, path):
    dest = root / path.lstrip("/")
    dest.parent.mkdir(parents=True, exist_ok=True)
    if not dest.exists():
        shutil.copy(path, dest)


def main():
    os.chdir(Path(__file__).resolve().parents[1])
    cli, *tests = binaries()
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        for binary in [cli, *tests, "/bin/sh"]:
            install(root, binary)
            deps = subprocess.check_output(["ldd", binary], text=True)
            for lib in re.findall(r"(?:^|\s)(/\S+)", deps):
                install(root, lib)
        (root / "tmp").mkdir()
        (root / "dev").mkdir()
        (root / "dev/null").touch()
        for test in tests:
            subprocess.run(
                ["unshare", "--map-root-user", "--mount", "--propagation", "private",
                 "/bin/sh", "-ec", 'mount --bind /dev/null "$1/dev/null"; exec chroot "$1" "$2"',
                 "verify", tmp, test], check=True,
            )


if __name__ == "__main__":
    main()

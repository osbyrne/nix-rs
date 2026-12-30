#!/usr/bin/env python3
"""Sync local workspace crate version strings in Cargo.lock from Cargo.toml.

This performs a purely local, zero-network edit touching ONLY `version = "..."`
fields of local workspace `[[package]]` entries (entries with no `source =` key)
in Cargo.lock. External dependencies, versions, checksums, and dependency edges
are never modified, so subsequent `cargo ... --locked` commands still fail
loudly on any real dependency drift.
"""

from __future__ import annotations

import os
import pathlib
import re
import sys

try:
    import tomllib  # type: ignore[import-not-found]
except ModuleNotFoundError:  # pragma: no cover - Python < 3.11 fallback
    tomllib = None  # type: ignore[assignment]


def load_workspace_versions(root: pathlib.Path) -> dict[str, str]:
    root_text = (root / "Cargo.toml").read_text(encoding="utf-8")
    if tomllib is not None:
        root_toml = tomllib.loads(root_text)
        ws = root_toml.get("workspace", {})
        ws_version = ws.get("package", {}).get("version")
        members = ws.get("members", [])
    else:
        m_ver = re.search(
            r'(?ms)^\[workspace\.package\]\s.*?^version\s*=\s*"([^"]+)"',
            root_text,
        )
        ws_version = m_ver.group(1) if m_ver else None
        m_mem = re.search(r"(?ms)^\[workspace\]\s.*?^members\s*=\s*\[(.*?)\]", root_text)
        members = re.findall(r'"([^"]+)"', m_mem.group(1)) if m_mem else []

    expected: dict[str, str] = {}
    for member in members:
        manifest_path = root / member / "Cargo.toml"
        text = manifest_path.read_text(encoding="utf-8")
        if tomllib is not None:
            data = tomllib.loads(text)
            pkg = data.get("package", {})
            name = pkg.get("name")
            ver = pkg.get("version")
            if isinstance(ver, dict) and ver.get("workspace") is True:
                ver = ws_version
        else:
            m_name = re.search(r'(?ms)^\[package\]\s.*?^name\s*=\s*"([^"]+)"', text)
            name = m_name.group(1) if m_name else None
            if re.search(r"(?m)^version\.workspace\s*=\s*true\b", text):
                ver = ws_version
            else:
                m_v = re.search(r'(?ms)^\[package\]\s.*?^version\s*=\s*"([^"]+)"', text)
                ver = m_v.group(1) if m_v else None

        if not name or not isinstance(ver, str):
            sys.exit(f"Failed to determine package name/version for {manifest_path}")
        expected[name] = ver

    return expected


def sync_cargo_lock(lock_path: pathlib.Path, expected: dict[str, str]) -> list[tuple[str, str, str]]:
    original = lock_path.read_text(encoding="utf-8")
    has_trailing_newline = original.endswith("\n")
    lines = original.splitlines()

    # Partition into header + `[[package]]` blocks while preserving exact lines.
    blocks: list[list[str]] = []
    cur: list[str] = []
    for line in lines:
        if line == "[[package]]":
            if cur:
                blocks.append(cur)
            cur = [line]
        else:
            cur.append(line)
    if cur:
        blocks.append(cur)

    changes: list[tuple[str, str, str]] = []
    changed_map: dict[str, tuple[str, str]] = {}

    for block in blocks:
        if not block or block[0] != "[[package]]":
            continue
        if any(line.startswith("source = ") for line in block):
            continue
        name = None
        ver_idx = None
        old_ver = None
        for idx, line in enumerate(block):
            if line.startswith('name = "') and line.endswith('"'):
                name = line[len('name = "') : -1]
            elif line.startswith('version = "') and line.endswith('"'):
                ver_idx = idx
                old_ver = line[len('version = "') : -1]
        if name in expected and ver_idx is not None and old_ver is not None:
            new_ver = expected[name]
            if old_ver != new_ver:
                block[ver_idx] = f'version = "{new_ver}"'
                changes.append((name, old_ver, new_ver))
                changed_map[name] = (old_ver, new_ver)

    if changed_map:
        for block in blocks:
            if not block or block[0] != "[[package]]":
                continue
            in_deps = False
            for idx, line in enumerate(block):
                if line == "dependencies = [":
                    in_deps = True
                    continue
                if in_deps:
                    if line == "]":
                        in_deps = False
                        continue
                    for name, (old_ver, new_ver) in changed_map.items():
                        old_entry = f' "{name} {old_ver}",'
                        new_entry = f' "{name} {new_ver}",'
                        if line == old_entry:
                            block[idx] = new_entry
                        elif line == f' "{name} {old_ver}"':
                            block[idx] = f' "{name} {new_ver}"'

    updated = "\n".join(line for block in blocks for line in block)
    if has_trailing_newline:
        updated += "\n"

    if updated != original:
        lock_path.write_text(updated, encoding="utf-8")

    return changes


def main() -> int:
    root = pathlib.Path.cwd()
    expected = load_workspace_versions(root)
    changes = sync_cargo_lock(root / "Cargo.lock", expected)
    if changes:
        summary = ", ".join(f"{name}: {old}->{new}" for name, old, new in changes)
        prefix = "::warning::" if os.environ.get("GITHUB_ACTIONS") == "true" else ""
        print(
            f"{prefix}Synced workspace versions in Cargo.lock ({summary}); "
            "commit Cargo.lock alongside Cargo.toml in release commits."
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

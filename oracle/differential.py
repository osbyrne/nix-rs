#!/usr/bin/env python3
"""Immutable differential oracle comparing nix-rs against upstream bootstrap nix.

DO NOT MODIFY without explicit human review. The orchestrator merge gate blocks
autonomous edits to oracle/**.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Sequence


@dataclass
class CaseResult:
    name: str
    passed: bool
    reason: str
    nix_rc: int
    nix_rs_rc: int


def find_bootstrap_nix(explicit: str | None) -> str:
    if explicit:
        return explicit
    for candidate in [
        os.environ.get("NIX_RS_BOOTSTRAP_NIX"),
        shutil.which("nix"),
        "/run/current-system/sw/bin/nix",
        "/nix/var/nix/profiles/default/bin/nix",
    ]:
        if candidate and Path(candidate).is_file():
            return candidate
    raise RuntimeError("Could not locate upstream bootstrap nix binary")


def run_cmd(binary: str, args: Sequence[str], env: dict[str, str], timeout: int = 60) -> subprocess.CompletedProcess[bytes]:
    return subprocess.run(
        [binary, *args],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=env,
        timeout=timeout,
        check=False,
    )


def create_fixture_tree(root: Path) -> Path:
    tree = root / "fixture-tree"
    (tree / "alpha" / "nested").mkdir(parents=True)
    (tree / "beta").mkdir(parents=True)

    (tree / "README.txt").write_bytes(b"nix-rs differential oracle fixture\nline 2\n")
    (tree / "alpha" / "data.bin").write_bytes(bytes(range(256)) * 4)

    script = tree / "alpha" / "nested" / "run.sh"
    script.write_bytes(b"#!/bin/sh\necho hello\n")
    script.chmod(script.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)

    os.symlink("../README.txt", tree / "beta" / "link-to-readme")
    return tree


def compare_case(
    name: str,
    args: Sequence[str],
    bootstrap_nix: str,
    nix_rs: str,
    env: dict[str, str],
    compare_sha256_only: bool = False,
) -> CaseResult:
    ref = run_cmd(bootstrap_nix, args, env)
    got = run_cmd(nix_rs, args, env)

    if ref.returncode != got.returncode:
        return CaseResult(
            name=name,
            passed=False,
            reason=f"exit code mismatch: nix={ref.returncode} nix-rs={got.returncode} | stderr={got.stderr.decode(errors='replace')[:300]}",
            nix_rc=ref.returncode,
            nix_rs_rc=got.returncode,
        )

    if compare_sha256_only:
        ref_h = hashlib.sha256(ref.stdout).hexdigest()
        got_h = hashlib.sha256(got.stdout).hexdigest()
        if ref_h != got_h:
            return CaseResult(
                name=name,
                passed=False,
                reason=f"stdout sha256 mismatch: nix={ref_h} nix-rs={got_h}",
                nix_rc=ref.returncode,
                nix_rs_rc=got.returncode,
            )
    else:
        if ref.stdout != got.stdout:
            return CaseResult(
                name=name,
                passed=False,
                reason=(
                    f"stdout mismatch:\n"
                    f"  nix:    {ref.stdout[:200]!r}\n"
                    f"  nix-rs: {got.stdout[:200]!r}"
                ),
                nix_rc=ref.returncode,
                nix_rs_rc=got.returncode,
            )

    return CaseResult(
        name=name,
        passed=True,
        reason="ok",
        nix_rc=ref.returncode,
        nix_rs_rc=got.returncode,
    )


def main() -> int:
    parser = argparse.ArgumentParser(description="Differential oracle for nix-rs vs upstream nix")
    parser.add_argument("--nix-rs", required=True, help="Path to nix-rs binary")
    parser.add_argument("--bootstrap-nix", default=None, help="Path to upstream nix binary")
    parser.add_argument("--json-out", default=None, help="Optional JSON report path")
    args = parser.parse_args()

    nix_rs = str(Path(args.nix_rs).resolve())
    if not Path(nix_rs).is_file():
        print(f"error: nix-rs binary not found: {nix_rs}", file=sys.stderr)
        return 2

    bootstrap_nix = find_bootstrap_nix(args.bootstrap_nix)
    env = dict(os.environ)
    env["NIX_RS_BOOTSTRAP_NIX"] = bootstrap_nix
    env.pop("NIX_RS_TELEMETRY", None)

    exp = ["--extra-experimental-features", "nix-command flakes"]

    results: list[CaseResult] = []
    with tempfile.TemporaryDirectory(prefix="nix-rs-oracle-") as td:
        td_path = Path(td).resolve()
        fixture_tree = create_fixture_tree(td_path)
        fixture_file = fixture_tree / "README.txt"

        cases: list[tuple[str, list[str], bool]] = [
            ("hash_file_sha256_sri", [*exp, "hash", "file", "--type", "sha256", "--sri", str(fixture_file)], False),
            ("hash_file_sha512_sri", [*exp, "hash", "file", "--type", "sha512", "--sri", str(fixture_file)], False),
            ("hash_path_tree_sri", [*exp, "hash", "path", "--type", "sha256", "--sri", str(fixture_tree)], False),
            ("hash_path_tree_base32", [*exp, "hash", "path", "--type", "sha256", "--base32", str(fixture_tree)], False),
            ("nar_pack_path_stream", [*exp, "nar", "pack", str(fixture_tree)], True),
            ("eval_arithmetic", [*exp, "eval", "--json", "--expr", "1 + 2 * 3 + (10 - 4)"], False),
            ("eval_attrset_merge", [*exp, "eval", "--json", "--expr", "{ a = 1; b = 2; } // { b = 20; c = [ 1 2 3 ]; }"], False),
            ("eval_let_rec_fold", [*exp, "eval", "--json", "--expr", "let f = n: if n == 0 then 1 else n * f (n - 1); in f 10"], False),
            ("eval_builtins_list", [*exp, "eval", "--json", "--expr", "builtins.map (x: x * x) (builtins.genList (i: i + 1) 12)"], False),
            ("eval_string_interp", [*exp, "eval", "--json", "--expr", "let x = \"nix-rs\"; in \"hello ${x} ${toString (6 * 7)}\""], False),
            (
                "eval_derivation_drv_path",
                [
                    *exp,
                    "eval",
                    "--raw",
                    "--expr",
                    '(derivation { name = "oracle-pure-drv"; system = "x86_64-linux"; builder = "/bin/sh"; args = [ "-c" "echo ok > $out" ]; }).drvPath',
                ],
                False,
            ),
            (
                "eval_derivation_out_path",
                [
                    *exp,
                    "eval",
                    "--raw",
                    "--expr",
                    '(derivation { name = "oracle-pure-drv"; system = "x86_64-linux"; builder = "/bin/sh"; args = [ "-c" "echo ok > $out" ]; }).outPath',
                ],
                False,
            ),
        ]

        for name, cmd_args, sha_only in cases:
            results.append(compare_case(name, cmd_args, bootstrap_nix, nix_rs, env, compare_sha256_only=sha_only))

    passed = sum(1 for r in results if r.passed)
    total = len(results)
    compat_pct = round((passed / total) * 100.0, 2) if total else 0.0

    report = {
        "bootstrap_nix": bootstrap_nix,
        "nix_rs": nix_rs,
        "passed": passed,
        "failed": total - passed,
        "total": total,
        "compat_pct": compat_pct,
        "cases": [r.__dict__ for r in results],
    }

    if args.json_out:
        Path(args.json_out).write_text(json.dumps(report, indent=2) + "\n")

    for r in results:
        tag = "PASS" if r.passed else "FAIL"
        print(f"[{tag}] {r.name}: {r.reason}")
    print(f"Summary: {passed}/{total} passed ({compat_pct}%)")

    return 0 if passed == total else 1


if __name__ == "__main__":
    raise SystemExit(main())

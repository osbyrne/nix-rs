#!/usr/bin/env python3
"""Reproducible benchmark harness for nix-rs vs upstream bootstrap nix.

Measures median wall time, user+sys CPU time, and peak RSS on pinned offline
fixtures so progress across versions is strictly comparable on `air`.

DO NOT MODIFY without explicit human review.
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import platform
import re
import shutil
import statistics
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any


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


def build_synthetic_tree(root: Path, file_count: int = 200) -> Path:
    tree = root / "bench-tree"
    tree.mkdir(parents=True, exist_ok=True)
    for i in range(file_count):
        sub = tree / f"dir_{i % 10}"
        sub.mkdir(exist_ok=True)
        payload = f"nix-rs benchmark file {i}\n".encode() * (64 + (i % 32))
        (sub / f"file_{i:04d}.dat").write_bytes(payload)
    return tree


def measure_once(binary: str, args: list[str], env: dict[str, str]) -> dict[str, float]:
    """Run command once and collect wall_ms, cpu_ms, peak_rss_kb."""
    sys_name = platform.system()
    time_bin = "/usr/bin/time" if Path("/usr/bin/time").is_file() else None

    t0 = time.perf_counter()
    if time_bin and sys_name == "Linux":
        proc = subprocess.run(
            [time_bin, "-v", binary, *args],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            env=env,
            check=False,
        )
        wall_ms = (time.perf_counter() - t0) * 1000.0
        err = proc.stderr.decode(errors="replace")
        if proc.returncode != 0:
            raise RuntimeError(f"benchmark failed ({binary} {args}): rc={proc.returncode} {err[:300]}")
        user_s = _extract_float(err, r"User time \(seconds\):\s*([0-9.]+)")
        sys_s = _extract_float(err, r"System time \(seconds\):\s*([0-9.]+)")
        rss_kb = _extract_float(err, r"Maximum resident set size \(kbytes\):\s*([0-9.]+)")
        return {"wall_ms": wall_ms, "cpu_ms": (user_s + sys_s) * 1000.0, "peak_rss_kb": rss_kb}

    if time_bin and sys_name == "Darwin":
        proc = subprocess.run(
            [time_bin, "-l", binary, *args],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            env=env,
            check=False,
        )
        wall_ms = (time.perf_counter() - t0) * 1000.0
        err = proc.stderr.decode(errors="replace")
        if proc.returncode != 0:
            raise RuntimeError(f"benchmark failed ({binary} {args}): rc={proc.returncode} {err[:300]}")
        user_s = _extract_float(err, r"([0-9.]+)\s+user")
        sys_s = _extract_float(err, r"([0-9.]+)\s+sys")
        rss_bytes = _extract_float(err, r"([0-9]+)\s+maximum resident set size")
        return {"wall_ms": wall_ms, "cpu_ms": (user_s + sys_s) * 1000.0, "peak_rss_kb": rss_bytes / 1024.0}

    proc = subprocess.run([binary, *args], stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, env=env, check=False)
    wall_ms = (time.perf_counter() - t0) * 1000.0
    if proc.returncode != 0:
        raise RuntimeError(f"benchmark failed ({binary} {args}): rc={proc.returncode}")
    return {"wall_ms": wall_ms, "cpu_ms": 0.0, "peak_rss_kb": 0.0}


def _extract_float(text: str, pattern: str) -> float:
    m = re.search(pattern, text)
    return float(m.group(1)) if m else 0.0


def run_benchmark_pair(
    name: str,
    args: list[str],
    bootstrap_nix: str,
    nix_rs: str,
    env: dict[str, str],
    runs: int,
) -> dict[str, Any]:
    # Warmup run for each
    measure_once(bootstrap_nix, args, env)
    measure_once(nix_rs, args, env)

    ref_samples = [measure_once(bootstrap_nix, args, env) for _ in range(runs)]
    got_samples = [measure_once(nix_rs, args, env) for _ in range(runs)]

    def agg(samples: list[dict[str, float]]) -> dict[str, float]:
        return {
            "wall_ms_median": round(statistics.median(s["wall_ms"] for s in samples), 2),
            "cpu_ms_median": round(statistics.median(s["cpu_ms"] for s in samples), 2),
            "peak_rss_kb_median": round(statistics.median(s["peak_rss_kb"] for s in samples), 1),
        }

    ref_agg = agg(ref_samples)
    got_agg = agg(got_samples)
    speedup = round(ref_agg["wall_ms_median"] / max(got_agg["wall_ms_median"], 0.01), 3)
    rss_ratio = (
        round(got_agg["peak_rss_kb_median"] / ref_agg["peak_rss_kb_median"], 3)
        if ref_agg["peak_rss_kb_median"] > 0
        else 1.0
    )

    return {
        "name": name,
        "runs": runs,
        "upstream_nix": ref_agg,
        "nix_rs": got_agg,
        "speedup_vs_upstream": speedup,
        "rss_ratio_vs_upstream": rss_ratio,
    }


def git_short_sha(repo_root: Path) -> str:
    proc = subprocess.run(
        ["git", "-C", str(repo_root), "rev-parse", "--short", "HEAD"],
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        text=True,
        check=False,
    )
    return proc.stdout.strip() or "uncommitted"


def update_history_markdown(results_dir: Path, history_path: Path) -> None:
    files = sorted(results_dir.glob("*.json"))
    lines = [
        "# Benchmark History",
        "",
        "Reproducible benchmark results comparing `nix-rs` against pinned upstream `nix`.",
        "Values show `nix-rs` median wall time, speedup factor (`>1.0x` means faster than upstream), and peak RSS ratio (`<1.0x` means less RAM than upstream).",
        "",
        "| Timestamp (UTC) | Label | Host | Commit | hash_tree (speedup / RSS) | nar_dump (speedup / RSS) | eval_heavy (speedup / RSS) | eval_drvs (speedup / RSS) |",
        "| --- | --- | --- | --- | --- | --- | --- | --- |",
    ]
    for f in files:
        data = json.loads(f.read_text())
        by_name = {b["name"]: b for b in data.get("benchmarks", [])}

        def fmt(key: str) -> str:
            b = by_name.get(key)
            if not b:
                return "-"
            ms = b["nix_rs"]["wall_ms_median"]
            sp = b["speedup_vs_upstream"]
            rr = b["rss_ratio_vs_upstream"]
            return f"{ms}ms ({sp}x / {rr}x)"

        lines.append(
            f"| {data['timestamp_utc']} | `{data['label']}` | `{data['host']}` | `{data['git_sha']}` "
            f"| {fmt('hash_fixture_tree')} | {fmt('nar_dump_tree')} | {fmt('eval_heavy_attrset')} | {fmt('eval_pure_derivations')} |"
        )
    history_path.write_text("\n".join(lines) + "\n")


def main() -> int:
    parser = argparse.ArgumentParser(description="Run reproducible benchmarks for nix-rs")
    parser.add_argument("--nix-rs", required=True, help="Path to nix-rs binary")
    parser.add_argument("--bootstrap-nix", default=None, help="Path to upstream nix binary")
    parser.add_argument("--label", default="dev", help="Version or milestone label (e.g., v0.0.1)")
    parser.add_argument("--runs", type=int, default=5, help="Measured iterations per benchmark")
    parser.add_argument("--write-history", action="store_true", help="Write result JSON and update bench/HISTORY.md")
    args = parser.parse_args()

    repo_root = Path(__file__).resolve().parent.parent
    nix_rs = str(Path(args.nix_rs).resolve())
    bootstrap_nix = find_bootstrap_nix(args.bootstrap_nix)
    env = dict(os.environ)
    env["NIX_RS_BOOTSTRAP_NIX"] = bootstrap_nix
    env.pop("NIX_RS_TELEMETRY", None)

    exp = ["--extra-experimental-features", "nix-command flakes"]
    heavy_eval_expr = (
        "let n = 1500; "
        "xs = builtins.genList (i: { name = \"k${toString i}\"; value = i * i; }) n; "
        "attrs = builtins.listToAttrs xs; "
        "in builtins.length (builtins.attrNames attrs)"
    )
    drv_eval_expr = (
        "builtins.length (builtins.genList (i: "
        "(derivation { name = \"bench-drv-${toString i}\"; system = \"x86_64-linux\"; "
        "builder = \"/bin/sh\"; args = [ \"-c\" \"echo ${toString i} > $out\" ]; }).drvPath) 40)"
    )

    with tempfile.TemporaryDirectory(prefix="nix-rs-bench-") as td:
        tree = build_synthetic_tree(Path(td).resolve(), file_count=200)
        suites = [
            ("hash_fixture_tree", [*exp, "hash", "path", "--type", "sha256", "--sri", str(tree)]),
            ("nar_dump_tree", [*exp, "nar", "pack", str(tree)]),
            ("eval_heavy_attrset", [*exp, "eval", "--json", "--expr", heavy_eval_expr]),
            ("eval_pure_derivations", [*exp, "eval", "--json", "--expr", drv_eval_expr]),
        ]
        benchmarks = [
            run_benchmark_pair(name, cmd_args, bootstrap_nix, nix_rs, env, args.runs)
            for name, cmd_args in suites
        ]

    payload = {
        "timestamp_utc": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "label": args.label,
        "git_sha": git_short_sha(repo_root),
        "host": platform.node(),
        "platform": f"{platform.system()}-{platform.machine()}",
        "bootstrap_nix": bootstrap_nix,
        "benchmarks": benchmarks,
    }

    print(json.dumps(payload, indent=2))

    if args.write_history:
        results_dir = repo_root / "bench" / "results"
        results_dir.mkdir(parents=True, exist_ok=True)
        ts_slug = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        safe_label = re.sub(r"[^a-zA-Z0-9._-]+", "-", args.label)
        out_file = results_dir / f"{ts_slug}-{safe_label}-{payload['git_sha']}.json"
        out_file.write_text(json.dumps(payload, indent=2) + "\n")
        update_history_markdown(results_dir, repo_root / "bench" / "HISTORY.md")
        print(f"Wrote {out_file} and updated bench/HISTORY.md", file=sys.stderr)

    return 0


if __name__ == "__main__":
    raise SystemExit(main())

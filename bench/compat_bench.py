#!/usr/bin/env python3
"""Compare native nix-rs evaluation with upstream Nix on a pinned workload."""

from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import platform
import re
import shutil
import signal
import statistics
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import NamedTuple

ROOT = Path(__file__).resolve().parents[1]
MATRIX = ROOT / "docs/COMPAT_MATRIX.md"
RELEASE = "nixos-27.05pre1152056.08188e722768"
URL = f"https://releases.nixos.org/nixos/unstable/{RELEASE}/nixexprs.tar.xz"
NAR_HASH = "sha256-ImXzMF0uU8QIoXfKlrcpfTsa22ICVBPxGHyh2TgRhAQ="
FEATURES = ["--extra-experimental-features", "nix-command flakes"]
EVAL = [*FEATURES, "--offline", "--option", "eval-cache", "false", "eval", "--json"]
DRV = re.compile(r"/nix/store/[0-9abcdfghijklmnpqrsvwxyz]{32}-[A-Za-z0-9+._?=-]+\.drv")


class Case(NamedTuple):
    name: str
    kind: str
    args: list[str]


def cases() -> list[Case]:
    def expr(name, source, kind="json"):
        return Case(name, kind, ["--impure", "--expr", source])

    def flake(name, target, kind="json"):
        return Case(name, kind, ["--no-update-lock-file", "path:./bench/compat" + target])

    packages = ("hello", "jq", "ripgrep", "direnv")
    pkgs = """
      let pkgs = import <nixpkgs> {
        system = "x86_64-linux"; config = {}; overlays = [];
      }; in
    """
    return [
        expr("expr/manifest", """
          let manifest = builtins.fromTOML ''
                [package]
                name = "example"
                version = "1.3.2"
                [features]
                default = ["cli", "tls"]
                cli = ["args"]
                tls = ["rustls"]
              '';
          in {
            inherit (manifest.package) name version;
            dependencies = builtins.concatMap
              (f: manifest.features.${f}) manifest.features.default;
          }
        """),
        expr("expr/wrapper", """
          (derivation {
            name = "wrapped-cli";
            system = "x86_64-linux";
            builder = "/bin/sh";
            args = [ "-c" ''echo "$config" > "$out"'' ];
            config = builtins.toJSON { logLevel = "info"; retries = 3; };
          }).drvPath
        """, "drv"),
        expr("lib/services", """
          let lib = import <nixpkgs/lib>;
              defaults = { service = { enable = true; port = 8080; }; };
              hosts = lib.genAttrs [ "api" "worker" "db" ]
                (name: lib.recursiveUpdate defaults {
                  service.enable = name != "db";
                  service.command = lib.escapeShellArgs [ name "--log" "app log" ];
                });
          in lib.filterAttrs (_: h: h.service.enable) hosts
        """),
        expr("lib/build-matrix", """
          let lib = import <nixpkgs/lib>;
          in lib.cartesianProduct {
            system = [ "aarch64-linux" "x86_64-linux" "aarch64-darwin" ];
            version = lib.naturalSort [ "3.13" "3.9" "3.11" "3.10" ];
            debug = [ true false ];
          }
        """),
        expr("nixpkgs/versions", pkgs + "map (p: { inherit (p) pname version; }) [ "
             + " ".join(f"pkgs.{pkg}" for pkg in packages) + " ]"),
        *[expr(f"nixpkgs/{pkg}", pkgs + f"pkgs.{pkg}.drvPath", "drv") for pkg in packages],
        flake("flake/manifest", "/tools#packages.x86_64-linux.default.drvPath", "drv"),
        flake("flake/ci", "#lib.ci"),
        flake("flake/shell", "#devShells.x86_64-linux.default.drvPath", "drv"),
    ]


def canonical(raw: bytes, kind: str) -> str:
    """Ignore JSON layout and key order, preserving types and array order."""
    value = json.loads(raw.decode("utf-8"))
    if kind == "drv" and (not isinstance(value, str) or not DRV.fullmatch(value)):
        raise ValueError("expected a full .drv store path")
    # Comparing serialized values avoids Python treating true and 1 as equal.
    return json.dumps(value, sort_keys=True, allow_nan=False)


def timeout(signum, frame):
    raise TimeoutError("evaluation exceeded 60 seconds")


def measure(binary: str, case: Case, env: dict, rss_file=None) -> tuple[str, dict]:
    # File-backed capture avoids blocking on full pipes before wait4. Reap
    # exactly this child so peak RSS is independent of previous samples.
    cmd = [binary, *EVAL, *case.args]
    if rss_file:
        cmd = ["time", "-o", rss_file.name, "-f", "%M", *cmd]
    with tempfile.TemporaryFile() as out, tempfile.TemporaryFile() as err:
        start = time.perf_counter()
        with subprocess.Popen(cmd, cwd=ROOT, env=env, start_new_session=True,
                              stdout=out, stderr=err) as proc:
            signal.alarm(60)
            try:
                _, status, usage = os.wait4(proc.pid, 0)
                proc.returncode = os.waitstatus_to_exitcode(status)
            except BaseException:
                os.killpg(proc.pid, signal.SIGKILL)
                raise
            finally:
                signal.alarm(0)
            wall = time.perf_counter() - start
        if proc.returncode:
            err.seek(0)
            raise ValueError(f"exit {proc.returncode}: {err.read(600).decode(errors='replace').strip()}")
        out.seek(0)
        return canonical(out.read(), case.kind), {
            "wall_ms": wall * 1000,
            "cpu_ms": (usage.ru_utime + usage.ru_stime) * 1000,
            "peak_rss_kb": usage.ru_maxrss / (1024 if sys.platform == "darwin" else 1),
        }


def benchmark(binary: str, case: Case, env: dict, runs: int) -> tuple[str, dict]:
    expected, _ = measure(binary, case, env)  # untimed warm-up
    samples = []
    for _ in range(runs):
        value, sample = measure(binary, case, env)
        if value != expected:
            raise ValueError("output changed between runs")
        # On Linux wait4 can include the Python parent's RSS at fork, dwarfing
        # small evals. GNU time forks from a tiny process. Measure separately
        # so the extra launch is excluded from wall time and CPU.
        if sys.platform.startswith("linux"):
            with tempfile.NamedTemporaryFile() as rss:
                value, _ = measure(binary, case, env, rss)
                if value != expected:
                    raise ValueError("output changed during RSS measurement")
                sample["peak_rss_kb"] = int(rss.read())
        samples.append(sample)
    return expected, {
        f"{key}_median": round(statistics.median(s[key] for s in samples), 3)
        for key in samples[0]
    }


def compare(case: Case, upstream: str, native: str, env: dict, runs: int) -> dict:
    try:
        expected, ref = benchmark(upstream, case, env, runs)
        ref["result"] = json.loads(expected)
    except (ValueError, TimeoutError) as error:
        raise RuntimeError(f"invalid upstream baseline for {case.name}: {error}") from error
    try:
        actual, got = benchmark(native, case, env, runs)
        got["result"] = json.loads(actual)
        match = actual == expected
    except (ValueError, TimeoutError) as error:
        got = {"error": str(error)}
        match = False
    return {
        "name": case.name, "kind": case.kind, "match": match,
        "upstream_nix": ref, "nix_rs": got,
        "speedup_vs_upstream": round(ref["wall_ms_median"] / got["wall_ms_median"], 3)
        if match and got["wall_ms_median"] else None,
        "rss_ratio_vs_upstream": round(got["peak_rss_kb_median"] / ref["peak_rss_kb_median"], 3)
        if match and ref["peak_rss_kb_median"] else None,
    }


def score(rows: list[dict]) -> dict:
    matched = sum(row["match"] for row in rows)
    return {"matched": matched, "total": len(rows), "compat_pct": round(100 * matched / len(rows), 2)}


def run(args: argparse.Namespace) -> dict:
    env = {k: v for k, v in os.environ.items() if not k.startswith("NIX_RS_")}
    native = str(Path(args.nix_rs).resolve(strict=True))
    upstream = args.bootstrap_nix
    if "/" in upstream:
        upstream = os.path.abspath(upstream)
    # A missing bootstrap makes any accidental passthrough fail closed.
    env.update(NIX_RS_NATIVE="eval", NIX_RS_BOOTSTRAP_NIX="/dev/null/disabled", LC_ALL="C")

    def query(*cmd):
        return subprocess.check_output(cmd, env=env, cwd=ROOT, text=True).strip()

    if sys.platform.startswith("linux") and (
        not shutil.which("time") or "GNU Time" not in query("time", "--version")
    ):
        raise RuntimeError("Linux RSS measurement requires GNU time on PATH")
    version = query(native, "internal", "version")
    upstream_version = query(upstream, "--version")
    source = query(upstream, *FEATURES, "eval", "--raw", "--expr",
                   f'builtins.fetchTarball {{ url = "{URL}"; sha256 = "{NAR_HASH}"; }}')
    env["NIX_PATH"] = f"nixpkgs={source}"
    rows = [compare(case, upstream, native, env, args.runs) for case in cases()]
    return {
        "suite_version": 1,
        "timestamp_utc": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
        "git_sha": query("git", "rev-parse", "HEAD"),
        "platform": f"{platform.system()}-{platform.machine()}",
        "nix_rs_version": version, "upstream_version": upstream_version,
        "nixpkgs": {"release": RELEASE, "url": URL, "nar_hash": NAR_HASH},
        "runs": args.runs,
        **score(rows),
        "by_kind": {kind: score([r for r in rows if r["kind"] == kind]) for kind in ("drv", "json")},
        "nixpkgs_drv": score([r for r in rows if r["kind"] == "drv"
                               and r["name"].startswith("nixpkgs/")]),
        "benchmarks": rows,
    }


def render(report: dict) -> str:
    def fraction(stats):
        return f"{stats['matched']}/{stats['total']} ({stats['compat_pct']:.2f}%)"

    def metrics(sample):
        if "error" in sample:
            return "—"
        return (f"{sample['wall_ms_median']:.2f} / {sample['cpu_ms_median']:.2f} / "
                f"{sample['peak_rss_kb_median']:.0f}")

    def ratio(value):
        return "—" if value is None else f"{value:.3f}×"

    lines = [
        f"### {report['nix_rs_version']} · `{report['git_sha'][:12]}` · {report['platform']}",
        "",
        f"Suite v{report['suite_version']} ran at {report['timestamp_utc']} with "
        f"{report['upstream_version']}, `{report['nixpkgs']['release']}` and "
        f"{report['runs']} measured runs per case.",
        "",
        f"**Compatibility {fraction(report)}** · JSON {fraction(report['by_kind']['json'])} · "
        f"`.drv` {fraction(report['by_kind']['drv'])} · "
        f"nixpkgs `.drv` {fraction(report['nixpkgs_drv'])}",
        "",
        "| Case | Check | Result | Nix wall / CPU / RSS | nix-rs wall / CPU / RSS | Speedup | RSS ratio |",
        "| --- | --- | --- | ---: | ---: | ---: | ---: |",
    ]
    for row in report["benchmarks"]:
        result = "error" if "error" in row["nix_rs"] else "match" if row["match"] else "mismatch"
        lines.append(
            f"| `{row['name']}` | {row['kind']} | {result} | {metrics(row['upstream_nix'])} | "
            f"{metrics(row['nix_rs'])} | {ratio(row['speedup_vs_upstream'])} | "
            f"{ratio(row['rss_ratio_vs_upstream'])} |"
        )
    return "\n".join(lines)


def update_matrix(path: Path, report: dict) -> None:
    # Replace only this revision's generated block. Keep hand-written
    # compatibility notes and earlier versions intact.
    key = f"compat-bench-v{report['suite_version']} {report['git_sha']} {report['platform']}"
    start, end = f"<!-- {key} -->", f"<!-- /{key} -->"
    block = f"{start}\n{render(report)}\n{end}"
    text = path.read_text()
    if start in text:
        before, _, rest = text.partition(start)
        _, marker, after = rest.partition(end)
        if not marker:
            raise ValueError(f"missing report end marker in {path}")
        text = before + block + after
    else:
        text = text.rstrip() + "\n\n" + block + "\n"
    path.write_text(text)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--nix-rs", required=True, help="path to the release binary")
    parser.add_argument("--bootstrap-nix", default=os.environ.get("NIX_RS_BOOTSTRAP_NIX", "nix"))
    parser.add_argument("--runs", type=int, default=3, help="samples after one warm-up (default 3)")
    args = parser.parse_args()
    if args.runs < 1:
        parser.error("--runs must be positive")
    signal.signal(signal.SIGALRM, timeout)
    try:
        report = run(args)
        update_matrix(MATRIX, report)
    except (OSError, ValueError, RuntimeError, subprocess.CalledProcessError) as error:
        print(f"compat_bench: {error}", file=sys.stderr)
        return 1
    print(json.dumps(report, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())

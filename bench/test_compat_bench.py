"""Regression tests for scoring, measurements and compatibility history."""

import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import compat_bench as bench


class CompatibilityTests(unittest.TestCase):
    def test_exact_results(self):
        self.assertEqual(bench.canonical(b'{"a":1,"b":true}', "json"),
                         bench.canonical(b' { "b":true, "a":1 }\n', "json"))
        for raw in (b"[1,1]", b"[true,1]", b"[1, false]"):
            self.assertNotEqual(bench.canonical(raw, "json"), bench.canonical(b"[1,true]", "json"))
        for raw in (b"NaN", b"garbage", b"1 2"):
            with self.assertRaises(ValueError):
                bench.canonical(raw, "json")
        path = b'"/nix/store/' + b"0" * 32 + b'-example.drv"'
        self.assertNotEqual(bench.canonical(path, "drv"),
                            bench.canonical(path.replace(b"0", b"1", 1), "drv"))
        for raw in (b'""', path.replace(b"0", b"e", 1), path.replace(b".drv", b"")):
            with self.assertRaises(ValueError):
                bench.canonical(raw, "drv")

    @patch.object(bench.sys, "platform", "darwin")
    @patch.object(bench, "measure")
    def test_warmup_excluded_and_changed_results_rejected(self, measure):
        measure.side_effect = [("1", {"wall_ms": ms}) for ms in (100, 4, 20, 2)]
        _, metrics = bench.benchmark("test", bench.cases()[0], {}, 3)
        self.assertEqual(metrics["wall_ms_median"], 4)
        measure.side_effect = [("1", {}), ("2", {})]
        with self.assertRaisesRegex(ValueError, "changed"):
            bench.benchmark("test", bench.cases()[0], {}, 1)

    @patch.object(bench, "benchmark")
    def test_ratios_only_for_matches_and_no_silent_skips(self, benchmark):
        def compare(native):
            benchmark.side_effect = [
                ("1", {"wall_ms_median": 6, "peak_rss_kb_median": 10}), native
            ]
            return bench.compare(bench.cases()[0], "nix", "nix-rs", {}, 3)

        ok = compare(("1", {"wall_ms_median": 2, "peak_rss_kb_median": 4}))
        self.assertEqual(ok["speedup_vs_upstream"], 3)
        self.assertEqual(ok["rss_ratio_vs_upstream"], 0.4)
        wrong = compare(("true", {}))
        error = compare(ValueError("failed"))
        self.assertEqual(bench.score([ok, wrong, error]),
                         {"matched": 1, "total": 3, "compat_pct": 33.33})
        for row in (wrong, error):
            self.assertIsNone(row["speedup_vs_upstream"])
            self.assertIsNone(row["rss_ratio_vs_upstream"])
        benchmark.side_effect = ValueError("bad baseline")
        with self.assertRaisesRegex(RuntimeError, "upstream"):
            bench.compare(bench.cases()[0], "nix", "nix-rs", {}, 3)

    @patch.object(bench, "render")
    def test_matrix_upsert_preserves_history_and_prose(self, render):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "matrix.md"
            path.write_text("# Notes\n")
            report = {"suite_version": 1, "git_sha": "abc", "platform": "test"}
            render.side_effect = ["first", "second", "rerun"]
            bench.update_matrix(path, report)
            bench.update_matrix(path, dict(report, git_sha="def"))
            previous = path.read_text()
            bench.update_matrix(path, report)
            self.assertTrue(previous.startswith("# Notes\n"))
            self.assertIn("second", previous)
            self.assertEqual(path.read_text(), previous.replace("first", "rerun"))


if __name__ == "__main__":
    unittest.main()

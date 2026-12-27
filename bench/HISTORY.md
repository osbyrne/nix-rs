# Benchmark History

Reproducible benchmark results comparing `nix-rs` against pinned upstream `nix`.
Run `python3 bench/run_bench.py --nix-rs ./target/release/nix-rs --label <version> --write-history` on `air` to append new rows.

| Timestamp (UTC) | Label | Host | Commit | hash_tree (speedup / RSS) | nar_dump (speedup / RSS) | eval_heavy (speedup / RSS) | eval_drvs (speedup / RSS) |
| --- | --- | --- | --- | --- | --- | --- | --- |

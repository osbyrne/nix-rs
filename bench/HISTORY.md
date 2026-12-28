# Benchmark History

Reproducible benchmark results comparing `nix-rs` against pinned upstream `nix`.
Values show `nix-rs` median wall time, speedup factor (`>1.0x` means faster than upstream), and peak RSS ratio (`<1.0x` means less RAM than upstream).

| Timestamp (UTC) | Label | Host | Commit | hash_tree (speedup / RSS) | nar_dump (speedup / RSS) | eval_heavy (speedup / RSS) | eval_drvs (speedup / RSS) |
| --- | --- | --- | --- | --- | --- | --- | --- |
| 2026-12-27T16:28:35Z | `v0.0.1` | `air` | `61bd76e` | 44.5ms (0.975x / 1.003x) | 43.17ms (0.976x / 1.003x) | 44.65ms (0.981x / 1.006x) | 43.52ms (0.976x / 0.996x) |
| 2026-12-27T22:40:21Z | `v0.0.2` | `air` | `614c804` | 44.65ms (0.965x / 0.997x) | 43.86ms (0.97x / 1.002x) | 45.23ms (0.972x / 1.0x) | 44.17ms (0.96x / 1.002x) |
| 2026-12-27T22:53:36Z | `v0.0.3` | `air` | `a145626` | 5.44ms (8.037x / 0.555x) | 2.57ms (16.451x / 0.555x) | 44.81ms (0.988x / 1.003x) | 43.47ms (0.984x / 1.003x) |
| 2026-12-27T23:01:08Z | `v0.0.4` | `air` | `0746485` | 5.15ms (8.449x / 0.553x) | 2.53ms (16.664x / 0.551x) | 44.55ms (0.988x / 1.001x) | 45.18ms (0.942x / 0.996x) |
| 2026-12-27T23:08:48Z | `v0.0.5` | `air` | `8054928` | 5.31ms (8.177x / 0.553x) | 2.6ms (16.185x / 0.557x) | 45.07ms (0.978x / 1.0x) | 44.0ms (0.959x / 1.002x) |
| 2026-12-27T23:14:27Z | `v0.0.6` | `air` | `8ffce53` | 5.34ms (8.14x / 0.547x) | 2.59ms (16.328x / 0.547x) | 45.49ms (0.967x / 0.998x) | 43.85ms (0.972x / 0.998x) |
| 2026-12-27T23:27:19Z | `v0.0.7` | `air` | `66b0d33` | 5.27ms (8.3x / 0.555x) | 2.68ms (15.664x / 0.557x) | 45.23ms (0.98x / 1.0x) | 43.99ms (0.966x / 0.996x) |
| 2026-12-28T01:01:14Z | `v0.0.8` | `air` | `86ea1ff` | 5.51ms (7.804x / 0.545x) | 2.89ms (14.678x / 0.547x) | 45.66ms (0.973x / 1.0x) | 44.23ms (0.971x / 1.005x) |
| 2026-12-28T01:08:44Z | `v0.0.9` | `air` | `5eaad6b` | 5.57ms (8.25x / 0.55x) | 2.86ms (14.927x / 0.552x) | 44.96ms (0.976x / 1.007x) | 44.17ms (0.947x / 1.003x) |
| 2026-12-28T01:33:13Z | `v0.0.10` | `air` | `44825c3` | 5.43ms (7.991x / 0.553x) | 2.87ms (14.502x / 0.551x) | 45.69ms (0.972x / 1.001x) | 44.27ms (0.958x / 0.995x) |

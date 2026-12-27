# ADR 0004 — Parallel source discovery and ordered NAR output

Accepted on 2026-12-28.

## Context

A literal path and a Git flake can name the same directory and have different
NAR hashes. Directory workers can finish in any order, but NAR entries must
be ordered by raw name within each directory.

## Decision

Callers of `nix_rs_fetcher::nar_hash` and `encode` select a `SourceFilter`.

| Filter | Included entries |
| --- | --- |
| `Path` | Everything under the path, including Git metadata and empty directories, as in `nix hash path`. |
| `Git` | Present tracked paths with working-tree contents, including forced additions and dirty files. Checked-out submodules appear as empty directories. |
| `GitIgnore` | Entries allowed by local, nested `.gitignore` rules. Excludes `.git` and works without a repository. |

Git mode reads index membership once with `git ls-files --cached --stage -z`.
Git handles worktree layout and index versions. A failed index read fails
the operation. Reapplying ignore patterns to tracked paths would incorrectly
drop files that Git still tracks.

The `ignore` crate provides parallel directory traversal and Git pattern
matching. Workers collect filenames locally. The merge links directories
to parents and the shared core encoder sorts each listing, reads the files
and streams canonical bytes to a writer or SHA-256 sink.

## Consequences

Git mode requires Git on PATH. The walker retains names and index metadata
in memory, with no store import or buffering of file bodies. Callers must
keep the source stable during discovery and encoding. CLI dispatch remains
unchanged.

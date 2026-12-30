# ADR 0024 — Fetcher hardening, confined `LazyTree`, and trust-on-commit cache

## Context

`nix-rs-fetcher` had several correctness and security gaps:

- Flake cache misses published entries using the pre-canonicalization `source.root` and `boundary`, so a cache directory reached through a symlink could break later relative input resolution.
- Re-opening a pinned flake re-hashed the entire cached tree. For `nixpkgs` this walked and hashed 100k+ files on every invocation.
- `LazyTree` checked each path prefix with `lstat` and then reopened paths by name, which was O(depth²) and left a TOCTOU window between validation and use.
- Concurrent `LazyTree::ingest` calls could encode the same tree multiple times.
- The source walker stored one `Vec<OsString>` per directory, and `LockFile` kept both the original JSON DOM and a second string-keyed resolved graph.
- Flake URL parsing, GitHub tarball extraction, Git index filtering, `Pending::publish`, and cache environment handling had edge-case bugs (percent escapes, dangling symlinks, uppercase revisions, empty `XDG_CACHE_HOME`, conflicted index stages, replaced submodules, filesystems without hard links).

## Decision

### Trust-on-commit flake cache

A newly fetched flake tree is hash-verified in full before publication. The verified tree, `info.json`, and a `verified` sidecar are written into a temporary directory and published with one atomic `rename`. The sidecar records the SHA-256 SRI digest followed by a `nix-rs-tree-manifest-v1` header and metadata records for every tree entry (type, device/inode, mode, mtime, ctime, size, and relative path). Cached opens trust the recorded digest only when the expected `narHash` matches and the manifest metadata still matches the current tree via `lstat`/`symlink_metadata` checks. No file contents are opened or hashed on a trusted hit. Legacy hash-only sidecars remain accepted (trust-on-commit) for compatibility; a missing, truncated, mismatched, or tampered sidecar falls back to full verification. Existing immutable `/nix/store/<hash>-source` directories are trusted directly from their parsed `narHash` digest.

This keeps the existing mutation-detection behavior for local cache tampering while removing full-tree re-hashing from normal flake evaluation.

### Confined `LazyTree` and singleflight

`LazyTree` pins the source root in an `OwnedFd`. Path resolution descends from that descriptor with `rustix::fs::openat2(RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS)` on Linux/Android, with a safe component-wise `openat(O_NOFOLLOW)` fallback for other Unix targets and kernels without `openat2`. File reads check the node with `statat(SYMLINK_NOFOLLOW)`, open with `O_NOFOLLOW | O_NONBLOCK`, and re-check the opened descriptor with `fstat`; directory listings and NAR encoding use pinned descriptors via `nar::encode_at`. No `unsafe` was introduced; `nix-rs-fetcher` remains `#![forbid(unsafe_code)]`.

Per-relative-path singleflight locks serialize archive cache fills. After acquiring a lock, the cache is checked again so concurrent `ingest`/`nar_hash` calls encode the source only once and publish one complete archive.

### Buffers and arenas

- The parallel walker packs directory entry names into a contiguous byte slab with link/node slabs and merges worker batches once, avoiding per-entry `OsString` allocations.
- Archive streaming hashes through a bounded `mpsc::sync_channel` to a hasher thread, overlapping file reads and NAR encoding with SHA-256. Archive ingestion uses closures so encoding stays pinned to descriptors; publication falls back from hard links to a fresh copy plus atomic rename on filesystems that reject links.
- `LockFile` is arena-indexed by `NodeId(u32)` with raw/resolved edge maps, preserving the old resolved API and adding direct node/raw-input accessors. Follows resolution iterates in deterministic order, and deduplication hints compare path components instead of slash-joined strings.

### Bug fixes

- Canonicalize cache-miss roots/boundaries and rebuild `LazyTree` after rename.
- Percent-decode flake URL query keys and values strictly, validate `github:` owner/repo/ref, validate `narHash`, and normalize uppercase hex revisions in parsing, fetching, and Git checkout.
- Compute GitHub tarball `lastModified` from symlink metadata, preferring a non-symlink entry and tolerating dangling symlinks; pass `--no-same-owner` and `--no-same-permissions` to `tar`.
- Treat an empty `XDG_CACHE_HOME` as unset per the XDG Base Directory spec.
- Accept `"mercurial"` fetcher types in lock validation.
- Parse `git ls-files --stage` headers strictly, skip unmerged stages, and exclude replaced gitlink files/symlinks while keeping real submodule directories.
- Remove the now-redundant `base64` dependency from `nix-rs-fetcher` and update `STATUS` to `"native"`.

## Verification

Regression tests cover symlinked `XDG_CACHE_HOME` cache misses, empty `XDG_CACHE_HOME` fallback, percent-encoded query parameters and URL validation, uppercase Git revisions, dangling-symlink GitHub tarballs, cache hits with zero content opens and tamper rejection, concurrent `LazyTree::ingest` singleflight, replaced Git submodules, merge-conflict index stages, and mercurial lock validation. Full workspace tests and the differential oracle are run as part of the task verification gate.

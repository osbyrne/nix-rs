# AGENTS.md: Autonomous Engineering Rules for nix-rs

Read [PLAN.md](PLAN.md) before making any change. Every autonomous agent working on this repository must follow these rules strictly.

## 1. Compiler & Build Commands

- **Always prefer Forge** (`github:0xtlt/forge`) when installed:
  ```bash
  forge build
  forge test
  ```
- If `forge` is unavailable in the current environment, fall back to `cargo build` / `cargo test`, and note it in your output summary.
- Keep compile times low: avoid pulling heavy proc-macro or bloated dependency trees unless strictly justified. Prefer lean, well-audited crates or clean stdlib implementations.

## 2. Protected Paths (DO NOT MODIFY)

The orchestrator enforces a hard merge gate rejecting any unapproved edits to:
- `oracle/**`
- `bench/run_bench.py`
- `bench/fixtures/**`

If you believe an oracle test has a genuine bug, **do not edit it**; report it in your structured JSON output under `blockers` so a human can review and update the oracle.

## 3. Safe Rust, Anti-Cheating & Honesty Rules

- **Prefer safe Rust; avoid `unsafe`:** Never introduce `unsafe` unless strictly required for an OS syscall or FFI boundary that has no safe Rust alternative. Pure-logic crates (`nix-rs-core`, `nix-rs-fetcher`, `nix-rs-cli`, and pure `nix-rs-eval` modules) must remain `#![forbid(unsafe_code)]`. Any unavoidable `unsafe` block must have a `// SAFETY:` comment and be listed in `docs/UNSAFE_AUDIT.md`.
- **Zero C++ long-term goal:** Never add C++ dependencies. When a task asks for a native Rust implementation of a command or subsystem, you must NOT satisfy it by shelling out to `nix` (or `nix-*`). Passthrough is only permitted for subsystems explicitly still in `Passthrough` mode.
- **Bit-for-bit `.drv` equivalence:** Any change touching hashing, NAR encoding, store paths, `.drv` serialization, or evaluation semantics must be verified against upstream `nix` via `python3 oracle/differential.py`.
- **Never disable or delete tests** to make a build green.

## 4. API Changes & Documentation

- Breaking changes to CLI flags, environment variables, or internal crate APIs are permitted across versions, **provided** you:
  1. Document the change clearly in `docs/BREAKING_CHANGES.md` (old behavior, new behavior, migration note).
  2. Add an entry to `CHANGELOG.md` under `[Unreleased]`.
  3. Record major architectural decisions in `docs/ADRs/NNNN-title.md`.

## 5. Version Control (Jujutsu) & Commit Hygiene

- Use `jj` (Jujutsu) instead of `git` for all version control operations in this repository.
- Do not run `git` commands directly unless a tool strictly requires git plumbing with no `jj` equivalent.
- If `.jj/` is not yet present in a fresh clone, initialize a colocated workspace first with `jj git init --colocate`.
- Pass `--no-pager` (or set `PAGER=cat`) for non-interactive output when inspecting history or diffs.
- Common equivalents:
  - Inspect state and history: `jj status`, `jj diff`, `jj log`
  - Record work: `jj describe -m "<message>"`, `jj new`, `jj commit -m "<message>"`
  - Reorganize changes: `jj squash`, `jj rebase`, `jj split`, `jj undo`
  - Sync with remote: `jj git fetch`, `jj bookmark set <branch> -r <rev>`, `jj git push --bookmark <branch>`
- Make small, atomic, well-tested commits with clear commit messages (e.g., `feat(core): implement nixbase32 codec and StorePath hashing`).
- Before finishing your turn, always run:
  1. `forge test` (or `cargo test`)
  2. `python3 oracle/differential.py --nix-rs ./target/debug/nix-rs`
  3. `jj --no-pager status` (ensure no untracked junk or temporary files remain)

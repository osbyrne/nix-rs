# Breaking Changes

`nix-rs` aims to be a drop-in replacement for modern Nix workflows, while explicitly allowing well-documented API/CLI changes across versions when they enable significant improvements in speed, memory, disk, or CPU efficiency.

Every breaking change must be recorded here before merge.

---

## Unreleased

### Resource limits and collection failures

- Previously a caller could raise serve limits beyond the defaults and keep
  sending frames until the connection closed. SSH serve and the daemon now
  cap sessions at 128 GiB per direction and one million commands. Metadata
  frames are limited to 256 MiB and individual NARs to 8 GiB. Split large
  imports and queries, reconnect between batches and reduce oversized objects.
- Previously traversal limits varied by entry point. Core NAR operations now
  accept up to 1,024 nested directories, serve accepts 512, and store
  symlink resolution allows 64 hops. Simplify deeper trees and shorten
  symlink chains. Flatten Hydra job groups beyond 64 levels. Split build
  graphs above one million nodes or eight million dependency edges.
- Previously imports and compiled regular expressions could remain cached
  for an entire evaluation. A worker now retains up to 256 regexes per
  match mode. The shared import caches retain 16,384 entries each. Evicted
  imports may be evaluated again. Keep input files stable during evaluation
  and split workloads exceeding 262,144 compiled import modules. Lazy source
  reads above 512 MiB require a smaller input or a streaming archive operation.
- GC now reports unreadable root directories, symlink cycles and conflicting
  crash-recovery paths that could previously be skipped. Repair permissions,
  break cycles or reconcile the affected store and trash entries before retrying.

### Native command dispatch, stores and development environments

- Previously `develop --phase` embedded arbitrary text in a Bash script. Supply a Bash identifier such as `buildPhase`. Use `develop -c bash -c '...'` for intentional shell code. Generated Bash arrays now use global declarations so they survive a function returning. Use a modern Bash and remove any reliance on function-local arrays when sourcing `print-dev-env`.
- Option parsing previously varied across commands. Long value options now accept `--flag=value`. Put the installable before `run --` and application arguments after it. Use `-c` to start the child command for `shell` and `develop`. Native help and version flags exit before execution.
- A child killed by a signal now returns `128 + signal` instead of a generic failure. Update scripts that check for status 1. Shadow verification previously skipped `develop`, `shell` and `run` children. It now executes both commands and checks stdout and status. Disable shadow mode for interactive or side-effecting commands.
- An explicit rooted `--store` previously reused host outputs, and `--eval-store` could replace the output store. Seed isolated roots with `copy` or build the missing paths. Give the two stores the same logical prefix when using separate roots. The default unprivileged overlay still sees host outputs.
- Native realization now writes evaluated `.drv` files to disk, including input derivations. Expect additional collectible files in GC reports. Use `copy --derivation` to transfer the derivation closure without building outputs.

### Evaluator store layout

Evaluation previously assumed `/nix/store` for store identities and derivation reads.
`nix_rs_eval::EvalConfig` now has two additional public fields. Update exhaustive
struct literals with `..EvalConfig::default()` or set `store_dir` to the logical
prefix and `physical_store_dir` to the directory containing the derivation files.
The defaults are `"/nix/store".to_owned()` and `None`, which reads from the logical
directory. A different logical prefix changes store hashes, so regenerate paths
and derivations when changing that prefix.

### `nix-rs-eval` set construction and file evaluation

Earlier bytecode left a mutable set on the operand stack after `NewSet`. The VM now keeps fields private until the new `OpCode::FinishSet` replaces the construction slot with an immutable set. Recompile existing programs from source. Handwritten emitters must end each set with `Instr::FinishSet()` after the last insertion, including empty sets. Exhaustive opcode matches must handle the new instruction. The P8-07 addition preserves the packed opcode numbers introduced in P8-06.

File evaluation and imports now accept a comma after a final named formal, as in `{ x, }: x`. The standalone `parse()` API and inline expressions retain their strict grammar. Callers evaluating upstream files can stop stripping those commas before importing them.

Derivations with an explicit `__structuredAttrs = false` now retain its empty environment entry, changing previously incorrect store paths. Regenerate those derivations and their dependents. Derivation equality now compares output paths when both values provide them. No CLI flags or environment variables changed.

### `nix-rs-eval` frontend semantics, slim AST, and packed 32-bit bytecode

Previously in `nix-rs-eval`:
- `Expr::CurrentPosition` was a distinct AST node, `Attr::Dynamic` nodes such as `${"a"}` were constant-folded to static keys, and `${"name"}` was accepted in `inherit` and `let` paths.
- `rec` attribute sets could be merged with another definition, and two explicit attribute-set bindings for one attribute (for example `{ a = { x = 1; }; a = { y = 2; }; }`) were accepted.
- Dynamic attribute keys in `trySelect` / `hasAttr` were evaluated even when the base was not an attribute set, indented strings did not normalize `\r\n` / `\r`, trailing commas in lambda pattern formals were accepted, and several path edge cases (`//`, trailing `/`, `~/${x}`) were mis-lexed.
- Right-associative `++`, `//`, and `->` chains used recursive parsing and hit the 128-level nesting limit around 128 operators.
- AST `Node` values were larger, `Pattern` and `Formal` were inline, and dead source spans were kept on bindings and interpolations.
- Bytecode used an `Op` enum, per-chunk `Vec<Op>`, `Vec<Span>`, `Vec<Capture>` and `Vec<Formal>`, dense instruction spans, and a separate `Expr::CurrentPosition` opcode; `Program` constants lacked per-module path pre-resolution.

New behavior:
- `__curPos` is compiled from an ordinary identifier only when no lexical binding exists, so lexical bindings shadow it. `Attr::Dynamic` is never folded to a static name, and dynamic attributes are rejected in `inherit` and in all `let` paths. `rec` sets cannot be merged with another definition, a second explicit attribute-set binding is rejected, and dotted merges extend non-recursive explicit sets as before.
- Dynamic keys in `TrySelect` / `HasAttr` are guarded with a non-set short-circuit before key evaluation; set bases still evaluate keys. Indented strings normalize CRLF and lone CR before indentation stripping. Only the standalone parser and inline expressions reject trailing commas after named formals. Path lexing rejects `//` segments and trailing `/` in literal paths while accepting `~/${x}`, `./a//${x}`, and mixed interpolations. Right-associative `++`, `//`, and `->` chains are folded iteratively and support 500+ operators without nesting errors.
- `Node` is 24 bytes; `Param` is a packed 8-byte tagged value and patterns live in an `Ast` side table addressed by `PatternId`; `binding` and `Part::Interpolation` source spans were removed. String/path fragments decode lazily from source without copying literal slices.
- `Op` is replaced by a 4-byte packed `Instr(u32)` (`opcode: 8`, `arg: 24`, with `SmallInt(i24)` inline); `Capture` and `Formal` are 4 bytes. `Program` owns flat `code`, `captures`, `formals`, `strings`, `numbers`, `path_constants`, `try_consts`, `local_selects`, and sparse RLE `spans` arenas; `Chunk` stores start/len ranges and accessors (`chunk.code(&program)`, `chunk.captures(&program)`, `chunk.spans(&program)`, `chunk.formals(&program)`). New superinstructions and guards include `SelectConst`, `TrySelectConst`, `HasAttrConst`, `LoadLocalSelect`, `SelectThunk`, `ApplyThunk`, `PathConst`, `CheckSetJump`, `SmallInt`, and `TailCall`. Constant path literals are pre-resolved per `Module`.
- Thunks are elided for WHNF constants (`Integer`, `Float`, `Uri`, constant strings, `__curPos`), lambdas, and initialized non-volatile locals/upvalues; `inherit (source)` projections and simple delayed applications use `SelectThunk` / `ApplyThunk`. Right-hand sides of recursive sets still allocate thunks where evaluation order requires them.
- Intentional semantic divergences from Nix 2.36: trailing commas in lambda pattern formals, dynamic attributes in `inherit`/`let`, and `rec`/double explicit set merges are rejected, and non-set dynamic selects/has-attr short-circuit before key evaluation. File evaluation accepts the final comma as of P8-07.

Migration notes:
- Remove matches on `Expr::CurrentPosition`, `Binding::span`, and `Part::Interpolation.span`; replace matches on `Param::Name` and `Param::Pattern` with `param.as_name()` and `param.as_pattern()`. Resolve a returned pattern ID through `Ast::pattern(id)`.
- Replace direct field access to `Program`/`Chunk` vectors with the arena accessors (`chunk.code(&program)`, `chunk.captures(&program)`, `chunk.spans(&program)`, `chunk.formals(&program)`, `program.string(symbol)`); code that constructs `Program` literals or matches `Op` variants must use `Instr` constructors/`OpCode` and initialize the new arenas.
- `Op` remains a type alias for `Instr`. Replace enum destructuring with `instr.opcode()` and `instr.arg()`. Validate unsigned operands against `0xff_ffff` before encoding because release builds mask off higher bits. Use `Instr::small_int` only for signed 24-bit values.
- Replace bytecode `Formal` literals and field access with `Formal::new`, `name()` and `optional()`. Read packed captures with `local_slot()` or `upvalue_index()` instead of enum patterns.
- Rewrite inline source that relies on trailing formal commas, `${"..."}` in `inherit` or `let`, or merging a `rec`/second explicit attrset. Use a single set definition or dotted non-recursive merge instead.
- Update custom bytecode consumers/producers for 32-bit packed instructions, absolute program PCs in frames/jumps, sparse RLE spans (`(pc, offset)` with `span_at` returning a zero-width range at the instruction start), and module `path_constants`.

### Hardened `nix-rs-fetcher` cache, `LazyTree` confinement, and arena `LockFile`

Previously in `nix-rs-fetcher`:
- `STATUS` was `"passthrough"`.
- Flake cache hits re-hashed the entire cached tree, and cache misses left `source.root` / `source.boundary` uncanonicalized when the cache path traversed a symlink.
- `LockFile::nodes() -> &Object` and `LockFile::inputs(&str) -> Option<&BTreeMap<String, String>>` exposed the original DOM and string-keyed resolved graph.
- `parse_url` accepted unvalidated query values, unvalidated GitHub owner/repo/ref values, and uppercase revisions without normalization; `fetch` only recognized `"hg"` instead of `"mercurial"` in lock fetcher types; empty `XDG_CACHE_HOME` produced a relative/empty cache path; GitHub tarball `lastModified` followed symlinks (failing on dangling links and leaking host file mtimes); `tar` could apply archive permissions; `git ls-files --stage` kept merge-conflict stages and accepted replaced gitlink files/symlinks; `Pending::publish` failed on filesystems without hard-link support.
- The fetcher pulled in `base64` directly, and `LazyTree` identity resolution used per-prefix `lstat` walks without singleflight ingestion.

New behavior:
- `STATUS` is `"native"`. Flake cache entries are published atomically with a `verified` sidecar (digest plus tree metadata manifest); trusted cached opens validate metadata via `lstat` and perform no full-tree re-hashing, while new fetches remain fully hash-verified before publish. Keep the cache private. The reader accepts legacy hash-only sidecars and cannot detect missing manifest entries. Cache misses canonicalize `root` and `boundary`.
- `LazyTree` pins its root descriptor, confines traversal with `openat2(RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS)` on Linux/Android (or component-wise `O_NOFOLLOW` fallback), serializes per-path cache fills with singleflight, and publishes archives with a hard-link-or-copy+rename fallback.
- `LockFile` is arena-indexed by `NodeId(u32)`. `nodes()` and `inputs(&str)` are removed; use `root_id()`, `node_ids()`, `node_id(name)`, `node_name(id)`, `node(name)`, `node_value(id)`, `raw_input(node, input)`, `inputs(id) -> &BTreeMap<String, NodeId>`, `input_names(id)`, `resolve_id(&[...])`, and `resolve(&[...])`. Lock validation recognizes `"mercurial"` (not `"hg"`) for built-in fetcher types.
- `parse_url` strictly percent-decodes query keys/values, validates `rev`/`ref`/`narHash`, validates GitHub owner/repo, and normalizes uppercase hex revisions to lowercase. Git checkout/fetch also normalize uppercase revisions. `fetch` rejects invalid references before invoking Git.
- Empty `XDG_CACHE_HOME` falls back to `$HOME/.cache`; GitHub tarballs use symlink-safe timestamp extraction and `--no-same-permissions`; Git index parsing rejects malformed headers and skips unmerged stages; replaced gitlink files/symlinks are excluded; `nix-rs-fetcher` no longer depends on `base64`. The additive `nix_rs_core::nar::encode_at` encodes one descriptor-relative node.

Migration notes:
- Iterate `lock.node_ids()` and call `lock.node_value(id)` to inspect nodes. Replace `lock.inputs(name)` with `lock.node_id(name).map(|id| lock.inputs(id))`. The string-based `lock.resolve(path)` remains available.
- Update `flake.lock` fetcher entries from `"type": "hg"` to `"type": "mercurial"`.
- Encode flake URL query values (for example encoded slashes in `dir` or `ref`) and provide valid 40/64-hex revisions and valid `narHash` values.
- Remove any direct `base64` dependency assumptions from `nix-rs-fetcher` consumers; use `nix_rs_core::Hash` / hash parsing instead.

### Native build scheduler and store

- Linux namespace builds now require `close_range(2)` for descriptor isolation. On older kernels or under filters that deny the syscall, setup fails. Use a kernel and syscall policy that support `close_range`.
- Linux sandbox working directories and mapping targets must be absolute, below the root and free of `..` components. Replace relative paths or traversal with their intended absolute targets.
- Builders can no longer override generated file paths, assigned output paths, `NIX_STORE`, `NIX_BUILD_CORES`, `NIX_LOG_FD`, `NIX_BUILD_TOP` or temporary directory variables. Use the values provided by the builder. Malformed structured JSON now fails setup. Supply a JSON object and source `$NIX_ATTRS_SH_FILE` for Bash declarations.
- Completion hooks previously ran under the scheduler lock. They can now overlap after results are published. Synchronize shared callback state and use the build report for final ordering-independent results.
- `ReferenceScanner` and its `scan_bytes` and `scan_reader` methods were removed. Construct `RefScanSink::new(&mut writer, &candidates)`, pass it to `nar::encode` or `Write::write_all`, then read `references()`. Use `std::io::sink()` when discarding the stream. Bare candidate hashes in the entire NAR now count. Unknown policy tokens and references in fixed outputs are errors. Divergent rebuilds fail and leave the installed output intact.
- `LocalBuildStore::with_host_backing_store` and `is_valid_path` previously hid database errors. Both now return `BuildResult`. Propagate errors with `?`. Closure expansion also reports missing transitive inputs.
- `DrvNode::derivation` now shares an `Arc<Derivation>`. Borrow it via deref or call `load_derivation` for an owned copy.
- `BuiltPathInfo` now names the store's `ValidPathInfo`. Replace old struct literals with `BuiltPathInfo::local(path, hash, size)` and set references, deriver and typed `ContentAddress` as needed.
- Failed keep-going builds previously returned just the failure. Match `BuildError::Partial(report)` for the boxed report with errors and completed roots. Fail-fast behavior and CLI exit status are unchanged. `BuildResult<T>` now carries `Box<BuildError>` in place of an inline error. Dereference the box when matching variants or propagate with `?`.

### Hardened and accelerated `nix-rs-store::cas` (`StreamingChunker`, `DirectoryNode`, FastCDC warmup, strict `sync_from` / zstd bounds)

Previously in `nix-rs-store::cas`:
- `cas::blake3` implemented a pure-scalar BLAKE3 hasher.
- `StreamingChunker::next_chunk(&mut self, out: &mut Vec<u8>) -> io::Result<bool>` copied each chunk into a caller-supplied `Vec<u8>` and called `copy_within` on every chunk.
- `DirectoryNode` exposed `pub entries: Vec<DirEntry>` with one heap-allocated `Vec<u8>` per entry name.
- FastCDC warmed up its Gear fingerprint over `GEAR_WARMUP_BYTES = 48` bytes before `min_size` (leaving the top 16 masked bits under-mixed on early cut bytes).
- `ChunkStore::sync_from` did not verify fetched chunk lengths against `ChunkRef::size` or verify reconstructed `nar_sha256` / `nar_size` before indexing `by-nar`, and `ChunkStore::get_chunk` did not cap zstd decompressed output size.

New behavior:
- `cas::blake3` now wraps the official SIMD-accelerated `blake3` crate while keeping `nix-rs-store` at `#![forbid(unsafe_code)]`.
- `StreamingChunker` is now a zero-copy `2 * max_size` sliding-window reader whose `next_chunk(&mut self) -> io::Result<Option<&[u8]>>` borrows each chunk directly from the window without per-chunk copies or allocations.
- `DirectoryNode` packs all entry names into a single contiguous byte buffer and replaces the public `entries` field with zero-copy accessors: `len()`, `is_empty()`, `entry(index)`, `get(name)`, `iter()` (`DirectoryEntries`), `IntoIterator` for `&DirectoryNode`, and `to_entries()`.
- `GEAR_WARMUP_BYTES` is now `64`, which changes FastCDC chunk boundaries for newly ingested multi-chunk files (on-disk Merkle wire format and NAR reconstruction remain 100% compatible).
- `ChunkStore::sync_from` rejects mismatched chunk/manifest sizes and verifies the full reconstructed canonical NAR (`nar_sha256`, `nar_size`, and manifest content digests) before publishing the root or updating `by-nar`; `ChunkStore::get_chunk` caps zstd decompression at `ABSOLUTE_MAX_CHUNK_SIZE` (16 MiB) with `window_log_max(24)`.

Migration notes:
- Replace `let mut buf = Vec::new(); while chunker.next_chunk(&mut buf)? { ... }` with `while let Some(chunk) = chunker.next_chunk()? { ... }`.
- Replace directory literals with `DirectoryNode::from_entries(entries)?` and direct field access `dir.entries` with `dir.iter()`, `dir.len()`, `dir.entry(i)`, `dir.get(name)`, or `dir.to_entries()`.

### Hardened `nix-rs-store` types, unified `StoreLayout`/`StoreDbWriter`, and strict cache/serve security

Previously in `nix-rs-store`:
- `StoreHash` was a heap-allocating wrapper (`algorithm: &'static str`, `bytes: Vec<u8>`) used in `ValidPathInfo`, `NarInfo`, `ContentAddress`, `StoreObjectRoot`, and `ServeClient::dump_store_path_to`.
- `ContentAddress` stored a heap-allocated `raw: String` alongside `StoreHash` and exposed `ContentAddress::as_raw(&self) -> &str`.
- `RealizeConfig` did not include a `state_dir` field, and `CopyConfig` did not include a `request_timeout` field.
- `parse_nix_conf_substituters` fell back to `https://cache.nixos.org` and default keys when `substituters =` or `trusted-public-keys =` was explicitly cleared, and rejected HTTP(S) substituter URLs containing `?priority=...` query parameters.
- Unsigned `NarInfo.url` values were not validated against path traversal (`..`/absolute/NUL) in `file://` caches or non-same-origin SSRF URLs in HTTP(S) caches, and `ssh_serve` did not enforce cumulative byte/NAR limits or total daemon session timeouts.

New behavior:
- `StoreHash` has been removed in favor of `nix_rs_core::Hash` (`Copy`, inline storage) across `ValidPathInfo`, `NarInfo`, `ContentAddress`, `StoreObjectRoot`, `compute_fingerprint`, and `ServeClient`.
- `ContentAddress` is now a zero-allocation `Copy` struct (`nix_rs_core::derivation::ContentIngestionMethod` + `nix_rs_core::Hash`) implementing `Display` and `ContentAddress::to_nix_string()` in place of `as_raw()`.
- `RealizeConfig` gained `pub state_dir: Option<PathBuf>` (acquiring shared `<state_dir>/gc.lock` and registering substituted paths into SQLite automatically when set), and `CopyConfig` gained `pub request_timeout: Duration` (defaulting to 60s in `CopyConfig::new`).
- `parse_nix_conf_substituters` now honors explicit empty overrides (`substituters =`, `trusted-public-keys =`) and supports `?priority=N` query URLs (stripping query parameters and stably sorting by priority).
- `NarInfo::validate_file_cache_url` and `NarInfo::resolve_http_url` reject traversal (`..`, absolute paths, NUL) in `file://` caches and non-same-origin/non-HTTP(S)/credentialed SSRF URLs in HTTP(S) caches; `ssh_serve` enforces `ServeLimits` (`max_string_set_count`, `max_string_set_bytes`, `max_nar_bytes`, `max_nar_depth`, `max_nar_items`, `max_import_paths`); `daemon` enforces total session deadlines (`DaemonConfig::session_timeout`).
- Added unified `StoreLayout`, `StoreLock` (`<state_dir>/gc.lock`), `StoreDbWriter`, and CSR `StoreGraph` (`PathId(u32)`), shared with `nix-rs-build`.

Migration notes:
- Replace `nix_rs_store::StoreHash` with `nix_rs_core::Hash` (`Hash::parse_nix(None, s)`, `Hash::sha256(...)`, `Hash::from_bytes(...)`).
- The daemon previously enforced only per-operation timeouts. Its default total session deadline is now 300 seconds. Split long transfers or configure `daemon::run_with_config` with an appropriate `DaemonConfig`. Use `ServeClient::handshake_with_limits` for custom client bounds.
- Replace `ca.as_raw()` with `ca.to_nix_string()` or format `ca` via `Display`.
- Add `state_dir: None` (or `Some(state_dir)`) to `RealizeConfig` struct literals, and use `CopyConfig::new(...)` or set `request_timeout` on `CopyConfig` literals.

### Hardened `nix-rs-core` types, strict ATerm/hex codecs, and `xp-dyn-drv` 2-tuples

Previously in `nix-rs-core`:
- `Hash` and `HashAlgorithm` did not include `Blake3`.
- `derivation::ContentAlgorithm` stored two `&'static str` fields (`method`, `algorithm`).
- `derivation::Output::Fixed` was an inline struct variant (`Output::Fixed { path, algo, digest }`), making `Output` 88 bytes.
- `derivation::Input` stored `outputs: BTreeSet<String>` and `dynamic_outputs: BTreeMap<String, Input>` directly.
- `Hash::parse_nix` and ATerm fixed-output digest parsing accepted leading `'+'` signs in hex strings via `u8::from_str_radix`, `Hash::parse_nix` fell through on unknown SRI algorithm prefixes, ATerm parsing silently overwrote duplicate keys and accepted empty output names, and `DrvWithVersion("xp-dyn-drv", ...)` emitted bare `[outputs]` instead of uniform 2-tuples `(outputs, dynamic_outputs)` for entries without nested dynamic outputs.

New behavior:
- `Hash` and `HashAlgorithm` gained `Blake3` (`Hash::Blake3([u8; 32])`, `HashAlgorithm::Blake3`), `Hash::algorithm_kind() -> HashAlgorithm` was added, `HashAlgorithm` now implements `Ord`, `PartialOrd`, `Hash`, `Display`, and `FromStr`, and `Sha256Digest([u8; 32])` was added. Exhaustive matches on `Hash` or `HashAlgorithm` must handle `Blake3`.
- `derivation::ContentAlgorithm` is now a 2-byte `Copy` pair of `ContentIngestionMethod` (`Flat | Nar | Git | Text`) and `HashAlgorithm` (with `method_str()` / `algorithm_str()` helpers).
- `derivation::Output::Fixed` is now a boxed tuple variant `Output::Fixed(Box<FixedOutput>)` (shrinking `Output` to <= 32 bytes), with `Output::fixed(...)` and `Output::fixed_path() -> Option<&StorePath>` helpers.
- `derivation::Input::outputs` is now `OutputSet` (`Out | Custom(Box<BTreeSet<String>>)`), and `Input::dynamic_outputs` is `Option<Box<BTreeMap<String, Input>>>` (with `Input::out()`, `Input::single(...)`, `Input::has_dynamic_outputs()`, and `Input::dynamic_outputs_map()`).
- Strict LUT hex decoding rejects `'+'`/`'-'` signs in both `Hash::parse_nix` and ATerm digests; `Hash::parse_nix` immediately errors on unknown SRI algorithm prefixes; ATerm parsing rejects duplicate keys (`outputs`, `input_drvs`, `input.outputs`, `input.dynamic_outputs`, `input_srcs`, `env`) and empty output names; `xp-dyn-drv` ATerm parsing and serialization uniformly use 2-tuples `(outputs, dynamic_outputs)` for every `inputDrvs` node.
- `nar::encode` now uses safe `dirfd`-relative `rustix::fs` traversal (`openat(..., O_NOFOLLOW | O_NONBLOCK)` + `fstat` + `readlinkat`) and fails with `InvalidData` if a regular file grows during encoding rather than silently truncating.

Migration notes:
- Store directories previously had no explicit length bound. The compact `StorePath` stores the basename offset in a `u16`. Keep logical prefixes below 65,535 bytes or parsing returns `InvalidStoreDir`.
- Regenerate dynamic ATerms with `Derivation::serialize`. Emit a pair even for a leaf with an empty dynamic-output list. Remove duplicate fields and signed hex digits before parsing.
- Update pattern matches on `Output::Fixed { .. }` to `Output::Fixed(fixed)` or call `output.fixed_path()` when only the predetermined `StorePath` is needed.
- Construct `ContentAlgorithm` with `ContentIngestionMethod` and `HashAlgorithm` (e.g. `ContentAlgorithm::new(ContentIngestionMethod::Nar, HashAlgorithm::Sha256)`).
- Replace `Input { outputs: BTreeSet::from(["out".into()]), dynamic_outputs: BTreeMap::new() }` with `Input::out()`, check `input.has_dynamic_outputs()`, and call `input.outputs.to_btree_set()` where an owned `BTreeSet<String>` is required.

### Standalone daemon and store selection

Previously `nix-rs daemon` passed through to upstream Nix and `daemon`
aliased the local store for native metadata, copy and GC operations.
Now `nix-rs daemon` runs the Rust serve protocol. `path-info --store daemon`
and `copy --from daemon` or `--to daemon` connect to the nix-rs socket.
`store gc --store daemon` fails because the service does not expose GC.
Use `local` for direct store access, including GC. Keep upstream worker
clients on their original daemon socket. Rust callers matching
`StoreEndpoint` exhaustively must handle `Unix(PathBuf)`.

The serve endpoint now rejects dumps of unregistered paths and conflicting
imports. Register objects before export and send the original contents
when repeating an import. Split large queries into batches within the
[serve request limits](ADRs/0022-standalone-store-daemon.md).

`NIX_RS_NO_BOOTSTRAP=1` is opt-in. It supersedes shadow configuration
and requires a remote `nix-rs` for SSH copy. Unset it for bootstrap
passthrough or shadow comparisons.

### macOS native build sandbox

Previously `SandboxMode::default()` returned `Disabled` on macOS. It now returns
`DarwinSeatbelt`. Native macOS builders need an absolute executable and access
to declared inputs. A missing or rejected Seatbelt profile fails the build.
Linux continues to use `LinuxNamespaces`.

Update exhaustive Rust matches to handle `SandboxMode::DarwinSeatbelt` on all
targets. Declare dependencies explicitly and use `--sandbox-path /absolute/path`
for extra host paths. Seatbelt cannot remap different source and target names.
For trusted builds that require the old behavior, explicitly select
`SandboxMode::Disabled` or `--no-sandbox`. See
[ADR 0021](ADRs/0021-darwin-seatbelt-and-apfs.md).

### Native `nix-rs copy`, `nix-rs store gc`, `nix-rs shell`, and `nix-rs run`

Previously `nix-rs copy`, `nix-rs store gc`, `nix-rs shell`, and `nix-rs run`
always delegated to bootstrap `nix` (`Passthrough`).

- **Default `Native` dispatch for `copy` and `store gc` (`store` subsystem)**:
  - `nix-rs copy` now executes natively by default across local stores
    (`local`, `auto`, `daemon`, `local?root=DIR`, `/DIR`), `file://` binary
    caches (zstd/xz/none compression and Ed25519 signing via `?secret-key=`),
    HTTP(S) binary caches (`GET` pull with Ed25519 signature verification and
    `HEAD`/`PUT` push), and `ssh://` / `ssh-ng://` stores via the Nix
    `nix-store --serve` binary wire protocol (with optional `NIX_RS_SSH`
    transport override and `nix-rs internal serve` standalone server).
    Unsupported store schemes (such as `s3://`) and registry installables (such
    as `nixpkgs#hello`) remain in `Passthrough`.
  - `nix-rs store gc` now executes natively by default on local stores,
    discovering direct and indirect GC roots under `gcroots/`, `profiles/`, and
    `temproots/`, marking full transitive closures, and deleting unreferenced
    paths in reverse topological order with SQLite `Refs` referential-integrity
    verification. Remote `--store` URIs remain in `Passthrough`.
    `--keep-derivations` and `--keep-outputs` default to `false` unless passed
    explicitly (or via `--option`), and `--json` emits a structured GC report
    on stdout.
- **Opt-in `Native` dispatch for `shell` and `run` (`build` subsystem)**:
  - `nix-rs shell` and `nix-rs run` follow the `build` subsystem's
    `Passthrough` default and activate natively when `NIX_RS_NATIVE=build`
    (or `NIX_RS_NATIVE=shell` / `NIX_RS_NATIVE=run` /
    `NIX_RS_NATIVE=eval,fetcher,store,build`) is set, supporting default `.`,
    explicit flake references, `-f`/`--file`, `--expr`, local `.drv` targets,
    and direct store paths. Registry installables (`nixpkgs#hello`) and remote
    `--store` URLs remain `Passthrough`.
  - When `--store` is omitted and host `/nix/store` is read-only, newly
    realized outputs live under `$XDG_CACHE_HOME/nix-rs/local-store` and
    `shell`/`run` execute binaries from their resolved physical store paths.
- **Internal crate API additions**:
  - `nix_rs_store::NarInfoConfig` gained a `check_sigs: bool` field (defaulting
    to `true` in `Default::default()`). Struct literals constructing
    `NarInfoConfig` directly should include `..Default::default()` or set
    `check_sigs`.
  - `nix_rs_core::Subsystem::parse` now additionally recognizes `"gc"` (mapping
    to `Subsystem::Store`) and `"shell"` / `"run"` (mapping to
    `Subsystem::Build`).

To retain bootstrap `nix` for `copy` or `store gc`, invoke bootstrap `nix`
directly or pass an unsupported remote store scheme. See
[COMPAT_MATRIX.md](COMPAT_MATRIX.md#store-copy-and-garbage-collection) and
[ADR 0020](ADRs/0020-native-shell-run-copy-and-store-gc.md).

### End-to-end native `nix-rs build` pipeline (eval -> substituter -> sandbox -> result)

Previously, opt-in native `nix-rs build` (`NIX_RS_NATIVE=build` or
`NIX_RS_SHADOW=build`) only accepted pre-instantiated local `.drv` store paths;
flake installables, `-f`/`--file`, and `--expr` builds stayed in `Passthrough`,
binary caches were not queried prior to local sandbox builds, and omitting
`--store` attempted direct writes to `/nix/store`.

With `NIX_RS_NATIVE=build` (e.g. `NIX_RS_NATIVE=eval,fetcher,store,build`) or
`NIX_RS_SHADOW=build`, `nix-rs build` now executes the complete native pipeline
for default `.`, explicit flake installables (`.#pkg`, `path:`, `git+`,
`github:`), `-f`/`--file` (with `--arg`/`--argstr`), `--expr`, and direct
`.drv` targets (with optional `^out`/`^*` output selectors):
- **Top-down binary cache substitution**: Configured HTTP(S) binary caches
  (`nix.conf`, `NIX_CONFIG`, `--substituters`, `--extra-substituters`,
  `--trusted-public-keys`, `--extra-trusted-public-keys`, disabled with
  `--offline` or `--no-substitute`) are queried breadth-first across the
  derivation DAG before falling back to local Linux sandbox builds.
- **Unprivileged local store fallback when `--store` is omitted**: When
  `--store` is not specified and `NIX_STORE_DIR` is `/nix/store`, host
  `/nix/store` is attached strictly read-only and newly substituted or locally
  built outputs are stored and registered under
  `$XDG_CACHE_HOME/nix-rs/local-store` (never mutating host `/nix/store` or
  `/nix/var/nix/db/db.sqlite`). `result` symlinks point to the resolved
  physical store path (`/nix/store/...` when already present on the host, or
  `$XDG_CACHE_HOME/nix-rs/local-store/nix/store/...` when newly realized),
  while `--print-out-paths` and `--json` report exact canonical `/nix/store/...`
  paths matching upstream `nix build` bit-for-bit.
- **Internal crate API additions**: `nix_rs_eval::EvalArtifacts` gained a
  `git_filtered_paths: BTreeSet<StorePath>` field, and
  `nix_rs_store::RealizeReport` gained `narinfos: BTreeMap<StorePath, NarInfo>`.
  Struct literals constructing either type directly should use
  `..Default::default()` or populate the new field.

Default dispatch for the `build` subsystem remains `Passthrough`, and registry
installables (such as `nixpkgs#hello`) as well as remote `--store` URLs remain
`Passthrough` even when `NIX_RS_NATIVE=build` is set. See
[COMPAT_MATRIX.md](COMPAT_MATRIX.md#local-derivation-builds) and
[ADR 0019](ADRs/0019-end-to-end-native-build-pipeline.md).

### Native `print-dev-env` and `develop` fast-path for `direnv`

Previously `nix-rs print-dev-env` and `nix-rs develop` always delegated to
bootstrap `nix` (`Passthrough`), and `develop` was classified under the `build`
subsystem.

Both `print-dev-env` and `develop` are now classified under the `eval` subsystem
and default to `Native` dispatch for default `.`, explicit flake references
(`.#attr`, `path:`, `git+`, `github:`), `--file`/`-f`, `--expr`, local `.drv`
paths, and saved `--profile` files. Registry installables (such as
`nixpkgs#hello`) and remote `--store` URLs remain `Passthrough`.

Intentional divergences from upstream Nix:
- **Direct scrubbed `bash` / zero-subprocess fast path**: Instead of submitting
  a `-env.drv` build to `nix-daemon` and registering an output in SQLite, native
  `print-dev-env` and `develop` compute environments directly (skipping `bash`
  entirely when `stdenv`, `__structuredAttrs`, and `passAsFile` are absent, and
  running an embedded `get-env.sh` in a clean temporary directory when present)
  and cache captured environments under `$XDG_CACHE_HOME/nix-rs/dev-env/`
  (bypassed with `--no-eval-cache` or `--refresh`).
- **Non-`bash` pure derivations allowed**: Pure devShell derivations using
  `/bin/sh` without `stdenv` succeed natively instead of failing with
  `'nix develop' only works on derivations that use 'bash' as their builder`.
- **Clean `PATH` and unprivileged local materialization**: Sentinel
  `/path-not-set` entries are stripped from emitted `PATH` scripts and unchanged
  `PATH` / `XDG_DATA_DIRS` values are not duplicated on repeated sourcing. When
  inputs are materialized, substituted, or locally built outside a read-only
  `/nix/store`, they live under `$XDG_CACHE_HOME/nix-rs/local-store` (or
  `--store local?root=DIR`) and are remapped in the emitted environment.
- **Numbered `--profile` symlinks**: `--profile PATH` writes a Nix-compatible
  numbered symlink generation pointing to a cached JSON profile artifact in
  `$XDG_CACHE_HOME/nix-rs/profiles/` rather than registering a daemon GC root.

Use `nix-rs` with registry installables or invoke bootstrap `nix` directly if
you require daemon-registered `-env` outputs or `nix-daemon` GC roots. See
[COMPAT_MATRIX.md](COMPAT_MATRIX.md#development-shells-print-dev-env--develop)
and [ADR 0018](ADRs/0018-native-dev-env-and-develop.md).

### Explicit flake installables and read-only flake commands

Previously all flake installables went to bootstrap Nix. The native evaluator
now handles explicit references such as `nix-rs eval .#answer`, `path:./app#lib`,
`git+file:///repo?rev=…#value` and `github:owner/repo/rev#value`. Registry names
such as `nixpkgs#hello` still use passthrough. Use `NIX_RS_SHADOW=eval` to
compare against bootstrap Nix.

`flake show` and `flake check` keep the fetcher subsystem's passthrough
default. Set `NIX_RS_NATIVE=fetcher` or `NIX_RS_SHADOW=fetcher` to opt in.
**Native check evaluates output schemas and derivation paths only.** It
does not build checks, even when invoked without `--no-build`. It reports
this on stderr. Unknown schemas are unchecked. Use `--no-build` for shadow
comparisons. Leave the fetcher in passthrough for build-backed checks.

Native evaluation treats a v7 lock as authoritative and never updates it.
Without one it resolves explicit input URLs and follows in memory. Keep the
lock current with upstream Nix, especially for registry inputs or nested
overrides. Shadow mode runs the original arguments through upstream Nix,
which can write a lock unless given `--no-write-lock-file`.

The fetcher supports directory inputs, Git transports over file, HTTP(S)
or Git protocol, and public GitHub repositories. Git must be on PATH for
Git operations. Pinned GitHub downloads use `curl` and `tar`. SSH, submodules,
custom fetcher settings, custom flake schemas and lock editing require
upstream Nix. Unsupported options fail locally. Native evaluation uses a
stable checkout, with Git index filtering for source hashing and manifest
discovery. Other file reads can see untracked files. Logical paths are
content-addressed and may differ from temporary paths printed by lazy Nix
implementations. No source or derivation is registered in the daemon store.

### Native `--impure`, `-I`, and `--file` evaluation in `nix-rs eval`

Previously `nix-rs eval` routed `--impure` and `--file`/`-f` invocations to
bootstrap Nix in `Passthrough` mode, and `builtins.isFunction` returned `true`
for callable attribute sets (`{ __functor = ...; }`).

`nix-rs eval` now executes `--expr`, `--file`/`-f`, `--impure`, and
`-I`/`--include` evaluations natively in `nix-rs-eval` by default, including
file `import`, `scopedImport`, `<searchPath>` / `NIX_PATH` lookup (including
local `flake:` registry path entries), and the full `nixpkgs/lib` builtins
suite. `builtins.isFunction` now returns `false` for `{ __functor = ...; }`
sets to match upstream Nix exactly (`lib.isFunction` handles functors). Registry
installables (e.g. `nixpkgs#hello`) and `nix search` remain
`Passthrough`.

To verify `--impure` or `--file` evaluations against bootstrap Nix, set
`NIX_RS_SHADOW=eval` (without `eval` in `NIX_RS_NATIVE`), or invoke bootstrap
`nix eval` directly for unsupported evaluation flags or remote flake URLs.

### Opt-in native `.drv` build scheduler and Linux namespace sandbox

Previously `nix-rs build` always ran through bootstrap Nix, even when `build`
was listed in `NIX_RS_NATIVE` or `NIX_RS_SHADOW`. Those environment variables
now select the native parallel derivation DAG scheduler and Linux namespace
sandbox in `nix-rs-build` for explicit `.drv` targets (`DRV`, `DRV^out`,
`DRV^*`).

Default dispatch for the `build` subsystem remains `Passthrough`, and flake
installables (`nixpkgs#hello`, `.#pkg`), `--expr`, and `--file` builds stay in
`Passthrough` even when `NIX_RS_NATIVE=build` is set. Native local builds
support `--store local?root=DIR`, `-j`/`--max-jobs`, `--cores`,
`-k`/`--keep-going`, `--timeout`/`--max-build-time`, `--max-silent-time`,
`--no-link`, `-o`/`--out-link`, `--print-out-paths`, `--json`,
`-L`/`--print-build-logs`, `--rebuild`, `--no-sandbox`, `--keep-failed`, and
`--sandbox-path`. Remote stores, `builtin:*` builders, dynamic outputs
(`xp-dyn-drv`), and floating CA outputs return a local error in native mode.

Remove `build` from `NIX_RS_NATIVE` and `NIX_RS_SHADOW` to retain full
bootstrap `nix build` behavior. In `nix-rs-build`, `STATUS` changed from
`"passthrough"` to `"native-scheduler-sandbox"`.

See the [compatibility matrix](COMPAT_MATRIX.md#local-derivation-builds) and
[ADR 0016](ADRs/0016-derivation-dag-scheduler-and-linux-sandbox.md).

### Native pure `eval --expr` by default and expanded `Hash` / `HashAlgorithm` enums

Previously `eval --expr` defaulted to `Passthrough` (requiring `NIX_RS_NATIVE=eval`
or `NIX_RS_SHADOW=eval` to run the Rust VM), and shadow verification bypassed
expressions referencing `derivation` or `derivationStrict`.

The `eval` subsystem now defaults to `Native` for pure `eval --expr` invocations
(without `--impure`), including native `derivation` and `derivationStrict`
instantiation, string contexts, and core builtins. File installables, flake
installables, `--impure` evaluations, and `nix search` remain `Passthrough` to
bootstrap Nix. Native evaluation computes `.drv` ATerms and store paths purely in
memory without writing `.drv` files into `/nix/store`. Unsupported builtins or
flags in pure `--expr` mode return a local error rather than retrying with
bootstrap Nix. To verify pure `--expr` evaluations byte-for-byte against
bootstrap Nix, set `NIX_RS_SHADOW=eval` (and remove `eval` from `NIX_RS_NATIVE`);
for unsupported pure expressions or to register `.drv` files in the local store,
invoke bootstrap `nix eval` directly.

In `nix-rs-core`, the `Hash` and `HashAlgorithm` enums gained `Md5` and `Sha1`
variants to support `builtins.hashString`, `builtins.hashFile`, and legacy
fixed-output derivations. Exhaustive matches on `Hash` or `HashAlgorithm` must
handle `Md5` and `Sha1`.

See the [compatibility matrix](COMPAT_MATRIX.md#expression-evaluation).

### Opt-in expression evaluation (superseded by Native default above)

Previously `eval --expr` always used bootstrap Nix, even when `eval` was in
`NIX_RS_NATIVE` or `NIX_RS_SHADOW`. These settings now select the Rust VM or
byte-for-byte shadow verification for expressions. Native errors are local,
including unsupported flags and builtins. Remove `eval` from both variables
to retain full bootstrap behavior. Default dispatch is unchanged.
See the [compatibility matrix](COMPAT_MATRIX.md#expression-evaluation).

### Bytecode program metadata

Previously a Rust struct literal for `nix_rs_eval::bytecode::Program` only
specified chunks, strings, numbers and line starts. The VM also needs the
binding names of lambdas for plain output. Add `lambda_names: Default::default()`
to existing literals, or construct programs with `compile` to populate names
automatically. Existing callers of `compile` require no changes.

### Native local `path-info` and store DB reader

Previously `path-info` ran through bootstrap Nix, which could evaluate flake
installables, expressions, `--derivation` lookups, and remote binary cache
stores (`--store https://...`). The `store` subsystem now defaults to `Native`
for `path-info`, reading `/nix/var/nix/db/db.sqlite` directly via a read-only
WAL-friendly SQLite reader in `nix-rs-store`.

Local store paths, symlinks resolving into the store (such as
`/run/current-system`), `--all`, `--stdin`, `-r`/`--recursive`, `-s`/`--size`,
`-S`/`--closure-size`, `-h`/`--human-readable`, `--sigs`, `--json`,
`--json-format 1|2|3`, `--pretty`/`--no-pretty`, and local stores
(`--store auto|daemon|local|local?root=...`) are handled natively without
invoking bootstrap Nix. Flake installables (`nixpkgs#hello`), evaluation flags
(`--expr`, `--file`, `--derivation`), and remote store URLs return a local
error. Help, version, and diagnostic messages are local, and `--json` omits
upstream's deprecation warning when `--json-format` is unspecified.

For flake installables or remote binary cache queries, invoke bootstrap `nix
path-info` directly. To verify local store queries byte-for-byte against
bootstrap Nix, set `NIX_RS_SHADOW=store` (or `NIX_RS_SHADOW=path-info`) and
ensure `store` / `path-info` is not set in `NIX_RS_NATIVE`.

### Opt-in local flake metadata

Previously `flake metadata --json` always ran through bootstrap Nix, even
with `fetcher` or `flake` in `NIX_RS_NATIVE` or `NIX_RS_SHADOW`. These settings
now select a read-only local implementation or its shadow comparison. It
requires a current version 7 lock for flakes with inputs and a literal
manifest. It cannot update locks, resolve remote references, evaluate
computed attributes or register the reported source path in a store.

Remove `fetcher` and `flake` from both variables to retain bootstrap behavior.
The default dispatch remains passthrough. For shadow comparisons use
`--no-update-lock-file` to prevent bootstrap Nix from changing the fixture.

### Local derivation inspection

Previously `derivation show` ran through bootstrap Nix, which could evaluate
installables and query a store. It now reads local `.drv` files directly and
emits the version 4 JSON used by Nix 2.35. Older JSON formats, flake references,
expressions, output-to-deriver lookup, remote stores and implicit evaluation
of the current directory are unsupported. Recursive inspection requires
the referenced derivations to exist locally. Errors and help text are local.

Pass explicit derivation paths, or use bootstrap `nix derivation show` directly
for evaluation or store queries. Use `NIX_RS_SHADOW=derivation` with a
compatible Nix to compare local store files. Remove `derivation` and `drv`
from `NIX_RS_NATIVE` first because native routing takes precedence.

### Native hash and NAR commands

Previously all hash and NAR operations ran through bootstrap Nix. Now
`hash file`, `hash path`, `nar pack` and `nar dump-path` run locally by default.
They no longer consult `NIX_RS_BOOTSTRAP_NIX` in native mode. Help, version
and error text can differ. The native CLI accepts SHA-256 and SHA-512 and
supports flat and NAR ingestion. It rejects other algorithms, Git ingestion
and unsupported flags. Local operations do not require the nix-command
feature or read the bootstrap store configuration.

For other algorithms, ingestion modes or upstream-specific options, invoke
bootstrap `nix` directly. To compare supported operations with bootstrap, set
`NIX_RS_SHADOW=hash,nar` and remove those names from `NIX_RS_NATIVE`, which
takes precedence. Check the exit status before accepting streamed output.
See the [compatibility matrix](COMPAT_MATRIX.md) for details.

## v0.0.1 (Initial Baseline)

- **Added reserved subcommand `nix-rs internal ...`:** Introspection commands (`internal status`, `internal version`) are handled directly by `nix-rs` rather than forwarded to upstream `nix`.
- **Environment variables:**
  - `NIX_RS_BOOTSTRAP_NIX`: Explicit path to the pinned upstream `nix` binary used for passthrough and shadow verification.
  - `NIX_RS_NATIVE`: Comma-separated list of subsystems forced into `Native` mode (e.g., `hash,nar,path-info`).
  - `NIX_RS_SHADOW`: Comma-separated list of subsystems forced into `ShadowVerify` mode.
  - `NIX_RS_TELEMETRY`: When set to `1`, emits structured JSON timing telemetry to stderr (or the file path specified by `NIX_RS_TELEMETRY_LOG`).

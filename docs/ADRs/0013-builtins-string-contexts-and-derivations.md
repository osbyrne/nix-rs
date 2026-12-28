# ADR 0013 — Core builtins, string contexts, and native derivation instantiation

## Context

P3-04 completes pure expression evaluation in `nix-rs-eval` by adding the core
Nix `builtins` set, exact string-context propagation, path operations, and
native `derivation` / `derivationStrict` instantiation matching upstream Nix
`.drv` paths and `.outPath`s bit-for-bit.

## Decision

1. **String contexts in the VM arena (`vm/context.rs`)**:
   Each string in `vm.strings` is a `NixString { text: Arc<str>, context: StringContext }`
   where `StringContext` is a `BTreeSet<ContextElement>` (`Plain(StorePath)`,
   `Built { drv_path, output }`, `DrvDeep(StorePath)`). `Value::String(usize)`
   remains an arena index, preserving the <= 16 byte `Value` size invariant.
   String concatenation, interpolation, `toString`, `concatStringsSep`, and
   `toJSON` union contexts; equality and ordering compare `text` only; attribute
   names, `fromJSON`, `placeholder`, and path parts reject non-empty contexts.

2. **Heap-backed builtins and multi-arity currying (`vm/call.rs`, `vm/output.rs`)**:
   `Value::Partial(Builtin, usize)` indexes into an immutable `vm.partials`
   arena so builtins of any arity (including 3-argument `foldl'`) curry without
   growing `Value`. Iterative builtins (`foldl'`, `filter`, `listToAttrs`,
   `concatLists`, `removeAttrs`, `appendContext`) and nested `toJSON` (via a
   stack of `RenderState`) run on the VM's explicit work queue rather than the
   Rust call stack.

3. **Pure-memory derivation instantiation (`vm/derivation.rs`)**:
   `derivationStrict` runs as a heap-backed state machine (`DrvBuild`),
   resolving `Plain`, `Built`, and transitive `DrvDeep` closures into
   `nix_rs_core::derivation::Derivation`, computing fixed-output paths via
   `make_fixed_output_path` or input-addressed output paths via
   `Derivation::hash_modulo` + `make_store_path`, serializing canonical ATerm
   bytes, and computing `drvPath` via `make_text_path`. Instantiated
   derivations are cached in-memory in `vm.derivations` (with read-only disk
   fallback for pre-existing `.drv` paths), avoiding any dependency on
   `nix-daemon` or writes to `/nix/store`. `derivation` wraps
   `derivationStrict` lazily with `Thunk::Select` so metadata attributes like
   `.name` never force instantiation.

4. **Default `Native` dispatch for pure `eval --expr`**:
   `Subsystem::Eval` defaults to `DispatchMode::Native` in `nix-rs-cli`,
   handling pure `eval --expr` invocations directly while leaving file/flake
   installables, `--impure`, and `search` in `Passthrough`.

## Consequences

All 12 differential oracle cases (including `eval_derivation_drv_path` and
`eval_derivation_out_path`) pass 100% in default `Native`, `NIX_RS_NATIVE=eval`,
and `NIX_RS_SHADOW=eval` modes. Because `derivationStrict` does not write `.drv`
files to `/nix/store`, subsequent build commands requiring a realized `.drv` on
disk still rely on bootstrap Nix or future Phase 5 native builder support.

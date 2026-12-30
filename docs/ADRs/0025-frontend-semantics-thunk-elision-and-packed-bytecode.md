# ADR 0025 — Frontend semantics, thunk elision, and packed 32-bit bytecode

## Context

`nix-rs-eval` had a set of semantic divergences from the required Nix language surface and several performance bottlenecks:

- `__curPos` was parsed as a dedicated AST node, preventing lexical bindings from shadowing it.
- Dynamic attributes (`${"a"}`) were constant-folded into static keys, and dynamic paths were accepted in `inherit` and `let`.
- Attribute validation accepted merging `rec` sets and two explicit set definitions for the same attribute.
- Dynamic keys in `trySelect`/`hasAttr` were evaluated even when the base was not a set.
- Indented strings did not normalize `\r\n`/`\r`, lambda patterns accepted trailing commas, path lexing mishandled `//`, trailing `/`, and `~/${x}`, and right-associative `++`/`//`/`->` chains hit the recursive parser depth limit.
- The lexer re-scanned identifiers, the parser allocated scratch vectors per call, AST nodes were large, and thunks wrapped every binding including WHNF constants and lambdas.
- Bytecode instructions were an 8-byte `Op` enum with per-chunk dense vectors for code, spans, captures, and formals, inflating compiled program memory and interpretation overhead.

## Decision

### Frontend semantics and performance

- Removed `Expr::CurrentPosition`: the parser emits an ordinary identifier and the compiler emits `CurrentPosition` only for a free `__curPos` lookup (no lexical binding), so lexical bindings shadow it even under `with`.
- `Attr::Dynamic` is never resolved to a static name, regardless of literal contents; validation rejects dynamic keys in `inherit` and everywhere in `let` paths. Attribute-set merging follows namespace/explicit/recursive rules: a `rec` explicit set cannot merge with anything, a second explicit non-rec set is rejected, leaves reject redefinition, and dotted paths extend non-rec explicit sets. Errors report the later definition span.
- Dynamic keys in `TrySelect` and `HasAttr` (with a fallback) emit `CheckSetJump` before evaluating the key, short-circuiting non-set bases; set bases still evaluate keys normally.
- Indented-string decoding normalizes CRLF and CR before `min_indent`/escape decoding. Standalone expressions reject a trailing comma after a named formal. Since P8-07, file evaluation and imports accept it.
- Path lexing checks edge rules for `//`, trailing `/`, and `~/${x}` interpolation while retaining valid interpolated path forms. Apostrophes terminate path-prefix scanning (`a'/b` is `Ident(a')` followed by the absolute path `/b`) and URI schemes are validated byte-by-byte against the `[A-Za-z][A-Za-z0-9+.-]*` LUT mask (`a_b:c` and `a':b` are not URIs).
- Right-associative binary chains are folded iteratively in the parser, preserving right associativity without using recursion depth for `++`, `//`, and `->`.
- The lexer uses a single 256-byte character-class LUT and safe 8-byte SWAR scans (`run_class` with `swar_eq`/`swar_range` masks) for identifiers, spaces, path characters, and URI characters. The parser keeps `[Token; 2]` lookahead and reusable `Builder` stacks. Literal fragments decode zero-copy from source. `Node` is 24 bytes; `Pattern` lives in an `Ast` side table behind `PatternId`; `Param` is a packed tagged 8-byte value; dead `Binding.span` and `Part::Interpolation.span` were removed.

### Thunk elision and compiler lowering

- Lowering is iterative with an explicit work stack of `Task`s; frames keep per-chunk labels, captures, code, spans, and try targets, resolving labels to absolute program PCs when a frame finishes.
- Variables that are already initialized and non-volatile, WHNF constants (`Integer`, `Float`, `Uri`, constant `String`, `__curPos`), and lambdas are immediate values and do not allocate wrapper `Thunk` chunks.
- Lazy `inherit (source)` projections emit `load(source); SelectThunk(name)` and simple delayed calls with an immediate function emit the function plus a lazy argument and `ApplyThunk`, avoiding extra thunk chunks. Recursive-set bindings remain thunks where required for recursion/order.
- Recursive groups reserve all static cells before compiling right-hand sides; `__overrides` marks cells volatile and refreshes them from `Dup; SelectConst; Init`.
- Required static selects emit `SelectConst`; fallback selects emit `TrySelectConst`; has-attr emits `HasAttrConst`; current-frame local plus static required selects emit `LoadLocalSelect`.

### Packed 32-bit bytecode

- `Instr(u32)` packs an 8-bit `OpCode` in the high bits and a 24-bit argument (`type Op = Instr`); `SmallInt(i24)` inlines signed small integers and larger integers/floats are deduplicated in `Program::numbers`.
- `Capture` and `Formal` are 4-byte packed/compact descriptors. `Program` owns flat arenas `code`, `captures`, `formals`, `strings`, `numbers`, `path_constants`, `try_consts`, `local_selects`, `spans`, `lambda_names`, and `line_starts`; `Chunk` stores start/len ranges and accessors. Instruction spans are sparse RLE `(pc, offset)` pairs; `span_at` reports a zero-width range at the instruction start.
- `Frame.pc` and jump targets are absolute global program PCs. `Chunk.code_start` seeds execution for child chunks.
- Constant path fragments emit `PathConst(index)`; the VM resolves each module's path constants once into its `Module`.
- Added opcodes/superinstructions `SmallInt`, `TailCall`, `CheckSetJump`, `SelectConst`, `TrySelectConst`, `HasAttrConst`, `LoadLocalSelect`, `SelectThunk`, `ApplyThunk`, and `PathConst`. Final calls before an emitted `Return` are rewritten to `TailCall` while preserving a trailing `Return` for verifier shape checks.

## Verification

Unit tests cover all eight semantic fixes, path/URI lexer edge cases, 500-long `++`/`//`/`->` chains, packed sizes (`Instr`/`Capture`/`Formal` 4 bytes, `Node` 24 bytes), thunk elision counts, superinstruction emission, sparse span lookup, and the dynamic-key guard order. The footprint test compares compiled programs against footprints measured at parent commit `63a2cea` with identical accounting: a representative medium program drops from 7,900 to 2,964 bytes and a 100-function program drops from 421,456 to 113,912 bytes, both well over 50%. `forge build && forge test` and the differential oracle pass; the nixpkgs-lib byte-for-byte test still normalizes trailing pattern commas in a temporary copy. The [compatibility benchmark](../COMPAT_MATRIX.md#evaluation-benchmark-history) imports the pinned library directly.

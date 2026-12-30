# CLI compatibility

| Operation | Default dispatch | Supported behavior |
| --- | --- | --- |
| `hash file` | Native | One digest per path in argument order, following file symlinks. SHA-256 by default or SHA-512 via `--type`. |
| `hash path` | Native | NAR by default, or file bytes via `--mode flat`. Accepts `--type` or `--algo` and `--format sri\|base16\|nix32\|base64`. |
| `nar pack`, `nar dump-path` | Native | One path, binary NAR on stdout. The alias omits the upstream deprecation warning. |
| `derivation show` | Native | Local `.drv` files, Nix 2.35 JSON version 4. Supports multiple paths, `--stdin`, `-r` or `--recursive`, `--pretty` and `--no-pretty`. |
| `daemon` | Native | Foreground Unix store service with group access. Supports serve queries, NAR export and optional Linux same-UID imports. Upstream worker IPC, remote builds and GC are unsupported. |
| `path-info` | Native | Rust daemon (`daemon` or `unix:///path/to/socket`) or local SQLite store DB reader (`db.sqlite`, WAL read-only). Supports store paths, symlinks into `/nix/store`, `--all`, `--stdin`, `-r`/`--recursive`, `-s`/`--size`, `-S`/`--closure-size`, `-h`/`--human-readable`, `--sigs`, `--json`, `--json-format 1\|2\|3`, `--pretty`/`--no-pretty`, and local `--store` roots. |
| `flake metadata --json` | Passthrough | Opt in with `NIX_RS_NATIVE=fetcher` or `NIX_RS_SHADOW=fetcher` for local path and Git flakes with current v7 locks. |
| `eval` (`--expr`, `--file`, `--impure`, `-I`) | Native | Pure and `--impure` `--expr` and `--file`/`-f` evaluations in plain, `--json`, or `--raw` output with file `import`/`scopedImport`, `NIX_PATH`/`-I`/`<nixpkgs>` lookup, full `nixpkgs/lib` builtins, string contexts, and derivation instantiation. Registry installables and `search` remain Passthrough. |
| `eval .#attr` | Native | Explicit local, path, Git and GitHub references, v7 locks, follows and non-flake inputs. Plain, JSON, raw and `--apply`. |
| `print-dev-env`, `develop` | Native | Native devShell evaluation, local/substituter/sandbox input realization, content-addressed `dev-env` cache, `direnv`-compatible bash and `--json` output, `--profile` generations, `-c`/`--command`, build phases, and `-i`/`-k`/`-u` env filtering. Registry installables remain Passthrough. |
| `flake show`, `flake check` | Passthrough | Opt in using `NIX_RS_NATIVE=fetcher` or `NIX_RS_SHADOW=fetcher`. Native checking evaluates schemas without building. |
| `build` (`.drv`, explicit flakes, `-f`, `--expr`) | Passthrough | Opt in with `NIX_RS_NATIVE=build` (e.g. `NIX_RS_NATIVE=eval,fetcher,store,build`) or `NIX_RS_SHADOW=build` for end-to-end native evaluation, top-down HTTP/2 binary cache substitution, parallel Linux or macOS sandbox builds, and atomic `result` symlinks. Registry installables (e.g. `nixpkgs#hello`) and remote `--store` URLs remain Passthrough. |
| `shell`, `run` | Passthrough | Opt in with `NIX_RS_NATIVE=build` (or `NIX_RS_NATIVE=shell,run`). Realizes explicit flakes, apps (`apps.<sys>.<name>`), packages (`meta.mainProgram`/`pname`/`name`), `-f`/`--file`, `--expr`, `.drv`, and direct store paths, propagates `propagated-user-env-packages`, handles `-i`/`-k`/`-u`/`-c`/`--`, and preserves child exit codes. Registry installables remain Passthrough. |
| `copy` | Native | Rust daemon sockets, local stores (`local`, `local?root=DIR`, `/DIR`), `file://` binary caches, HTTP(S) binary caches (`GET` pull + `HEAD`/`PUT` push with Ed25519 signing/verification), and `ssh://`/`ssh-ng://` via Nix `nix-store --serve` wire protocol. Supports `--no-check-sigs`, `--no-recursive`, `--all`, `--stdin`, `-s`, `--derivation`, and explicit flake/file/expr installables. `s3://` and registry installables remain Passthrough. |
| `store gc` | Native | Local store GC root traversal (`gcroots/` direct & indirect, `profiles/`, `temproots/`), transitive closure marking, reverse-topological deletion with SQLite `Refs` integrity checks, `--dry-run`, `--max SIZE`, `--keep-derivations`, `--keep-outputs`, `--json`, and local `--store` roots. Remote `--store` URIs remain Passthrough. |
| Other store operations | Passthrough | Bootstrap Nix handles remaining `store ...` subcommands (such as `store verify`, `store repair`, `store optimise`). |
| Other derivation operations | Passthrough | Bootstrap Nix handles `derivation add`. |
| Other hash and NAR operations | Passthrough | Bootstrap Nix handles commands such as `hash convert` and `nar ls`. |

Both hash commands accept `--sri` (default), `--base16`, `--base32` and
`--base64`. Native results cover SHA-256 and SHA-512. MD5, SHA-1, BLAKE3,
Git ingestion and unsupported flags return an error. Native help, version and
diagnostic text are local. Global Nix configuration and feature flags do not
configure a store or gate these local operations.

Native commands accept `--flag=value` for long options that take a value.
Use `--` to end option processing. For `run`, it starts the application
arguments. For `shell` and `develop`, the command after `-c` is passed through
verbatim. Development phase names must be Bash identifiers.

Derivation inspection uses the selected logical store directory for references
and the physical store directory for recursive reads. It does
not evaluate installables or resolve output paths via the store database.
The ATerm codec preserves byte strings. JSON printing requires UTF-8.
Dynamic input nesting is limited to 64 levels.

Native `path-info` opens the local Nix SQLite database read-only (`mode=ro`,
`PRAGMA query_only = ON`, `busy_timeout`, and exponential backoff retry on
`SQLITE_BUSY`/`SQLITE_LOCKED`) and detects Determinate Nix's `provenance`
column automatically. Flake installables, `--derivation`, and remote `--store`
URLs return a local error; use bootstrap `nix` directly for those workflows.

Shadow verification compares stdout and exit status, excluding stderr. It
runs both implementations, including child commands in `develop`, `shell`
and `run`. Only use it with commands that are safe to run twice.
See [migration notes](BREAKING_CHANGES.md) for workflows using other options.

## Local flake metadata

Run these commands in a locked checkout or in a flake without inputs.

```sh
NIX_RS_NATIVE=fetcher nix-rs flake metadata --json .
NIX_RS_SHADOW=fetcher nix-rs flake metadata --json --no-update-lock-file .
```

A plain path discovers the containing Git repository. Use `path:.` for a
literal directory, including untracked files. Local `git+file://` references,
a `?dir=` subdirectory and `--pretty` are supported. Git must be on PATH for
Git references. The implementation assumes a stable source tree, ordinary
Git index entries and regular manifest and lock files. It checks declared
root input names, literal follows and common input URLs. It trusts the lock
for nested overrides, registry resolution and fetcher-specific options.
Duplicate nixpkgs suggestions go to stderr and never modify the graph.

The stock Nix 2.35 format computes a source store path without installing it.
The presence of a `lazy-trees` setting in the system nix.conf or `NIX_CONFIG`
selects Determinate Nix metadata. With lazy trees enabled, the source NAR
and store path are omitted. Use `--lazy-trees` or `--no-lazy-trees` to
explicitly select either Determinate mode. Other Nix configuration sources and remote
root flakes require passthrough.

## Expression evaluation

The native VM executes arithmetic, comparisons, lazy lists and attribute sets,
functions and patterns, recursive bindings, `with`, paths, string interpolation
with full string-context propagation, and native derivation instantiation
(`derivation`, `derivationStrict`).

Supported builtins include `import`, `scopedImport`, `findFile`, `attrNames`,
`attrValues`, `listToAttrs`, `hasAttr`, `getAttr`, `removeAttrs`, `mapAttrs`,
`intersectAttrs`, `catAttrs`, `groupBy`, `zipAttrsWith`, `functionArgs`,
`genericClosure`, `map`, `genList`, `foldl'`, `filter`, `elem`, `concatMap`,
`all`, `any`, `partition`, `sort`, `length`, `head`, `tail`, `elemAt`,
`concatLists`, `concatStringsSep`, `stringLength`, `substring`,
`replaceStrings`, `match`, `split`, `parseDrvName`, `splitVersion`,
`compareVersions`, `toString`, `toJSON`, `fromJSON`, `fromTOML`, `toXML`,
`hashString`, `hashFile`, `convertHash`, `readFile`, `readDir`, `pathExists`,
`readFileType`, `baseNameOf`, `dirOf`, `placeholder`, `derivationStrict`,
`derivation`, `toFile`, `storePath`, `getContext`, `hasContext`,
`unsafeDiscardStringContext`, `appendContext`, `seq`, `deepSeq`, `parallel`,
`tryEval`, `throw`, `abort`, `trace`, `warn`, `addErrorContext`, `add`, `sub`,
`mul`, `div`, `lessThan`, `bitAnd`, `bitOr`, `bitXor`, `ceil`, `floor`,
`typeOf`, `isNull`, `isBool`, `isInt`, `isFloat`, `isString`, `isPath`,
`isList`, `isAttrs`, `isFunction`, `getEnv`, `unsafeGetAttrPos`, `storeDir`,
`nixVersion`, `langVersion`, `nixPath`, and (in `--impure` mode)
`currentSystem`.

Plain and JSON output include a final newline. Raw strings are emitted
unchanged. Large attribute sets, derivation lists, `builtins.parallel`, and
`builtins.deepSeq` evaluate across a lazy work-stealing thread pool (set
`NIX_RS_EVAL_THREADS=1` to force single-threaded evaluation). See
[ADR 0012](ADRs/0012-lazy-stack-vm.md),
[ADR 0013](ADRs/0013-builtins-string-contexts-and-derivations.md), and
[ADR 0014](ADRs/0014-parallel-thunk-evaluation.md).

`eval --expr` and `eval --file`/`-f` (both pure and `--impure`, with `-I` and
`NIX_PATH`) run in `Native` mode by default and evaluate real `nixpkgs/lib`
natively. Set `NIX_RS_SHADOW=eval` (without `eval` in `NIX_RS_NATIVE`) to
compare native stdout and exit status against bootstrap Nix, including
derivations. Native mode reports unsupported operations locally without retrying
bootstrap Nix. Registry installables and `search` remain passthrough.

### Phase 8 expression differences

These separate `eval --json --expr` checks are outside the 12-case benchmark.
They compare the release binary with bootstrap disabled against Nix 2.36.1.
See the [migration notes](BREAKING_CHANGES.md) for rewrites. File evaluation
and imports accept a trailing comma after a named formal.

| Expression | Nix 2.36.1 | Native nix-rs 0.1.13 |
| --- | --- | --- |
| `({ x, }: x) { x = 1; }` | `1` | Syntax error |
| `let ${"k"} = 1; in k` | `1` | Dynamic name rejected |
| `{ x = 3; } // { inherit ({x=1;}) ${"x"}; }` | `{"x":1}` | Dynamic name rejected |
| `{ a = rec { x = 1; }; a.y = 2; }` | Merged | Duplicate definition |
| `{ a = { x=1; }; a = { y=2; }; }` | Merged | Duplicate definition |
| `(1).${abort "forced"} or 42` | Aborts | `42` |
| `(1) ? ${abort "forced"}` | Aborts | `false` |

## Native flakes

```sh
nix-rs eval --json .#lib.example
NIX_RS_SHADOW=eval nix-rs eval --no-write-lock-file --raw .#default.drvPath
NIX_RS_NATIVE=fetcher nix-rs flake show --json
NIX_RS_SHADOW=fetcher nix-rs flake check --no-build --no-write-lock-file
```

Installable lookup tries the host system's packages, defaultPackage and
legacyPackages before top-level outputs. Use `.#.attr` to select the top
level directly. Quoted segments can contain dots. The source driver
supports recursive self references, nested locks, root-relative follows,
`flake = false` directory inputs and `?dir=`. With `--offline`, use local
sources or previously cached pinned remote inputs.

Show and check inspect packages, checks, development shells, apps,
formatters, templates, overlays, Hydra jobs, NixOS modules and
configurations. Use `--all-systems` to inspect other systems. Unknown
outputs are listed without forcing them. JSON uses the Determinate
inventory format when the metadata detector sees a `lazy-trees` setting,
and a classic output tree otherwise. Native check skips builds. See
[limitations and migration](BREAKING_CHANGES.md) and
[ADR 0017](ADRs/0017-flake-evaluation.md).

## Development shells (`print-dev-env` & `develop`)

```sh
nix-rs print-dev-env --profile .direnv/flake-profile .
nix-rs print-dev-env --json --pretty .#default
nix-rs develop . -c cargo test
nix-rs develop --impure -f shell.nix --build
```

Native `print-dev-env` and `develop` evaluate explicit flake references (`.`,
`.#name`, `path:`, `git+`, `github:`), `-f`/`--file` (with automatic function
application and `--arg`/`--argstr`), `--expr`, local `.drv` paths, and saved
`--profile` files without invoking bootstrap `nix` or `nix-daemon`.

Flake attribute lookup checks `devShells.<system>.default`,
`devShell.<system>`, `packages.<system>.default`, and `defaultPackage.<system>`
when no fragment is specified, and `devShells.<system>.<name>`,
`packages.<system>.<name>`, `legacyPackages.<system>.<name>`, and `<name>` for
named fragments (or exact top-level attributes for `.#.attr`).

Inputs are realized via a zero-network local `/nix/store` fast path, concurrent
HTTP/2 `.narinfo` + streaming NAR substitution (`nix-rs-store`), atomic local
materialization of eval artifacts, and native Linux or macOS sandbox builds
(`nix-rs-build`) for unbuilt local input derivations. Captured environments are
cached by `(drvPath, input remaps)` hash under `$XDG_CACHE_HOME/nix-rs/dev-env/`
(disabled via `--no-eval-cache` or `--refresh`). Registry installables (e.g.
`nixpkgs#hello`) and remote `--store` URLs remain passthrough. See
[BREAKING_CHANGES.md](BREAKING_CHANGES.md) and
[ADR 0018](ADRs/0018-native-dev-env-and-develop.md).

## Local derivation builds

Run end-to-end native builds (evaluation -> binary cache substitution ->
platform sandbox -> atomic `result` symlink) with zero C++
`nix` calls:

```sh
NIX_RS_NATIVE=eval,fetcher,store,build nix-rs build
NIX_RS_NATIVE=eval,fetcher,store,build nix-rs build .#pkg^out,dev
NIX_RS_NATIVE=eval,fetcher,store,build nix-rs build --store local?root=/tmp/nix-rs-store --substituters https://cache.nixos.org .#pkg
NIX_RS_NATIVE=eval,fetcher,store,build nix-rs build -f default.nix --argstr foo bar
```

Supported targets include default `.`, explicit flake installables (`.#pkg`,
`path:`, `git+`, `github:`), `-f`/`--file`, `--expr`, and direct `.drv` paths
(with optional `^out`/`^*` output selectors). Supported flags include
`--store local?root=DIR`, `--system`, `--impure`, `--offline`,
`--no-substitute`, `--substituters`, `--extra-substituters`,
`--trusted-public-keys`, `--extra-trusted-public-keys`, `--option`, `-I`,
`--arg`, `--argstr`, `--apply`, `-j`/`--max-jobs`, `--cores`,
`-k`/`--keep-going`, `--timeout`/`--max-build-time`, `--max-silent-time`,
`--no-link`, `-o`/`--out-link`, `--print-out-paths`, `--json`,
`-L`/`--print-build-logs`, `--rebuild`, `--no-sandbox`, `--keep-failed`, and
`--sandbox-path TARGET=SOURCE`.

macOS uses [Seatbelt](ADRs/0021-darwin-seatbelt-and-apfs.md) for native builds.
Extra paths require identical source and target names. Inputs must be accessible
at their host paths. Builders receive private working and staged output paths.
The default NAR and CAS reflink policy uses APFS clonefile when supported.

On Linux, binary caches are queried top-down across the derivation DAG before
falling back to local namespace sandbox builds (`CLONE_NEWUSER`, `CLONE_NEWNS`,
`CLONE_NEWPID`, `CLONE_NEWNET`, `CLONE_NEWUTS`, `CLONE_NEWIPC`). Substituted
closures and built outputs are verified, canonicalized (`0o444`/`0o555`, mtime
`1`), published atomically, and registered in the local store's SQLite database
(`db.sqlite`, defaulting to `$XDG_CACHE_HOME/nix-rs/local-store` with read-only
host `/nix/store` backing when `--store` is omitted). Registry installables
(e.g. `nixpkgs#hello`) and remote `--store` URLs remain passthrough. See
[ADR 0016](ADRs/0016-derivation-dag-scheduler-and-linux-sandbox.md) and
[ADR 0019](ADRs/0019-end-to-end-native-build-pipeline.md).

## Standalone mode

`NIX_RS_NO_BOOTSTRAP=1` selects native implementations for every supported
operation, including explicit flakes and builds. Rows marked Passthrough
without a native implementation fail locally. Status reports the bootstrap
as disabled. See the [standalone instructions](../README.md#standalone-operation).

## Store copy and garbage collection

`nix-rs copy` and `nix-rs store gc` run in `Native` mode by default under the
`store` subsystem:

```sh
nix-rs copy --from local?root=/tmp/src --to local?root=/tmp/dst /nix/store/...-app
nix-rs copy --to "file:///tmp/cache?compression=zstd&secret-key=/path/to/key" /nix/store/...-app
nix-rs copy --from https://cache.example.org --to local?root=/tmp/dst --trusted-public-keys ... /nix/store/...-app
nix-rs copy --to ssh://builder@host /nix/store/...-app
nix-rs store gc --store local?root=/tmp/store --dry-run
nix-rs store gc --store local?root=/tmp/store --max 512M
```

`copy` transfers complete transitive closures in topological order (or single
paths with `--no-recursive`), skips paths already valid in the destination
store, verifies Ed25519 `.narinfo` signatures by default (unless
`--no-check-sigs` is passed), supports `--all`, `--stdin`, `-s`
(`--substitute-on-destination`), `--derivation`, and explicit flake/`-f`/`--expr`
installables. `ssh://` and `ssh-ng://` speak the standard Nix `nix-store --serve`
wire protocol (`0x390c9deb` / `0x5452eecb`, protocol `0x0206`) over `ssh`
(overridable via `NIX_RS_SSH`). Unsupported schemes (`s3://`) and registry
installables (`nixpkgs#hello`) stay in `Passthrough`.

`store gc` discovers live roots across `<state>/gcroots/` (both direct store
symlinks and indirect `gcroots/auto/*` symlinks pointing to external links such
as `./result`), `<state>/profiles/`, and `<state>/temproots/`, marks the full
transitive closure in SQLite, and removes unreferenced paths in reverse
topological order (grouping dead cycles into SCCs and verifying zero live
SQLite `Refs` remain before every deletion). `--dry-run` opens SQLite read-only
and never modifies files or rows; `--max SIZE` accepts `B`/`K`/`M`/`G`/`T`
suffixes and cannot be combined with `--dry-run`.

## Native `shell` and `run`

Activate via `NIX_RS_NATIVE=build` (or `NIX_RS_NATIVE=shell,run`):

```sh
NIX_RS_NATIVE=build nix-rs shell .#toolA .#toolB -c toolA --version
NIX_RS_NATIVE=build nix-rs shell -i -k HOME .#toolA --command toolA
NIX_RS_NATIVE=build nix-rs run .#my-app -- --flag value
NIX_RS_NATIVE=build nix-rs run -f default.nix -- arg1 arg2
```

`shell` realizes all requested installables (and recursively expands
`nix-support/propagated-user-env-packages`), prepends their physical `<out>/bin`
directories to `PATH`, honors `-i`/`--ignore-environment`, `-k`/`--keep`, and
`-u`/`--unset`, and executes `-c`/`--command` or `$SHELL` with inherited stdio
and exact exit code propagation.

`run` evaluates flake apps (`apps.<system>.<name>`, `defaultApp.<system>`,
realizing all derivations in `program`'s string context) and package derivations
(selecting `meta.mainProgram`, then `pname`, then Nix `parseDrvName(name)`),
forwarding arguments after `--` and propagating the child exit code. See
[BREAKING_CHANGES.md](BREAKING_CHANGES.md) and
[ADR 0020](ADRs/0020-native-shell-run-copy-and-store-gc.md).

## Evaluation benchmark history

```sh
forge build --release
python3 bench/compat_bench.py --nix-rs ./target/release/nix-rs
```

The [suite](../bench/compat_bench.py) writes one JSON report to stdout and
updates the table for the current Git commit, suite version and platform.
Redirect stdout to save the complete results, including the evaluated values,
derivation paths and errors. Use `--bootstrap-nix PATH` to select upstream Nix
and `--runs N` to change the sample count (default 3).

The first run may download a hash-pinned nixpkgs archive before measurement.
Both CLIs then evaluate offline with the flake evaluation cache disabled,
the same `NIX_PATH`, and local [flake inputs](../bench/compat/flake.nix).
Package selection targets `x86_64-linux` with empty configuration and overlays.
The suite forces native evaluation and disables bootstrap fallback in nix-rs.

Each case counts once toward `compat_pct`. JSON must match exactly after
normalizing whitespace and object key order. Derivation checks compare the
complete `.drv` store path including its 32-character hash. The nixpkgs
package score is a subset of the derivation score. Errors, timeouts and
unstable outputs count as misses. An invalid upstream baseline stops the run
before the matrix changes.

The tables show median wall time (ms), user plus system CPU time (ms) and
peak RSS (KiB) after one warm-up per CLI. Linux uses GNU `time` on PATH for
separate RSS samples to avoid inheriting Python's memory footprint. Timings
include CLI startup and exclude external daemon CPU and memory. Speedup is
Nix wall time divided by nix-rs wall time. RSS ratio is nix-rs peak RSS
divided by Nix peak RSS. Only matching results receive ratios.

<!-- compat-bench-v1 a66a50f48e80a3a2b1fde6b19df8edab93edfcef Linux-x86_64 -->
### nix-rs 0.0.20 · `a66a50f48e80` · Linux-x86_64

Suite v1 ran at 2026-12-28T17:39:20+00:00 with nix (Determinate Nix 3.26.0) 2.36.1, `nixos-27.05pre1152056.08188e722768` and 3 measured runs per case.

**Compatibility 8/12 (66.67%)** · JSON 5/5 (100.00%) · `.drv` 3/7 (42.86%) · nixpkgs `.drv` 0/4 (0.00%)

| Case | Check | Result | Nix wall / CPU / RSS | nix-rs wall / CPU / RSS | Speedup | RSS ratio |
| --- | --- | --- | ---: | ---: | ---: | ---: |
| `expr/manifest` | json | match | 43.72 / 39.11 / 40840 | 2.44 / 1.99 / 5176 | 17.912× | 0.127× |
| `expr/wrapper` | drv | match | 86.31 / 39.12 / 40832 | 2.40 / 2.05 / 5460 | 35.932× | 0.134× |
| `lib/services` | json | match | 46.11 / 41.65 / 41572 | 7.73 / 7.29 / 7708 | 5.963× | 0.185× |
| `lib/build-matrix` | json | match | 47.00 / 42.29 / 41468 | 9.64 / 9.71 / 7912 | 4.877× | 0.191× |
| `nixpkgs/versions` | json | match | 253.90 / 198.64 / 84960 | 514.62 / 589.75 / 240552 | 0.493× | 2.831× |
| `nixpkgs/hello` | drv | error | 629.88 / 562.70 / 108128 | — | — | — |
| `nixpkgs/jq` | drv | error | 606.75 / 597.17 / 108796 | — | — | — |
| `nixpkgs/ripgrep` | drv | error | 925.60 / 1219.80 / 166576 | — | — | — |
| `nixpkgs/direnv` | drv | error | 1005.71 / 1422.19 / 173924 | — | — | — |
| `flake/manifest` | drv | match | 88.61 / 41.50 / 41712 | 3.87 / 2.90 / 5828 | 22.890× | 0.140× |
| `flake/ci` | json | match | 87.34 / 40.50 / 41344 | 3.50 / 3.05 / 5684 | 24.968× | 0.137× |
| `flake/shell` | drv | match | 90.43 / 43.11 / 41728 | 3.15 / 2.82 / 6172 | 28.735× | 0.148× |
<!-- /compat-bench-v1 a66a50f48e80a3a2b1fde6b19df8edab93edfcef Linux-x86_64 -->

At `a66a50f48e80`, nix-rs read all four package names and versions correctly.
Evaluating their `.drv` paths reached `stage0-posix/hex0.nix`, where the
native evaluator could not resolve `<nix/fetchurl.nix>`. All four errors
count toward the compatibility score.

<!-- compat-bench-v1 28d551e8322a859d115c046b2b0406e87d2dfd51 Linux-x86_64 -->
### nix-rs 0.1.11 · `28d551e8322a` · Linux-x86_64

Suite v1 ran at 2026-12-30T02:43:07+00:00 with nix (Determinate Nix 3.26.0) 2.36.1, `nixos-27.05pre1152056.08188e722768` and 3 measured runs per case.

**Compatibility 12/12 (100.00%)** · JSON 5/5 (100.00%) · `.drv` 7/7 (100.00%) · nixpkgs `.drv` 4/4 (100.00%)

| Case | Check | Result | Nix wall / CPU / RSS | nix-rs wall / CPU / RSS | Speedup | RSS ratio |
| --- | --- | --- | ---: | ---: | ---: | ---: |
| `expr/manifest` | json | match | 43.91 / 39.07 / 40948 | 2.65 / 2.29 / 6300 | 16.537× | 0.154× |
| `expr/wrapper` | drv | match | 85.26 / 38.77 / 41060 | 2.87 / 2.50 / 6676 | 29.706× | 0.163× |
| `lib/services` | json | match | 45.93 / 41.64 / 41712 | 6.81 / 6.36 / 8084 | 6.747× | 0.194× |
| `lib/build-matrix` | json | match | 46.88 / 41.91 / 41476 | 9.37 / 9.36 / 8340 | 5.004× | 0.201× |
| `nixpkgs/versions` | json | match | 264.19 / 200.29 / 84692 | 154.11 / 198.26 / 79508 | 1.714× | 0.939× |
| `nixpkgs/hello` | drv | match | 609.10 / 578.55 / 108384 | 528.25 / 616.19 / 111172 | 1.153× | 1.026× |
| `nixpkgs/jq` | drv | match | 629.71 / 592.34 / 108680 | 545.93 / 608.72 / 112100 | 1.153× | 1.031× |
| `nixpkgs/ripgrep` | drv | match | 948.43 / 1204.51 / 166924 | 1132.09 / 1301.90 / 226468 | 0.838× | 1.357× |
| `nixpkgs/direnv` | drv | match | 1020.03 / 1419.02 / 173416 | 1275.68 / 1439.12 / 236228 | 0.800× | 1.362× |
| `flake/manifest` | drv | match | 87.11 / 40.54 / 41476 | 3.29 / 2.91 / 7200 | 26.519× | 0.174× |
| `flake/ci` | json | match | 87.37 / 40.63 / 41472 | 3.39 / 3.03 / 6968 | 25.766× | 0.168× |
| `flake/shell` | drv | match | 87.64 / 40.81 / 41756 | 3.81 / 3.35 / 7532 | 23.020× | 0.180× |
<!-- /compat-bench-v1 28d551e8322a859d115c046b2b0406e87d2dfd51 Linux-x86_64 -->

<!-- compat-bench-v1 7fc90f3dcf33a28945cd0d875bb4b38dee0c2007 Linux-x86_64 -->
### nix-rs 0.1.13 · `7fc90f3dcf33` · Linux-x86_64

Suite v1 ran at 2026-12-30T11:17:16+00:00 with nix (Determinate Nix 3.26.0) 2.36.1, `nixos-27.05pre1152056.08188e722768` and 3 measured runs per case.

**Compatibility 12/12 (100.00%)** · JSON 5/5 (100.00%) · `.drv` 7/7 (100.00%) · nixpkgs `.drv` 4/4 (100.00%)

| Case | Check | Result | Nix wall / CPU / RSS | nix-rs wall / CPU / RSS | Speedup | RSS ratio |
| --- | --- | --- | ---: | ---: | ---: | ---: |
| `expr/manifest` | json | match | 43.20 / 38.60 / 40824 | 2.85 / 2.45 / 6552 | 15.132× | 0.160× |
| `expr/wrapper` | drv | match | 87.78 / 40.00 / 40880 | 2.90 / 2.55 / 7072 | 30.227× | 0.173× |
| `lib/services` | json | match | 46.92 / 42.54 / 41712 | 6.78 / 6.23 / 8476 | 6.920× | 0.203× |
| `lib/build-matrix` | json | match | 47.05 / 42.20 / 41436 | 7.81 / 7.82 / 8696 | 6.027× | 0.210× |
| `nixpkgs/versions` | json | match | 255.81 / 201.34 / 84724 | 152.36 / 198.50 / 80008 | 1.679× | 0.944× |
| `nixpkgs/hello` | drv | match | 611.69 / 564.98 / 108572 | 531.44 / 641.90 / 111460 | 1.151× | 1.027× |
| `nixpkgs/jq` | drv | match | 622.37 / 582.44 / 108972 | 567.76 / 636.45 / 112472 | 1.096× | 1.032× |
| `nixpkgs/ripgrep` | drv | match | 928.27 / 1186.36 / 166216 | 1127.53 / 1279.07 / 227180 | 0.823× | 1.367× |
| `nixpkgs/direnv` | drv | match | 998.96 / 1388.19 / 173764 | 1320.64 / 1496.55 / 237064 | 0.756× | 1.364× |
| `flake/manifest` | drv | match | 87.71 / 41.11 / 41424 | 3.44 / 3.08 / 7248 | 25.474× | 0.175× |
| `flake/ci` | json | match | 89.00 / 41.42 / 41364 | 3.71 / 3.32 / 7076 | 24.016× | 0.171× |
| `flake/shell` | drv | match | 88.24 / 41.24 / 41756 | 3.81 / 3.43 / 7608 | 23.171× | 0.182× |
<!-- /compat-bench-v1 7fc90f3dcf33a28945cd0d875bb4b38dee0c2007 Linux-x86_64 -->

### Phase 8 release comparison on air

**Compatibility rose from 10/12 to 12/12.** On `nixpkgs/versions`, v0.1.13
was 3.43× as fast as v0.1.5 with 66.8% lower peak RSS, and 1.68× as fast
as upstream Nix with 5.6% lower peak RSS.

Against upstream, v0.1.13 finished faster in 10 of 12 cases and used less
memory in eight. All four package derivations used more memory than Nix.
`ripgrep` and `direnv` also took longer. Against v0.1.5, all three comparable
nixpkgs workloads improved on both metrics. The small expression, library
and flake cases used more memory, and all three flake cases took longer.

Both binaries were built with `forge build --release` and measured
sequentially with the same suite, pinned inputs and three-sample method
above. The v0.1.5 build used an archive of tag `433be283a792`. Its run
finished at 2026-12-30 11:16:22 UTC. Both missing results were Python
version errors in `mk-python-derivation.nix`. Changes are
`100 × (v0.1.13 / v0.1.5 − 1)` from the JSON medians. Negative is better.

| Case | v0.1.5 wall (ms) | v0.1.5 RSS (KiB) | Wall change | RSS change |
| --- | ---: | ---: | ---: | ---: |
| `expr/manifest` | 2.44 | 5,672 | +17.0% | +15.5% |
| `expr/wrapper` | 4.06 | 5,904 | -28.4% | +19.8% |
| `lib/services` | 7.90 | 8,212 | -14.1% | +3.2% |
| `lib/build-matrix` | 9.81 | 8,664 | -20.4% | +0.4% |
| `nixpkgs/versions` | 523.06 | 241,048 | -70.9% | -66.8% |
| `nixpkgs/hello` | 3684.74 | 329,464 | -85.6% | -66.2% |
| `nixpkgs/jq` | 4123.80 | 331,644 | -86.2% | -66.1% |
| `nixpkgs/ripgrep` | no match | — | — | — |
| `nixpkgs/direnv` | no match | — | — | — |
| `flake/manifest` | 3.13 | 6,464 | +10.0% | +12.1% |
| `flake/ci` | 3.39 | 6,528 | +9.3% | +8.4% |
| `flake/shell` | 3.48 | 6,712 | +9.3% | +13.3% |

The separate five-sample `bench/run_bench.py` run on the same release
measured 5.42 ms for tree hashing, 2.87 ms for NAR dumping, 5.00 ms for
the large attribute set and 2.60 ms for the derivation expression. These
synthetic cases do not contribute to the compatibility score.

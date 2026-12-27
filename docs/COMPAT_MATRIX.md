# CLI compatibility

| Operation | Default dispatch | Supported behavior |
| --- | --- | --- |
| `hash file` | Native | One digest per path in argument order, following file symlinks. SHA-256 by default or SHA-512 via `--type`. |
| `hash path` | Native | NAR by default, or file bytes via `--mode flat`. Accepts `--type` or `--algo` and `--format sri\|base16\|nix32\|base64`. |
| `nar pack`, `nar dump-path` | Native | One path, binary NAR on stdout. The alias omits the upstream deprecation warning. |
| `derivation show` | Native | Local `.drv` files, Nix 2.35 JSON version 4. Supports multiple paths, `--stdin`, `-r` or `--recursive`, `--pretty` and `--no-pretty`. |
| Other derivation operations | Passthrough | Bootstrap Nix handles `derivation add`. |
| Other hash and NAR operations | Passthrough | Bootstrap Nix handles commands such as `hash convert` and `nar ls`. |

Both hash commands accept `--sri` (default), `--base16`, `--base32` and
`--base64`. Native results cover SHA-256 and SHA-512. MD5, SHA-1, BLAKE3,
Git ingestion and unsupported flags return an error. Native help, version and
diagnostic text are local. Global Nix configuration and feature flags do not
configure a store or gate these local operations.

Derivation inspection uses the default `/nix/store` for references. It does
not evaluate installables or resolve output paths via the store database.
The ATerm codec preserves byte strings. JSON printing requires UTF-8.
Dynamic input nesting is limited to 64 levels.

Shadow verification compares stdout and exit status. It excludes stderr.
See [migration notes](BREAKING_CHANGES.md) for workflows using other options.

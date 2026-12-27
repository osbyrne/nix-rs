# Breaking Changes

`nix-rs` aims to be a drop-in replacement for modern Nix workflows, while explicitly allowing well-documented API/CLI changes across versions when they enable significant improvements in speed, memory, disk, or CPU efficiency.

Every breaking change must be recorded here before merge.

---

## v0.0.1 (Initial Baseline)

- **Added reserved subcommand `nix-rs internal ...`:** Introspection commands (`internal status`, `internal version`) are handled directly by `nix-rs` rather than forwarded to upstream `nix`.
- **Environment variables:**
  - `NIX_RS_BOOTSTRAP_NIX`: Explicit path to the pinned upstream `nix` binary used for passthrough and shadow verification.
  - `NIX_RS_NATIVE`: Comma-separated list of subsystems forced into `Native` mode (e.g., `hash,nar,path-info`).
  - `NIX_RS_SHADOW`: Comma-separated list of subsystems forced into `ShadowVerify` mode.
  - `NIX_RS_TELEMETRY`: When set to `1`, emits structured JSON timing telemetry to stderr (or the file path specified by `NIX_RS_TELEMETRY_LOG`).

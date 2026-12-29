export const REPO_URL = "https://github.com/osbyrne/nix-rs";
export const BENCH_HISTORY_URL = `${REPO_URL}/blob/main/bench/HISTORY.md`;
export const COMPAT_MATRIX_URL = `${REPO_URL}/blob/main/docs/COMPAT_MATRIX.md`;
export const BREAKING_CHANGES_URL = `${REPO_URL}/blob/main/docs/BREAKING_CHANGES.md`;
export const UNSAFE_AUDIT_URL = `${REPO_URL}/blob/main/docs/UNSAFE_AUDIT.md`;
export const PLAN_URL = `${REPO_URL}/blob/main/PLAN.md`;
export const RELEASES_URL = `${REPO_URL}/releases/tag/v0.1.5`;

export const HERO_METRICS = [
  { value: "7.8×–21×", label: "faster wall time (v0.1.5)" },
  { value: "~45%", label: "lower peak RSS" },
  { value: "12/12", label: "oracle .drv parity" },
  { value: "0 C++", label: "in standalone mode" },
] as const;

export interface QuickstartStep {
  readonly id: string;
  readonly step: string;
  readonly title: string;
  readonly command: string;
  readonly caption: string;
}

export const QUICKSTART_STEPS: ReadonlyArray<QuickstartStep> = [
  {
    id: "qs-status",
    step: "01",
    title: "Inspect live dispatch modes",
    command: "nix run github:osbyrne/nix-rs -- internal status",
    caption:
      "Prints the detected bootstrap Nix binary and whether each subsystem runs Native or Passthrough.",
  },
  {
    id: "qs-shadow",
    step: "02",
    title: "Shadow-verify against upstream Nix",
    command: "NIX_RS_SHADOW=eval nix run github:osbyrne/nix-rs -- eval --json .#packages",
    caption:
      "Runs native Rust and bootstrap Nix side by side, checks stdout and exit code byte-for-byte, and logs timing/RSS deltas.",
  },
  {
    id: "qs-build",
    step: "03",
    title: "Opt in to native end-to-end builds",
    command: "NIX_RS_NATIVE=build nix run github:osbyrne/nix-rs -- build .#default",
    caption:
      "Runs native eval, top-down HTTP/2 binary cache substitution, Linux namespace or macOS Seatbelt sandbox, and atomic result symlink.",
  },
  {
    id: "qs-standalone",
    step: "04",
    title: "Drop C++ Nix completely",
    command: "NIX_RS_NO_BOOTSTRAP=1 nix-rs eval --expr '1 + 2'",
    caption:
      "Disables bootstrap discovery and passthrough entirely. Unsupported commands fail locally instead of shelling out to Nix.",
  },
];

export interface BenchmarkCase {
  readonly id: string;
  readonly label: string;
  readonly check: string;
  readonly status: "match" | "error";
  readonly nixWallMs: number;
  readonly nixCpuMs: number;
  readonly nixRssKb: number;
  readonly rsWallMs: number | null;
  readonly rsCpuMs: number | null;
  readonly rsRssKb: number | null;
  readonly speedup: number | null;
  readonly rssRatio: number | null;
  readonly note?: string;
}

export const CORE_BENCHMARKS: ReadonlyArray<BenchmarkCase> = [
  {
    id: "eval_pure_derivations",
    label: "eval_pure_derivations",
    check: "40 .drv paths",
    status: "match",
    nixWallMs: 43.01,
    nixCpuMs: 38.15,
    nixRssKb: 40360,
    rsWallMs: 2.05,
    rsCpuMs: 1.74,
    rsRssKb: 21300,
    speedup: 20.98,
    rssRatio: 0.528,
  },
  {
    id: "nar_dump_tree",
    label: "nar_dump_tree",
    check: "200-file NAR stream",
    status: "match",
    nixWallMs: 42.88,
    nixCpuMs: 37.29,
    nixRssKb: 38520,
    rsWallMs: 3.06,
    rsCpuMs: 2.75,
    rsRssKb: 21172,
    speedup: 14.013,
    rssRatio: 0.55,
  },
  {
    id: "hash_fixture_tree",
    label: "hash_fixture_tree",
    check: "200-file SHA-256 SRI",
    status: "match",
    nixWallMs: 44.31,
    nixCpuMs: 38.67,
    nixRssKb: 38604,
    rsWallMs: 5.67,
    rsCpuMs: 5.39,
    rsRssKb: 21172,
    speedup: 7.815,
    rssRatio: 0.548,
  },
  {
    id: "eval_heavy_attrset",
    label: "eval_heavy_attrset",
    check: "1,500-key attrset",
    status: "match",
    nixWallMs: 43.64,
    nixCpuMs: 39.11,
    nixRssKb: 40896,
    rsWallMs: 5.59,
    rsCpuMs: 10.14,
    rsRssKb: 21300,
    speedup: 7.807,
    rssRatio: 0.521,
  },
];

export const COMPAT_BENCHMARKS: ReadonlyArray<BenchmarkCase> = [
  {
    id: "expr/manifest",
    label: "expr/manifest",
    check: "json",
    status: "match",
    nixWallMs: 43.72,
    nixCpuMs: 39.11,
    nixRssKb: 40840,
    rsWallMs: 2.44,
    rsCpuMs: 1.99,
    rsRssKb: 5176,
    speedup: 17.912,
    rssRatio: 0.127,
  },
  {
    id: "expr/wrapper",
    label: "expr/wrapper",
    check: "drv",
    status: "match",
    nixWallMs: 86.31,
    nixCpuMs: 39.12,
    nixRssKb: 40832,
    rsWallMs: 2.4,
    rsCpuMs: 2.05,
    rsRssKb: 5460,
    speedup: 35.932,
    rssRatio: 0.134,
  },
  {
    id: "lib/services",
    label: "lib/services",
    check: "json",
    status: "match",
    nixWallMs: 46.11,
    nixCpuMs: 41.65,
    nixRssKb: 41572,
    rsWallMs: 7.73,
    rsCpuMs: 7.29,
    rsRssKb: 7708,
    speedup: 5.963,
    rssRatio: 0.185,
  },
  {
    id: "lib/build-matrix",
    label: "lib/build-matrix",
    check: "json",
    status: "match",
    nixWallMs: 47.0,
    nixCpuMs: 42.29,
    nixRssKb: 41468,
    rsWallMs: 9.64,
    rsCpuMs: 9.71,
    rsRssKb: 7912,
    speedup: 4.877,
    rssRatio: 0.191,
  },
  {
    id: "nixpkgs/versions",
    label: "nixpkgs/versions",
    check: "json",
    status: "match",
    nixWallMs: 253.9,
    nixCpuMs: 198.64,
    nixRssKb: 84960,
    rsWallMs: 514.62,
    rsCpuMs: 589.75,
    rsRssKb: 240552,
    speedup: 0.493,
    rssRatio: 2.831,
    note: "Recorded regression at a66a50f48e80; optimization target for full nixpkgs eval.",
  },
  {
    id: "nixpkgs/hello",
    label: "nixpkgs/hello",
    check: "drv",
    status: "error",
    nixWallMs: 629.88,
    nixCpuMs: 562.7,
    nixRssKb: 108128,
    rsWallMs: null,
    rsCpuMs: null,
    rsRssKb: null,
    speedup: null,
    rssRatio: null,
    note: "Missed at a66a50f48e80: could not resolve <nix/fetchurl.nix> in stage0-posix/hex0.nix.",
  },
  {
    id: "nixpkgs/jq",
    label: "nixpkgs/jq",
    check: "drv",
    status: "error",
    nixWallMs: 606.75,
    nixCpuMs: 597.17,
    nixRssKb: 108796,
    rsWallMs: null,
    rsCpuMs: null,
    rsRssKb: null,
    speedup: null,
    rssRatio: null,
    note: "Missed at a66a50f48e80: could not resolve <nix/fetchurl.nix> in stage0-posix/hex0.nix.",
  },
  {
    id: "nixpkgs/ripgrep",
    label: "nixpkgs/ripgrep",
    check: "drv",
    status: "error",
    nixWallMs: 925.6,
    nixCpuMs: 1219.8,
    nixRssKb: 166576,
    rsWallMs: null,
    rsCpuMs: null,
    rsRssKb: null,
    speedup: null,
    rssRatio: null,
    note: "Missed at a66a50f48e80: could not resolve <nix/fetchurl.nix> in stage0-posix/hex0.nix.",
  },
  {
    id: "nixpkgs/direnv",
    label: "nixpkgs/direnv",
    check: "drv",
    status: "error",
    nixWallMs: 1005.71,
    nixCpuMs: 1422.19,
    nixRssKb: 173924,
    rsWallMs: null,
    rsCpuMs: null,
    rsRssKb: null,
    speedup: null,
    rssRatio: null,
    note: "Missed at a66a50f48e80: could not resolve <nix/fetchurl.nix> in stage0-posix/hex0.nix.",
  },
  {
    id: "flake/manifest",
    label: "flake/manifest",
    check: "drv",
    status: "match",
    nixWallMs: 88.61,
    nixCpuMs: 41.5,
    nixRssKb: 41712,
    rsWallMs: 3.87,
    rsCpuMs: 2.9,
    rsRssKb: 5828,
    speedup: 22.89,
    rssRatio: 0.14,
  },
  {
    id: "flake/ci",
    label: "flake/ci",
    check: "json",
    status: "match",
    nixWallMs: 87.34,
    nixCpuMs: 40.5,
    nixRssKb: 41344,
    rsWallMs: 3.5,
    rsCpuMs: 3.05,
    rsRssKb: 5684,
    speedup: 24.968,
    rssRatio: 0.137,
  },
  {
    id: "flake/shell",
    label: "flake/shell",
    check: "drv",
    status: "match",
    nixWallMs: 90.43,
    nixCpuMs: 43.11,
    nixRssKb: 41728,
    rsWallMs: 3.15,
    rsCpuMs: 2.82,
    rsRssKb: 6172,
    speedup: 28.735,
    rssRatio: 0.148,
  },
];

export interface PainPoint {
  readonly id: string;
  readonly index: string;
  readonly pain: string;
  readonly cause: string;
  readonly fix: string;
  readonly source: string;
  readonly nixLabel: string;
  readonly rsLabel: string;
  readonly speedupBadge: string;
  readonly rssBadge: string;
  readonly nixValue: number;
  readonly rsValue: number;
  readonly unit: string;
}

export const PAIN_POINTS: ReadonlyArray<PainPoint> = [
  {
    id: "eval-gc",
    index: "01",
    pain: "Single-threaded eval & Boehm GC RAM bloat",
    cause: "libexpr walks ASTs on one thread with conservative GC and C++ stack-overflow risk.",
    fix: "Bytecode VM with sharded lock-free arenas, atomic thunks, and a work-stealing pool (NIX_RS_EVAL_THREADS).",
    source: "run_bench.py · v0.1.5 (eval_pure_derivations)",
    nixLabel: "Nix 2.36.1",
    rsLabel: "nix-rs 0.1.5",
    speedupBadge: "20.98× faster",
    rssBadge: "0.528× RSS (−47%)",
    nixValue: 43.01,
    rsValue: 2.05,
    unit: "ms",
  },
  {
    id: "git-copy",
    index: "02",
    pain: "Whole-tree Git copying & slow source hashing",
    cause:
      "Flake commands routinely copy and hash entire working trees before evaluating a single file.",
    fix: "Parallel .gitignore-aware walker plus LazyTree virtual filesystem hashing only referenced subpaths.",
    source: "compat_bench.py · suite v1 (flake/manifest)",
    nixLabel: "Nix 2.36.1",
    rsLabel: "nix-rs a66a50f",
    speedupBadge: "22.89× faster",
    rssBadge: "0.140× RSS (−86%)",
    nixValue: 88.61,
    rsValue: 3.87,
    unit: "ms",
  },
  {
    id: "nar-io",
    index: "03",
    pain: "NAR serialization & store I/O overhead",
    cause:
      "Sequential archive encoding, decompression, and file writes stall hashing and cache unpacks.",
    fix: "Streaming zero-copy NAR codec, async HTTP/2 .narinfo pools, and FastCDC/BLAKE3 chunked CAS with reflinks.",
    source: "run_bench.py · v0.1.5 (nar_dump_tree)",
    nixLabel: "Nix 2.36.1",
    rsLabel: "nix-rs 0.1.5",
    speedupBadge: "14.01× faster",
    rssBadge: "0.550× RSS (−45%)",
    nixValue: 42.88,
    rsValue: 3.06,
    unit: "ms",
  },
  {
    id: "sqlite-busy",
    index: "04",
    pain: "SQLITE_BUSY lock contention under direnv",
    cause:
      "Parallel shells and builds fight Nix's SQLite write lock and repeatedly invoke daemon -env derivations.",
    fix: "Read-only WAL pool with backoff retry, content-addressed dev-env cache, and zero-subprocess fast path.",
    source: "compat_bench.py · suite v1 (flake/shell)",
    nixLabel: "Nix 2.36.1",
    rsLabel: "nix-rs a66a50f",
    speedupBadge: "28.74× faster",
    rssBadge: "0.148× RSS (−85%)",
    nixValue: 90.43,
    rsValue: 3.15,
    unit: "ms",
  },
  {
    id: "cpp-daemon",
    index: "05",
    pain: "Heavy C++ daemon & build complexity",
    cause: "Long-lived C++ worker IPC, LLVM/Boehm toolchains, and monolithic store coupling.",
    fix: "Standalone 6-crate Rust binary (NIX_RS_NO_BOOTSTRAP=1), Linux namespaces, macOS Seatbelt, and group-scoped Unix daemon.",
    source: "bench/HISTORY.md · v0.0.1 → v0.1.5 (eval_heavy_attrset)",
    nixLabel: "v0.0.1 passthrough",
    rsLabel: "v0.1.5 native",
    speedupBadge: "7.81× faster",
    rssBadge: "0.521× RSS (−48%)",
    nixValue: 44.65,
    rsValue: 5.59,
    unit: "ms",
  },
];

export const REPRODUCE_SNIPPET = `# 1. Build nix-rs (forge build --release is preferred when installed)
cargo build --release

# 2. Verify 12/12 bit-for-bit oracle parity against Determinate Nix 3.26.0 / 2.36.1
python3 oracle/differential.py --nix-rs ./target/release/nix-rs

# 3. Reproduce the v0.1.5 core microbenchmarks (5 measured runs, warm-up excluded)
python3 bench/run_bench.py --nix-rs ./target/release/nix-rs --label v0.1.5

# 4. Reproduce the pinned nixpkgs/flake compatibility suite (nixos-27.05pre1152056)
python3 bench/compat_bench.py --nix-rs ./target/release/nix-rs`;

export type DispatchMode = "Native" | "Opt-in Native" | "Passthrough";

export interface CompatRow {
  readonly command: string;
  readonly mode: DispatchMode;
  readonly subsystem: string;
  readonly activation: string;
  readonly flags: string;
  readonly notes: string;
}

export const COMPAT_ROWS: ReadonlyArray<CompatRow> = [
  {
    command: "hash file",
    mode: "Native",
    subsystem: "hash",
    activation: "Default",
    flags: "--type sha256|sha512, --sri, --base16, --base32, --base64",
    notes: "Follows file symlinks; one digest per path in argument order.",
  },
  {
    command: "hash path",
    mode: "Native",
    subsystem: "hash",
    activation: "Default",
    flags: "--mode flat|nar, --type/--algo, --format sri | base16 | nix32 | base64",
    notes: "SHA-256 and SHA-512; MD5/SHA-1/BLAKE3 and Git ingestion error locally.",
  },
  {
    command: "nar pack / dump-path",
    mode: "Native",
    subsystem: "nar",
    activation: "Default",
    flags: "Single path, binary NAR stream on stdout",
    notes: "dump-path alias omits upstream's deprecation warning.",
  },
  {
    command: "derivation show",
    mode: "Native",
    subsystem: "derivation",
    activation: "Default",
    flags: "--stdin, -r/--recursive, --pretty, --no-pretty",
    notes: "Reads local .drv files; emits Nix 2.35 JSON version 4.",
  },
  {
    command: "path-info",
    mode: "Native",
    subsystem: "store",
    activation: "Default",
    flags: "--all, --stdin, -r, -s, -S, -h, --sigs, --json, --json-format 1|2|3, --store",
    notes: "WAL read-only SQLite pool or nix-rs daemon; auto-detects Determinate provenance.",
  },
  {
    command: "eval (--expr / --file / .#attr)",
    mode: "Native",
    subsystem: "eval",
    activation: "Default",
    flags: "--expr, --file/-f, --impure, -I, --json, --raw, --apply, path/git/github refs",
    notes: "Full nixpkgs/lib builtins, parallel thunks, string contexts, .drv instantiation.",
  },
  {
    command: "print-dev-env / develop",
    mode: "Native",
    subsystem: "eval",
    activation: "Default",
    flags: "--json, --pretty, --profile, -c/--command, -i/-k/-u, --build, --refresh",
    notes: "direnv-compatible bash output, content-addressed cache, zero-subprocess fast path.",
  },
  {
    command: "copy",
    mode: "Native",
    subsystem: "store",
    activation: "Default",
    flags: "--from, --to, --no-check-sigs, --no-recursive, --all, --stdin, -s, --derivation",
    notes: "Local, daemon, file://, HTTP(S) Ed25519, ssh:// and ssh-ng:// wire protocol.",
  },
  {
    command: "store gc",
    mode: "Native",
    subsystem: "store",
    activation: "Default",
    flags: "--dry-run, --max SIZE, --keep-derivations, --keep-outputs, --json, --store",
    notes: "Direct/indirect/profile/temproot traversal with SQLite Refs integrity checks.",
  },
  {
    command: "daemon",
    mode: "Native",
    subsystem: "store",
    activation: "Default",
    flags: "--store, --socket, --write (Linux same-UID imports only)",
    notes: "Group-scoped Unix socket service (0750 dir / 0660 socket). Read-only by default.",
  },
  {
    command: "flake metadata --json",
    mode: "Opt-in Native",
    subsystem: "fetcher",
    activation: "NIX_RS_NATIVE=fetcher",
    flags: "--no-update-lock-file, --pretty, --lazy-trees, --no-lazy-trees, ?dir=",
    notes: "Local path and Git flakes with v7 locks; supports Determinate metadata format.",
  },
  {
    command: "flake show / check",
    mode: "Opt-in Native",
    subsystem: "fetcher",
    activation: "NIX_RS_NATIVE=fetcher",
    flags: "--json, --all-systems, --no-build, --no-write-lock-file",
    notes: "Evaluates schemas and .drv paths only; native check never builds derivations.",
  },
  {
    command: "build",
    mode: "Opt-in Native",
    subsystem: "build",
    activation: "NIX_RS_NATIVE=build",
    flags: ".drv, explicit flakes, -f, --expr, ^out/*, --store, -j, --cores, -k, -L, --no-sandbox",
    notes: "Top-down HTTP/2 substitution + Linux namespaces or macOS Seatbelt sandbox.",
  },
  {
    command: "shell / run",
    mode: "Opt-in Native",
    subsystem: "build",
    activation: "NIX_RS_NATIVE=build",
    flags: "-i, -k, -u, -c/--command, --, apps.<sys>.<name>, meta.mainProgram",
    notes: "Also activatable via NIX_RS_NATIVE=shell,run. Preserves child exit codes.",
  },
  {
    command: "registry installables / search",
    mode: "Passthrough",
    subsystem: "eval / build",
    activation: "Bootstrap Nix",
    flags: "e.g. nixpkgs#hello, nix search",
    notes: "Delegates to pinned bootstrap Nix unless NIX_RS_NO_BOOTSTRAP=1 is set.",
  },
  {
    command: "other store / drv / hash / nar",
    mode: "Passthrough",
    subsystem: "mixed",
    activation: "Bootstrap Nix",
    flags: "store verify/repair/optimise, derivation add, hash convert, nar ls, s3://",
    notes: "Unimplemented subcommands stay on bootstrap Nix until passing ShadowVerify.",
  },
];

export interface EcosystemItem {
  readonly name: string;
  readonly status: string;
  readonly detail: string;
}

export const ECOSYSTEM_COMPAT: ReadonlyArray<EcosystemItem> = [
  {
    name: "direnv / nix-direnv",
    status: "Native",
    detail:
      "print-dev-env and develop emit direnv-compatible bash with numbered --profile generations and content-addressed caching.",
  },
  {
    name: "Determinate Nix",
    status: "Verified",
    detail:
      "Benchmarked and oracle-tested against Determinate Nix 3.26.0 (2.36.1); detects provenance column and lazy-trees metadata.",
  },
  {
    name: "nix-darwin (macOS)",
    status: "Native Sandbox",
    detail:
      "Deny-by-default Seatbelt profile with zero unsafe code plus APFS fclonefileat deduplication via safe rustix.",
  },
  {
    name: "NixOS (Linux)",
    status: "Primary Host",
    detail:
      "Full namespace sandbox (user, mount, pid, net, uts, ipc), pivot_root, loopback-only net, and nix-free isolated test harness.",
  },
];

export interface StranglerStage {
  readonly mode: string;
  readonly badge: string;
  readonly trigger: string;
  readonly description: string;
}

export const STRANGLER_STAGES: ReadonlyArray<StranglerStage> = [
  {
    mode: "Passthrough",
    badge: "01 · Safe fallback",
    trigger: "Default for unmigrated ops",
    description:
      "Forwards cleanly to the pinned bootstrap nix binary so nix-rs is usable from day one without breaking host workflows.",
  },
  {
    mode: "ShadowVerify",
    badge: "02 · Differential gate",
    trigger: "NIX_RS_SHADOW=<subsystem>",
    description:
      "Runs native Rust and bootstrap Nix together, compares stdout and exit code byte-for-byte, and records timing and peak RSS deltas.",
  },
  {
    mode: "Native",
    badge: "03 · Zero C++ path",
    trigger: "Default or NIX_RS_NATIVE=<subsys>",
    description:
      "Executes directly in Rust. Flipping default requires zero oracle regressions and measurable benchmark wins; NIX_RS_NO_BOOTSTRAP=1 enforces this globally.",
  },
];

export interface CrateInfo {
  readonly name: string;
  readonly srcLoc: string;
  readonly unsafeStatus: string;
  readonly unsafeCount: string;
  readonly role: string;
}

export const CRATES: ReadonlyArray<CrateInfo> = [
  {
    name: "nix-rs-core",
    srcLoc: "2,236",
    unsafeStatus: "#![forbid(unsafe_code)]",
    unsafeCount: "0",
    role: "Store paths, nixbase32, SHA-256/512/MD5/SHA-1, streaming NAR codec, .drv ATerm.",
  },
  {
    name: "nix-rs-fetcher",
    srcLoc: "1,665",
    unsafeStatus: "#![forbid(unsafe_code)]",
    unsafeCount: "0",
    role: "Parallel .gitignore walker, LazyTree on-demand hashing, v7 flake lock graph.",
  },
  {
    name: "nix-rs-cli",
    srcLoc: "8,909",
    unsafeStatus: "#![forbid(unsafe_code)]",
    unsafeCount: "0",
    role: "Strangler Fig router, shadow verifier, telemetry, user-facing subcommands.",
  },
  {
    name: "nix-rs-store",
    srcLoc: "10,025",
    unsafeStatus: "#![forbid(unsafe_code)] (lib)",
    unsafeCount: "0 src*",
    role: "WAL SQLite reader, HTTP/2 .narinfo pool, parallel NAR unpack, FastCDC CAS, daemon, copy, GC.",
  },
  {
    name: "nix-rs-eval",
    srcLoc: "14,711",
    unsafeStatus: "18 pure modules forbid",
    unsafeCount: "25",
    role: "Lexer, parser, bytecode VM, sharded lock-free arena, atomic thunks, builtins.",
  },
  {
    name: "nix-rs-build",
    srcLoc: "4,767",
    unsafeStatus: "7 pure modules forbid",
    unsafeCount: "7",
    role: "DAG scheduler, Linux namespaces sandbox, macOS Seatbelt sandbox, rusage telemetry.",
  },
];

export const KNOWN_GAPS: ReadonlyArray<{ readonly label: string; readonly detail: string }> = [
  {
    label: "Registry installables & search",
    detail:
      "Shorthand references like nixpkgs#hello and nix search still require bootstrap Nix (or explicit path:/git+/github: URLs).",
  },
  {
    label: "Remote store URIs & S3",
    detail:
      "Remote --store URLs for build/shell/run/store gc and s3:// copy targets remain Passthrough; nix-rs daemon is read-only by default (same-UID Linux imports only with --write).",
  },
  {
    label: "Upstream worker IPC & lock writing",
    detail:
      "Legacy nix-daemon worker protocol, remote builds, flake lock mutation, SSH git sources, submodules, and dynamic/floating-CA builds are not native yet.",
  },
  {
    label: "Full nixpkgs .drv parity & speed",
    detail:
      "In compat_bench suite v1 (a66a50f48e80), 8/12 cases match (5/5 JSON, 3/7 .drv). Four nixpkgs packages hit missing <nix/fetchurl.nix> in stage0-posix/hex0.nix (resolved for devShell corepkgs in later commits; suite re-run pending), and nixpkgs/versions ran at 0.493× / 2.831× RSS.",
  },
  {
    label: "Build-backed flake check & legacy commands",
    detail:
      "Native flake check evaluates schemas only without building. store verify/repair/optimise, derivation add, hash convert, and nar ls remain Passthrough.",
  },
];

export const FLAKE_SNIPPET = `{
  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixpkgs-unstable";
    nix-rs = {
      url = "github:osbyrne/nix-rs";
      inputs.nixpkgs.follows = "nixpkgs";
    };
  };

  outputs = { nixpkgs, nix-rs, ... }: {
    devShells.x86_64-linux.default =
      nixpkgs.legacyPackages.x86_64-linux.mkShell {
        packages = [ nix-rs.packages.x86_64-linux.default ];
      };
  };
}`;

export const DIRENV_SNIPPET = `# .envrc (drop-in fast devShell caching with nix-rs)
watch_file flake.nix flake.lock
if command -v nix-rs >/dev/null 2>&1; then
  eval "$(nix-rs print-dev-env --profile .direnv/flake-profile .)"
else
  use flake
fi`;

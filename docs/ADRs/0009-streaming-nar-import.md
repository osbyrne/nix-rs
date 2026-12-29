# ADR 0009 — Verified streaming NAR imports

## Context

The signed fields of a binary cache record include the complete NAR hash
and size. The downloader can only check the hash after receiving the last
byte. Large store objects can exceed available RAM.

## Decision

Call `nix_rs_store::unpack_nar` with a blocking reader, verified `NarInfo`,
a trusted physical store directory and a sharing policy. A decoder thread
feeds 128 KiB blocks into a bounded queue. It limits the zstd window or xz
decoder memory to 128 MiB, checks the exact decompressed length and reads
through the codec trailer to EOF. It also checks FileSize and SHA-256
FileHash when present. Uncompressed input is supported too.

The caller hashes every uncompressed block with SHA-256 before passing it
to the canonical event decoder in `nix-rs-core`. The decoder validates
entry ordering, names, padding and framing. The caller creates directories
and symlinks in traversal order. Two file workers have separate bounded
queues. Each receives up to one block with the job and any remaining bytes
through a bounded channel. Backpressure reaches the input reader.

File size and a prefix select a worker. Each worker tracks the last 4,096
distinct SHA-256 and executable-bit pairs in this import. A small duplicate
can skip the write. A larger file streams directly into its final position
in the tree and can be coalesced once its digest is known. The default
reflink policy uses Linux FICLONE or macOS clonefile. Hardlinking requires
explicit selection because it shares an inode. Both policies fall back to
independent copies. Sharing can also be disabled.

## Publication

Create a private staging directory inside the store. Its publishable child
is the object being restored, which can be a directory, regular file or
symlink. Each worker may also use a temporary sibling while sharing streamed
duplicates, as described in [ADR 0021](0021-darwin-seatbelt-and-apfs.md).
No compressed or uncompressed archive file is created. Wait for
all workers and verify NarHash before renaming the object to its signed
base name with exclusive rename. A concurrent winner keeps its object.
On error the staging directory and its contents are dropped.

The caller supplies transport timeouts and handles store registration,
reference checks and store metadata normalization. This API leaves CLI
dispatch unchanged.

## Measurement

Run `forge test --release -p nix-rs-store --test unpack -- --ignored --nocapture`.
Set `TMPDIR` to select the filesystem. The benchmark generates 128 MiB of
distinct, compressible file data in 512 small files and 96 large files.
It alternates five fresh processes per method and codec. Both methods check
SHA-256 and write a tree with sharing disabled. The baseline preallocates
the full NAR, decompresses, verifies and restores it sequentially. Every
sample re-encodes and verifies its output outside the timed interval.

On `air` (Linux x86-64, Core i5-5350U, Btrfs), with `TMPDIR="$PWD/target"`,
the median wall times and median per-process peak RSS were as follows.

| Codec | Buffered time | Streaming time | Buffered RSS | Streaming RSS |
| --- | ---: | ---: | ---: | ---: |
| zstd | 630.990 ms | 507.926 ms | 135,408 KiB | 6,028 KiB |
| xz | 865.853 ms | 528.115 ms | 135,532 KiB | 6,008 KiB |

These figures cover local unpacking of the synthetic archive. Network
latency, durable sync and database registration are outside the measurement.

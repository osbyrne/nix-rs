# ADR 0029 — Hash and scan each staged output in one NAR pass

Accepted for Phase 8. This expands [ADR 0023](0023-build-scheduling-and-publication.md).

## Context

A separate reader for references duplicates I/O and can miss hashes in entry
names and symlink targets. Registration needs the length, SHA-256 and
references of the same canonical bytes.

## Decision

After canonicalization, send `nar::encode` through `RefScanSink` to the
SHA-256 writer. Count bytes and look for the 32-byte Nix base32 hash parts
of the input closure and declared outputs. Carry the last 31 bytes across
writes so every split is covered. Record all candidates sharing a hit and
remove that key from the search.

Reuse SHA-256 for recursive SHA-256 outputs. For another recursive digest,
tee the whole stream to a second hasher. For flat outputs, require a
non-executable regular file and tee only the payload range beginning at
`nar::FLAT_CONTENTS_OFFSET`.

## Consequences

Memory scales with candidate paths and hits, independent of output size.
A bare candidate hash anywhere in the archive counts as a reference.
Reject policy violations, references in fixed outputs and digest mismatches
before publication. A competing destination still needs its own verification.
Tests cover names and link targets, writes of 1 through 64 bytes, and both
digests against an independently buffered NAR.

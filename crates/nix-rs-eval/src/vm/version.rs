//! Nix version splitting, version comparison, and derivation name parsing.

use std::cmp::Ordering;

/// Split a version string into components matching Nix's `builtins.splitVersion`.
///
/// Separators `.` and `-` are discarded. Consecutive ASCII digits form one
/// component, and consecutive non-digit non-separator characters form another.
pub(super) fn split_version(version: &str) -> Vec<&str> {
    let bytes = version.as_bytes();
    let mut parts = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        while i < bytes.len() && (bytes[i] == b'.' || bytes[i] == b'-') {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        let start = i;
        if bytes[i].is_ascii_digit() {
            while i < bytes.len() && bytes[i].is_ascii_digit() {
                i += 1;
            }
        } else {
            while i < bytes.len()
                && !bytes[i].is_ascii_digit()
                && bytes[i] != b'.'
                && bytes[i] != b'-'
            {
                i += 1;
            }
        }
        parts.push(&version[start..i]);
    }
    parts
}

fn compare_component(a: &str, b: &str) -> Ordering {
    if a == b {
        return Ordering::Equal;
    }
    if a == "pre" {
        return Ordering::Less;
    }
    if b == "pre" {
        return Ordering::Greater;
    }
    let a_int = !a.is_empty() && a.bytes().all(|c| c.is_ascii_digit());
    let b_int = !b.is_empty() && b.bytes().all(|c| c.is_ascii_digit());
    if a_int && b_int {
        let a_trim = a.trim_start_matches('0');
        let b_trim = b.trim_start_matches('0');
        return a_trim
            .len()
            .cmp(&b_trim.len())
            .then_with(|| a_trim.cmp(b_trim));
    }
    if a_int {
        return Ordering::Greater;
    }
    if b_int {
        return Ordering::Less;
    }
    a.cmp(b)
}

/// Compare two Nix version strings, returning `-1`, `0`, or `1`.
pub(super) fn compare_versions(v1: &str, v2: &str) -> i64 {
    let p1 = split_version(v1);
    let p2 = split_version(v2);
    let len = p1.len().max(p2.len());
    for i in 0..len {
        let a = p1.get(i).copied().unwrap_or("");
        let b = p2.get(i).copied().unwrap_or("");
        match compare_component(a, b) {
            Ordering::Less => return -1,
            Ordering::Greater => return 1,
            Ordering::Equal => {}
        }
    }
    0
}

/// Split a derivation name into `(name, version)` matching `builtins.parseDrvName`.
///
/// The split occurs at the first `-` followed by a character that is not an
/// ASCII letter (`A-Z`, `a-z`).
pub(super) fn parse_drv_name(s: &str) -> (&str, &str) {
    let bytes = s.as_bytes();
    for (i, &b) in bytes.iter().enumerate() {
        if b == b'-' && i + 1 < bytes.len() && !bytes[i + 1].is_ascii_alphabetic() {
            return (&s[..i], &s[i + 1..]);
        }
    }
    (s, "")
}

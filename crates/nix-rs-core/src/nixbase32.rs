//! Nix32 treats the input as a little-endian integer and prints the most
//! significant five-bit group first. Leading zero groups are significant.

use std::fmt;

pub const ALPHABET: &[u8; 32] = b"0123456789abcdfghijklmnpqrsvwxyz";

const INVALID: u8 = 0xFF;

const DECODE_TABLE: [u8; 256] = {
    let mut table = [INVALID; 256];
    let mut i = 0;
    while i < ALPHABET.len() {
        table[ALPHABET[i] as usize] = i as u8;
        i += 1;
    }
    table
};

/// Returns `true` if `byte` is a valid ASCII Nix32 digit.
#[inline]
pub const fn is_digit(byte: u8) -> bool {
    DECODE_TABLE[byte as usize] != INVALID
}

#[inline]
pub(crate) const fn digit(byte: u8) -> Option<u8> {
    let v = DECODE_TABLE[byte as usize];
    if v == INVALID {
        None
    } else {
        Some(v)
    }
}

/// Encode `bytes` into `out` (which must have length `(bytes.len() * 8).div_ceil(5)`),
/// returning the encoded ASCII slice without heap allocation.
pub(crate) fn encode_into<'a>(bytes: &[u8], out: &'a mut [u8]) -> &'a str {
    let expected = (bytes.len() * 8).div_ceil(5);
    debug_assert_eq!(out.len(), expected);
    let mut pos = expected;
    let (mut pending, mut bits) = (0u16, 0);
    for &byte in bytes {
        pending |= u16::from(byte) << bits;
        bits += 8;
        while bits >= 5 {
            pos -= 1;
            out[pos] = ALPHABET[(pending & 31) as usize];
            pending >>= 5;
            bits -= 5;
        }
    }
    if bits != 0 {
        pos -= 1;
        out[pos] = ALPHABET[pending as usize];
    }
    debug_assert_eq!(pos, 0);
    std::str::from_utf8(out).unwrap_or_else(|_| unreachable!("the Nix32 alphabet is ASCII"))
}

pub fn encode(bytes: &[u8]) -> String {
    let len = (bytes.len() * 8).div_ceil(5);
    let mut digits = vec![0u8; len];
    encode_into(bytes, &mut digits);
    String::from_utf8(digits).unwrap_or_else(|_| unreachable!("the Nix32 alphabet is ASCII"))
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DecodeError {
    pub offset: usize,
}

impl fmt::Display for DecodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "invalid Nix32 digit at byte {}", self.offset)
    }
}

impl std::error::Error for DecodeError {}

/// Like Nix's raw BaseNix32 decoder, accepts partial groups. Callers decoding
/// fixed-size hashes should also check the encoded and decoded lengths.
pub fn decode(input: &str) -> Result<Vec<u8>, DecodeError> {
    let mut bytes = Vec::with_capacity(input.len() * 5 / 8);
    let (mut pending, mut bits) = (0u16, 0);
    for (offset, byte) in input.bytes().enumerate().rev() {
        let d = digit(byte).ok_or(DecodeError { offset })?;
        pending |= u16::from(d) << bits;
        bits += 5;
        if bits >= 8 {
            bytes.push(pending as u8);
            pending >>= 8;
            bits -= 8;
        }
    }
    // At most four zero bits can be padding. Preserve a whole leading
    // digit even when zero, and retain any nonzero overflow bits.
    if bits >= 5 || pending != 0 {
        bytes.push(pending as u8);
    }
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_encodings() {
        // Includes the SHA-1 example from 'nix hash convert --help'.
        for (bytes, encoded) in [
            (&b""[..], ""),
            (&[0], "00"),
            (&[0xff], "7z"),
            (&[1, 0], "0001"),
            (&[0, 1], "0080"),
            (
                &[
                    0x80, 0x0d, 0x59, 0xcf, 0xcd, 0x3c, 0x05, 0xe9, 0x00, 0xcb, 0x4e, 0x21, 0x4b,
                    0xe4, 0x8f, 0x6b, 0x88, 0x6a, 0x08, 0xdf,
                ],
                "vw46m23bizj4n8afrc0fj19wrp7mj3c0",
            ),
        ] {
            assert_eq!(encode(bytes), encoded);
            assert_eq!(decode(encoded).unwrap(), bytes);
        }
    }

    #[test]
    fn round_trips_every_bit_alignment() {
        let data: Vec<u8> = (0..=255).collect();
        for len in 0..=data.len() {
            let encoded = encode(&data[..len]);
            assert_eq!(encoded.len(), (len * 8).div_ceil(5));
            assert_eq!(decode(&encoded).unwrap(), data[..len]);
        }
    }

    #[test]
    fn raw_partial_groups() {
        assert_eq!(decode("0").unwrap(), [0]);
        assert_eq!(decode("zz").unwrap(), [255, 3]);
    }

    #[test]
    fn rejects_non_alphabet_bytes() {
        for invalid in ["e", "o", "u", "t", "A", "=", " ", "\n", "é"] {
            assert!(decode(&format!("00{invalid}00")).is_err());
        }
    }

    #[test]
    fn is_digit_matches_alphabet_and_table_size() {
        assert_eq!(std::mem::size_of_val(&DECODE_TABLE), 256);
        for b in 0u8..=255 {
            assert_eq!(is_digit(b), ALPHABET.contains(&b));
            assert_eq!(digit(b).is_some(), is_digit(b));
        }
    }
}

//! Small hexadecimal helpers shared by engine crates.

use std::fmt::Write as _;

/// Encodes bytes as lowercase hexadecimal.
#[must_use]
pub fn encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        // Writing to a String cannot fail.
        let _ = write!(out, "{byte:02x}");
    }
    out
}

/// Decodes exactly `N` bytes from a hexadecimal string.
///
/// Returns `None` when the input is not exactly `2 * N` characters of
/// hexadecimal digits. Both upper- and lowercase digits are accepted.
#[must_use]
pub fn decode_exact<const N: usize>(input: &str) -> Option<[u8; N]> {
    if input.len() != N * 2 {
        return None;
    }
    let bytes = input.as_bytes();
    let mut out = [0u8; N];
    for (index, slot) in out.iter_mut().enumerate() {
        let high = hex_value(bytes[index * 2])?;
        let low = hex_value(bytes[index * 2 + 1])?;
        *slot = (high << 4) | low;
    }
    Some(out)
}

const fn hex_value(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::{decode_exact, encode};

    #[test]
    fn encodes_lowercase_hex() {
        assert_eq!(encode(&[0x00, 0x0f, 0xa5, 0xff]), "000fa5ff");
    }

    #[test]
    fn decodes_exact_length() {
        assert_eq!(
            decode_exact::<4>("000fa5ff"),
            Some([0x00, 0x0f, 0xa5, 0xff])
        );
        assert_eq!(
            decode_exact::<4>("000FA5FF"),
            Some([0x00, 0x0f, 0xa5, 0xff])
        );
    }

    #[test]
    fn rejects_wrong_length_or_invalid_digits() {
        assert_eq!(decode_exact::<4>("000fa5"), None);
        assert_eq!(decode_exact::<4>("000fa5fff"), None);
        assert_eq!(decode_exact::<4>("000fa5fg"), None);
    }

    #[test]
    fn round_trips() {
        let bytes = [0u8, 1, 2, 250, 255];
        let decoded = decode_exact::<5>(&encode(&bytes));
        assert_eq!(decoded, Some(bytes));
    }
}

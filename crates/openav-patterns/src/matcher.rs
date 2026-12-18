//! Literal-anchored wildcard byte pattern matching.
//!
//! Each pattern is compiled into a token list (`None` is a wildcard) plus the
//! longest literal run as a search anchor. A Boyer-Moore-Horspool search finds
//! candidate anchors, and the full pattern is verified only at those offsets,
//! which keeps matching linear-ish even for adversarial input.

use openav_core::{OpenAvError, Result};

/// Maximum length of one pattern in bytes.
pub const MAX_PATTERN_BYTES: usize = 256;

/// Compiled byte pattern.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BytePattern {
    tokens: Vec<Option<u8>>,
    anchor_offset: usize,
    anchor: Vec<u8>,
}

impl BytePattern {
    /// Compiles a hex pattern such as `4d 5a ?? 00`.
    ///
    /// Whitespace and underscores are ignored. Every token is either `??`
    /// (wildcard) or two hex digits.
    ///
    /// # Errors
    ///
    /// Returns [`OpenAvError::InvalidConfig`] for odd length, invalid digits,
    /// empty patterns, or patterns without a literal byte.
    pub fn from_hex(text: &str) -> Result<Self> {
        let compact: String = text
            .chars()
            .filter(|character| !character.is_whitespace() && *character != '_')
            .collect();
        if compact.is_empty() {
            return Err(pattern_error("hex pattern must not be empty"));
        }
        if !compact.len().is_multiple_of(2) {
            return Err(pattern_error(
                "hex pattern must have an even number of digits",
            ));
        }

        let mut tokens = Vec::with_capacity(compact.len() / 2);
        for pair in compact.as_bytes().as_chunks::<2>().0 {
            if pair[0] == b'?' && pair[1] == b'?' {
                tokens.push(None);
            } else {
                let high = hex_digit(pair[0])
                    .ok_or_else(|| pattern_error("hex pattern contains an invalid digit"))?;
                let low = hex_digit(pair[1])
                    .ok_or_else(|| pattern_error("hex pattern contains an invalid digit"))?;
                tokens.push(Some((high << 4) | low));
            }
        }
        Self::from_tokens(tokens)
    }

    /// Compiles a literal ASCII string.
    ///
    /// # Errors
    ///
    /// Returns [`OpenAvError::InvalidConfig`] for empty or oversized strings.
    pub fn from_ascii(text: &str) -> Result<Self> {
        if text.is_empty() {
            return Err(pattern_error("ASCII pattern must not be empty"));
        }
        Self::from_tokens(text.bytes().map(Some).collect())
    }

    fn from_tokens(tokens: Vec<Option<u8>>) -> Result<Self> {
        if tokens.is_empty() {
            return Err(pattern_error("pattern must not be empty"));
        }
        if tokens.len() > MAX_PATTERN_BYTES {
            return Err(pattern_error(format!(
                "pattern exceeds {MAX_PATTERN_BYTES} bytes"
            )));
        }

        let mut best_start = 0;
        let mut best_length = 0;
        let mut index = 0;
        while index < tokens.len() {
            if tokens[index].is_some() {
                let start = index;
                while index < tokens.len() && tokens[index].is_some() {
                    index += 1;
                }
                if index - start > best_length {
                    best_start = start;
                    best_length = index - start;
                }
            } else {
                index += 1;
            }
        }
        if best_length == 0 {
            return Err(pattern_error(
                "pattern must contain at least one literal byte",
            ));
        }

        let anchor = tokens[best_start..best_start + best_length]
            .iter()
            .map(|token| token.unwrap_or_default())
            .collect();
        Ok(Self {
            tokens,
            anchor_offset: best_start,
            anchor,
        })
    }

    /// Pattern length in bytes.
    #[must_use]
    pub fn len(&self) -> usize {
        self.tokens.len()
    }

    /// Always `false`; patterns are never empty after compilation.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.tokens.is_empty()
    }

    /// Returns `true` when `data` contains the pattern.
    #[must_use]
    pub fn matches(&self, data: &[u8]) -> bool {
        let mut search_start = 0;
        while let Some(found) = find_literal(&data[search_start..], &self.anchor) {
            let anchor_position = search_start + found;
            if let Some(pattern_start) = anchor_position.checked_sub(self.anchor_offset)
                && let Some(window_end) = pattern_start.checked_add(self.tokens.len())
                && window_end <= data.len()
            {
                let window = &data[pattern_start..window_end];
                let matched = self
                    .tokens
                    .iter()
                    .zip(window)
                    .all(|(token, byte)| token.is_none_or(|expected| expected == *byte));
                if matched {
                    return true;
                }
            }
            search_start = anchor_position + 1;
        }
        false
    }
}

/// Boyer-Moore-Horspool literal search.
fn find_literal(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() {
        return Some(0);
    }
    if needle.len() > haystack.len() {
        return None;
    }

    let mut skip = [needle.len(); 256];
    for (index, &byte) in needle.iter().enumerate().take(needle.len() - 1) {
        skip[byte as usize] = needle.len() - 1 - index;
    }

    let last = needle.len() - 1;
    let mut position = 0;
    while position <= haystack.len() - needle.len() {
        let candidate = haystack[position + last];
        if candidate == needle[last] && haystack[position..position + last] == needle[..last] {
            return Some(position);
        }
        position += skip[candidate as usize];
    }
    None
}

const fn hex_digit(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn pattern_error(reason: impl Into<String>) -> OpenAvError {
    OpenAvError::config(format!("invalid pattern: {}", reason.into()))
}

#[cfg(test)]
mod tests {
    use super::BytePattern;

    #[test]
    fn exact_hex_matches() {
        let pattern = BytePattern::from_hex("4d 5a").unwrap();
        assert!(pattern.matches(b"MZ..."));
        assert!(!pattern.matches(b"M?"));
    }

    #[test]
    fn wildcards_match_any_byte() {
        let pattern = BytePattern::from_hex("4d ?? 90").unwrap();
        assert!(pattern.matches(b"MZ\x90"));
        assert!(pattern.matches(b"M\x00\x90"));
        assert!(!pattern.matches(b"MZ\x91"));
    }

    #[test]
    fn anchor_at_end_is_verified_backwards() {
        let pattern = BytePattern::from_hex("?? ?? 41 42").unwrap();
        assert!(pattern.matches(b"\x00\x00AB"));
        assert!(!pattern.matches(b"\x00\x00AC"));
    }

    #[test]
    fn wildcard_only_patterns_are_rejected() {
        assert!(BytePattern::from_hex("?? ??").is_err());
    }

    #[test]
    fn malformed_hex_is_rejected() {
        assert!(BytePattern::from_hex("").is_err());
        assert!(BytePattern::from_hex("4").is_err());
        assert!(BytePattern::from_hex("zz").is_err());
        assert!(BytePattern::from_hex("4? ?4").is_err());
    }

    #[test]
    fn ascii_patterns_are_literal() {
        let pattern = BytePattern::from_ascii("MALWARE").unwrap();
        assert!(pattern.matches(b"prefix MALWARE suffix"));
        assert!(!pattern.matches(b"malware"));
        assert!(BytePattern::from_ascii("").is_err());
    }

    #[test]
    fn repeated_candidates_are_exhausted() {
        // The anchor appears at offsets that do not satisfy the full pattern
        // before one that does.
        let pattern = BytePattern::from_hex("aa bb").unwrap();
        assert!(pattern.matches(&[0xaa, 0x00, 0xaa, 0xbb]));
        assert!(!pattern.matches(&[0xaa, 0x00, 0xaa, 0x00]));
    }
}

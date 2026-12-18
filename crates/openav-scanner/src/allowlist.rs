//! Digest allowlists for trusted files.
//!
//! A file whose SHA-256 digest is in the allowlist is hashed for accounting
//! but skips every detector and archive expansion. This is deliberately a
//! blunt trust decision: entries should be reviewed and documented.

use std::collections::HashSet;

use openav_core::{OpenAvError, Result};

/// Set of SHA-256 digests that bypass detection.
#[derive(Debug, Clone, Default)]
pub struct HashAllowlist {
    hashes: HashSet<[u8; 32]>,
}

impl HashAllowlist {
    /// Creates an empty allowlist.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Builds an allowlist from hexadecimal digests.
    ///
    /// Blank lines and `#` comments are ignored.
    ///
    /// # Errors
    ///
    /// Returns [`OpenAvError::InvalidConfig`] for any non-hex entry.
    pub fn from_hex<I, S>(entries: I) -> Result<Self>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let mut allowlist = Self::new();
        for entry in entries {
            let entry = entry.as_ref().trim();
            if entry.is_empty() || entry.starts_with('#') {
                continue;
            }
            let digest = openav_core::hex::decode_exact::<32>(entry).ok_or_else(|| {
                OpenAvError::config(format!(
                    "allowlist entry must be 64 hex characters: '{entry}'"
                ))
            })?;
            allowlist.hashes.insert(digest);
        }
        Ok(allowlist)
    }

    /// Adds a digest. Returns `true` when it was not already present.
    pub fn insert(&mut self, sha256: [u8; 32]) -> bool {
        self.hashes.insert(sha256)
    }

    /// Removes a digest. Returns `true` when it was present.
    pub fn remove(&mut self, sha256: &[u8; 32]) -> bool {
        self.hashes.remove(sha256)
    }

    /// Returns `true` when the digest is trusted.
    #[must_use]
    pub fn contains(&self, sha256: &[u8; 32]) -> bool {
        self.hashes.contains(sha256)
    }

    /// Number of allowlisted digests.
    #[must_use]
    pub fn len(&self) -> usize {
        self.hashes.len()
    }

    /// Returns `true` when empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.hashes.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::HashAllowlist;

    #[test]
    fn parses_hex_entries_and_skips_comments() {
        let text = format!("# trusted\n{}\n\n{}", "ab".repeat(32), "cd".repeat(32));
        let allowlist = HashAllowlist::from_hex(text.lines()).unwrap();
        assert_eq!(allowlist.len(), 2);
        assert!(allowlist.contains(&[0xab; 32]));
        assert!(allowlist.contains(&[0xcd; 32]));
        assert!(!allowlist.contains(&[0x00; 32]));
    }

    #[test]
    fn rejects_invalid_entries() {
        assert!(HashAllowlist::from_hex(["not-hex"]).is_err());
        assert!(HashAllowlist::from_hex(["abcd"]).is_err());
    }

    #[test]
    fn insert_and_remove() {
        let mut allowlist = HashAllowlist::new();
        assert!(allowlist.insert([1; 32]));
        assert!(!allowlist.insert([1; 32]));
        assert!(allowlist.contains(&[1; 32]));
        assert!(allowlist.remove(&[1; 32]));
        assert!(!allowlist.contains(&[1; 32]));
    }
}

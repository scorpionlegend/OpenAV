//! Threat identifiers: generation and strict validation.
//!
//! IDs are used as file names inside the vault, so validation is also a
//! path-traversal defense: only 16 hexadecimal characters are accepted.

use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use openav_core::{OpenAvError, Result};
use sha2::{Digest, Sha256};

/// Length of every threat identifier.
pub(crate) const ID_LENGTH: usize = 16;

/// Rejects anything that is not a 16-character hexadecimal identifier.
pub(crate) fn validate(id: &str) -> Result<()> {
    let valid = id.len() == ID_LENGTH && id.bytes().all(|byte| byte.is_ascii_hexdigit());
    if valid {
        Ok(())
    } else {
        Err(OpenAvError::threat_management(format!(
            "invalid threat id '{id}'"
        )))
    }
}

/// Generates a time- and content-seeded identifier.
pub(crate) fn generate(path: &Path, size: u64) -> String {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let mut hasher = Sha256::new();
    hasher.update(now.to_le_bytes());
    hasher.update(std::process::id().to_le_bytes());
    hasher.update(size.to_le_bytes());
    hasher.update(path.as_os_str().to_string_lossy().as_bytes());
    let digest = hasher.finalize();
    openav_core::hex::encode(&digest[..ID_LENGTH / 2])
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::{generate, validate};

    #[test]
    fn generated_ids_are_valid_and_stable_in_shape() {
        let first = generate(Path::new("sample.bin"), 10);
        let second = generate(Path::new("sample.bin"), 10);
        assert_eq!(first.len(), 16);
        validate(&first).unwrap();
        validate(&second).unwrap();
        assert_ne!(first, second, "time seed should differ");
    }

    #[test]
    fn rejects_traversal_and_non_hex_ids() {
        for id in [
            "",
            "../escape",
            "abcdef",
            "gggggggggggggggg",
            "abc/def123456789",
        ] {
            assert!(validate(id).is_err(), "{id} should be rejected");
        }
        validate("0123456789abcdef").unwrap();
    }
}

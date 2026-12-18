//! Signed update manifests.

use std::path::{Component, Path};

use ed25519_dalek::{Signature, VerifyingKey};
use openav_core::{OpenAvError, Result};
use serde::{Deserialize, Serialize};

/// Manifest schema understood by this crate.
pub const MANIFEST_SCHEMA: u32 = 1;

/// Largest manifest accepted from a source.
pub const MAX_MANIFEST_BYTES: u64 = 64 * 1024;

/// Largest version string accepted.
pub const MAX_VERSION_LENGTH: usize = 64;

/// Longest database file name accepted.
const MAX_FILE_NAME_LENGTH: usize = 128;

/// Signed description of one signature database release.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateManifest {
    /// Manifest schema version.
    pub schema: u32,
    /// Opaque database version, compared lexicographically (ISO dates work).
    pub database_version: String,
    /// Plain file name of the database in the update source.
    pub file: String,
    /// Exact database size in bytes.
    pub size: u64,
    /// SHA-256 digest of the database, lowercase hexadecimal.
    pub sha256: String,
    /// Ed25519 signature over [`UpdateManifest::signing_payload`].
    pub signature: String,
}

impl UpdateManifest {
    /// Parses and structurally validates a manifest.
    ///
    /// The signature is *not* verified here; call [`UpdateManifest::verify`].
    ///
    /// # Errors
    ///
    /// Returns [`OpenAvError::Update`] when the JSON is malformed or a field
    /// is out of range.
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        if bytes.len() as u64 > MAX_MANIFEST_BYTES {
            return Err(update_error(format!(
                "manifest exceeds {MAX_MANIFEST_BYTES} bytes"
            )));
        }
        let manifest: Self = serde_json::from_slice(bytes)
            .map_err(|error| update_error(format!("invalid update manifest: {error}")))?;
        manifest.validate_shape()?;
        Ok(manifest)
    }

    /// Checks field formats without verifying the signature.
    ///
    /// # Errors
    ///
    /// Returns [`OpenAvError::Update`] describing the first invalid field.
    pub fn validate_shape(&self) -> Result<()> {
        if self.schema != MANIFEST_SCHEMA {
            return Err(update_error(format!(
                "unsupported manifest schema {} (supported: {MANIFEST_SCHEMA})",
                self.schema
            )));
        }
        validate_version(&self.database_version)?;
        validate_file_name(&self.file)?;
        if self.size == 0 {
            return Err(update_error(
                "manifest database size must be greater than zero",
            ));
        }
        if self.size > openav_signatures::database::MAX_DATABASE_BYTES {
            return Err(update_error(
                "manifest database size exceeds the engine limit",
            ));
        }
        if openav_core::hex::decode_exact::<32>(&self.sha256).is_none() {
            return Err(update_error("manifest SHA-256 must be 64 hex characters"));
        }
        if openav_core::hex::decode_exact::<64>(&self.signature).is_none() {
            return Err(update_error(
                "manifest signature must be 128 hex characters",
            ));
        }
        Ok(())
    }

    /// Canonical bytes covered by the signature.
    ///
    /// Signers must use exactly this construction:
    ///
    /// ```text
    /// openav-update-v1
    /// <database_version>
    /// <file>
    /// <size>
    /// <sha256, lowercase>
    /// ```
    #[must_use]
    pub fn signing_payload(&self) -> Vec<u8> {
        format!(
            "openav-update-v1\n{}\n{}\n{}\n{}",
            self.database_version,
            self.file,
            self.size,
            self.sha256.to_ascii_lowercase()
        )
        .into_bytes()
    }

    /// Verifies the manifest signature against a trusted public key.
    ///
    /// # Errors
    ///
    /// Returns [`OpenAvError::Update`] when the shape is invalid or the
    /// signature does not verify.
    pub fn verify(&self, public_key: &VerifyingKey) -> Result<()> {
        self.validate_shape()?;
        let signature_bytes = openav_core::hex::decode_exact::<64>(&self.signature)
            .ok_or_else(|| update_error("manifest signature must be 128 hex characters"))?;
        let signature = Signature::from_bytes(&signature_bytes);
        public_key
            .verify_strict(&self.signing_payload(), &signature)
            .map_err(|_| update_error("update manifest signature is invalid"))
    }
}

/// Parses an Ed25519 public key from hexadecimal text.
///
/// Blank lines and lines starting with `#` are ignored; the first remaining
/// line must be exactly 64 hexadecimal characters.
///
/// # Errors
///
/// Returns [`OpenAvError::Update`] when no key is present or it is invalid.
pub fn parse_public_key(text: &str) -> Result<VerifyingKey> {
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let bytes = openav_core::hex::decode_exact::<32>(line)
            .ok_or_else(|| update_error("public key must be 64 hex characters"))?;
        return VerifyingKey::from_bytes(&bytes)
            .map_err(|error| update_error(format!("invalid public key: {error}")));
    }
    Err(update_error("public key file is empty"))
}

/// Accepts only a plain file name: no separators, drive letters, or `..`.
pub(crate) fn validate_file_name(name: &str) -> Result<()> {
    if name.is_empty() || name.len() > MAX_FILE_NAME_LENGTH {
        return Err(update_error("manifest file name is empty or too long"));
    }
    if name.chars().any(char::is_control) {
        return Err(update_error(
            "manifest file name contains control characters",
        ));
    }
    if name.contains(['/', '\\', ':']) {
        return Err(update_error(
            "manifest file name must not contain path separators",
        ));
    }
    let path = Path::new(name);
    let mut components = path.components();
    let single_normal_component =
        matches!(components.next(), Some(Component::Normal(_))) && components.next().is_none();
    if !single_normal_component {
        return Err(update_error(
            "manifest file name must be a plain file name without path separators",
        ));
    }
    Ok(())
}

fn validate_version(version: &str) -> Result<()> {
    if version.is_empty() || version.len() > MAX_VERSION_LENGTH {
        return Err(update_error(format!(
            "database version must be 1..={MAX_VERSION_LENGTH} bytes"
        )));
    }
    if version.chars().any(char::is_control) {
        return Err(update_error("database version contains control characters"));
    }
    Ok(())
}

fn update_error(reason: impl Into<String>) -> OpenAvError {
    OpenAvError::update(reason)
}

#[cfg(test)]
mod tests {
    use ed25519_dalek::{Signer, SigningKey};

    use super::{UpdateManifest, parse_public_key};

    fn signing_key() -> SigningKey {
        SigningKey::from_bytes(&[7u8; 32])
    }

    fn manifest() -> UpdateManifest {
        UpdateManifest {
            schema: 1,
            database_version: "2026.12.18".to_string(),
            file: "openav.sigdb".to_string(),
            size: 42,
            sha256: "ab".repeat(32),
            signature: String::new(),
        }
    }

    fn signed(mut manifest: UpdateManifest) -> UpdateManifest {
        let signature = signing_key().sign(&manifest.signing_payload());
        manifest.signature = openav_core::hex::encode(&signature.to_bytes());
        manifest
    }

    #[test]
    fn verifies_valid_signature() {
        let manifest = signed(manifest());
        manifest.verify(&signing_key().verifying_key()).unwrap();
    }

    #[test]
    fn rejects_tampered_manifest() {
        let mut manifest = signed(manifest());
        manifest.size += 1;
        let error = manifest.verify(&signing_key().verifying_key()).unwrap_err();
        assert!(error.to_string().contains("signature"));
    }

    #[test]
    fn rejects_wrong_key() {
        let manifest = signed(manifest());
        let other = SigningKey::from_bytes(&[9u8; 32]);
        assert!(manifest.verify(&other.verifying_key()).is_err());
    }

    #[test]
    fn rejects_path_traversal_file_names() {
        for name in ["../evil.sigdb", "dir/openav.sigdb", r"C:\evil.sigdb", ".."] {
            let mut manifest = manifest();
            manifest.file = name.to_string();
            assert!(manifest.validate_shape().is_err(), "{name} should fail");
        }
    }

    #[test]
    fn rejects_invalid_versions_and_digests() {
        let mut bad_version = manifest();
        bad_version.database_version = String::new();
        assert!(bad_version.validate_shape().is_err());

        let mut bad_digest = manifest();
        bad_digest.sha256 = "not-hex".to_string();
        assert!(bad_digest.validate_shape().is_err());

        let mut zero_size = manifest();
        zero_size.size = 0;
        assert!(zero_size.validate_shape().is_err());
    }

    #[test]
    fn manifest_round_trips_through_json() {
        let manifest = signed(manifest());
        let encoded = serde_json::to_vec(&manifest).unwrap();
        let decoded = UpdateManifest::parse(&encoded).unwrap();
        assert_eq!(decoded, manifest);
    }

    #[test]
    fn parses_public_key_text() {
        let key = openav_core::hex::encode(signing_key().verifying_key().as_bytes());
        let parsed = parse_public_key(&format!("# trusted key\n{key}\n")).unwrap();
        assert_eq!(parsed, signing_key().verifying_key());
        assert!(parse_public_key("# only comments\n").is_err());
        assert!(parse_public_key("zz").is_err());
    }
}

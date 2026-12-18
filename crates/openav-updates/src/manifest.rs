//! Signed update manifests.

use std::fs;
use std::path::{Component, Path};

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use openav_core::{OpenAvError, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Latest manifest schema understood by this crate.
pub const MANIFEST_SCHEMA: u32 = 2;

/// Oldest manifest schema still accepted.
pub const MIN_MANIFEST_SCHEMA: u32 = 1;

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
    /// Optional successor signing key authorized by this manifest.
    ///
    /// Requires schema 2 and is covered by the signature.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_public_key: Option<String>,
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
        if !(MIN_MANIFEST_SCHEMA..=MANIFEST_SCHEMA).contains(&self.schema) {
            return Err(update_error(format!(
                "unsupported manifest schema {} (supported: {MIN_MANIFEST_SCHEMA}..={MANIFEST_SCHEMA})",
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
        if let Some(next) = &self.next_public_key {
            if self.schema < 2 {
                return Err(update_error("next_public_key requires manifest schema 2"));
            }
            if openav_core::hex::decode_exact::<32>(next).is_none() {
                return Err(update_error("next public key must be 64 hex characters"));
            }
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
    /// Schema 1 signers use:
    ///
    /// ```text
    /// openav-update-v1
    /// <database_version>
    /// <file>
    /// <size>
    /// <sha256, lowercase>
    /// ```
    ///
    /// Schema 2 adds the successor key (`-` when absent):
    ///
    /// ```text
    /// openav-update-v2
    /// <database_version>
    /// <file>
    /// <size>
    /// <sha256, lowercase>
    /// <next_public_key, lowercase, or ->
    /// ```
    #[must_use]
    pub fn signing_payload(&self) -> Vec<u8> {
        let sha256 = self.sha256.to_ascii_lowercase();
        if self.schema == 1 {
            format!(
                "openav-update-v1\n{}\n{}\n{}\n{}",
                self.database_version, self.file, self.size, sha256
            )
            .into_bytes()
        } else {
            let next = self
                .next_public_key
                .as_deref()
                .unwrap_or("-")
                .to_ascii_lowercase();
            format!(
                "openav-update-v2\n{}\n{}\n{}\n{}\n{}",
                self.database_version, self.file, self.size, sha256, next
            )
            .into_bytes()
        }
    }

    /// Verifies the manifest signature against any trusted public key.
    ///
    /// Supports key rotation: a trust file can contain the current and the
    /// next key while a transition is in progress.
    ///
    /// # Errors
    ///
    /// Returns [`OpenAvError::Update`] when the shape is invalid, no keys are
    /// given, or no key verifies the signature.
    pub fn verify(&self, public_keys: &[VerifyingKey]) -> Result<()> {
        self.validate_shape()?;
        if public_keys.is_empty() {
            return Err(update_error("no trusted public keys provided"));
        }
        let signature_bytes = openav_core::hex::decode_exact::<64>(&self.signature)
            .ok_or_else(|| update_error("manifest signature must be 128 hex characters"))?;
        let signature = Signature::from_bytes(&signature_bytes);
        let payload = self.signing_payload();
        if public_keys
            .iter()
            .any(|key| key.verify_strict(&payload, &signature).is_ok())
        {
            Ok(())
        } else {
            Err(update_error("update manifest signature is invalid"))
        }
    }

    /// Writes the manifest as pretty JSON, replacing `path` atomically.
    ///
    /// # Errors
    ///
    /// Returns an error when the manifest is invalid or cannot be written.
    pub fn save(&self, path: &Path) -> Result<()> {
        self.validate_shape()?;
        let encoded = serde_json::to_vec_pretty(self)
            .map_err(|error| update_error(format!("could not encode update manifest: {error}")))?;
        let temp = path.with_extension("json.tmp");
        fs::write(&temp, encoded)?;
        if let Err(error) = fs::rename(&temp, path) {
            if path.exists() {
                fs::remove_file(path)?;
                fs::rename(&temp, path)?;
            } else {
                return Err(error.into());
            }
        }
        Ok(())
    }
}

/// Builds and signs a manifest without a successor key.
///
/// # Errors
///
/// Returns an error when the version or file name is invalid.
pub fn sign_manifest(
    signing_key: &SigningKey,
    database_version: &str,
    file_name: &str,
    database_bytes: &[u8],
) -> Result<UpdateManifest> {
    sign_manifest_with_next(
        signing_key,
        database_version,
        file_name,
        database_bytes,
        None,
    )
}

/// Builds and signs a schema 2 manifest, optionally authorizing a successor
/// signing key for automated rotation.
///
/// # Errors
///
/// Returns an error when the version, file name, or successor key is invalid.
pub fn sign_manifest_with_next(
    signing_key: &SigningKey,
    database_version: &str,
    file_name: &str,
    database_bytes: &[u8],
    next_public_key: Option<&VerifyingKey>,
) -> Result<UpdateManifest> {
    let mut manifest = UpdateManifest {
        schema: MANIFEST_SCHEMA,
        database_version: database_version.to_string(),
        file: file_name.to_string(),
        size: database_bytes.len() as u64,
        sha256: openav_core::hex::encode(Sha256::digest(database_bytes).as_ref()),
        next_public_key: next_public_key.map(|key| openav_core::hex::encode(key.as_bytes())),
        signature: String::new(),
    };
    let signature = signing_key.sign(&manifest.signing_payload());
    manifest.signature = openav_core::hex::encode(&signature.to_bytes());
    manifest.validate_shape()?;
    Ok(manifest)
}

/// Parses an Ed25519 private key from hexadecimal text.
///
/// # Errors
///
/// Returns [`OpenAvError::Update`] when no key is present or it is invalid.
pub fn parse_signing_key(text: &str) -> Result<SigningKey> {
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let bytes = openav_core::hex::decode_exact::<32>(line)
            .ok_or_else(|| update_error("private key must be 64 hex characters"))?;
        return Ok(SigningKey::from_bytes(&bytes));
    }
    Err(update_error("private key file contains no key"))
}

/// Parses Ed25519 public keys from hexadecimal text.
///
/// Blank lines and lines starting with `#` are ignored. Every remaining line
/// must be exactly 64 hexadecimal characters. Multiple keys are allowed so a
/// trust file can carry both the active and a rotation key.
///
/// # Errors
///
/// Returns [`OpenAvError::Update`] when no key is present or one is invalid.
pub fn parse_public_keys(text: &str) -> Result<Vec<VerifyingKey>> {
    let mut keys = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let bytes = openav_core::hex::decode_exact::<32>(line)
            .ok_or_else(|| update_error("public key must be 64 hex characters"))?;
        let key = VerifyingKey::from_bytes(&bytes)
            .map_err(|error| update_error(format!("invalid public key: {error}")))?;
        if !keys.contains(&key) {
            keys.push(key);
        }
    }
    if keys.is_empty() {
        return Err(update_error("public key file contains no keys"));
    }
    Ok(keys)
}

/// Accepts only a plain file name: no separators, drive letters, or `..`.
///
/// This guard runs before a manifest-supplied name is joined to a directory.
///
/// # Errors
///
/// Returns [`OpenAvError::Update`] for empty, oversized, control-containing,
/// or path-like names.
pub fn validate_file_name(name: &str) -> Result<()> {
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

    use super::{
        UpdateManifest, parse_public_keys, parse_signing_key, sign_manifest,
        sign_manifest_with_next,
    };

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
            next_public_key: None,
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
        manifest.verify(&[signing_key().verifying_key()]).unwrap();
    }

    #[test]
    fn verifies_against_any_trusted_key() {
        let manifest = signed(manifest());
        let other = SigningKey::from_bytes(&[9u8; 32]).verifying_key();
        manifest
            .verify(&[other, signing_key().verifying_key()])
            .unwrap();
    }

    #[test]
    fn rejects_tampered_manifest() {
        let mut manifest = signed(manifest());
        manifest.size += 1;
        let error = manifest
            .verify(&[signing_key().verifying_key()])
            .unwrap_err();
        assert!(error.to_string().contains("signature"));
    }

    #[test]
    fn rejects_wrong_key() {
        let manifest = signed(manifest());
        let other = SigningKey::from_bytes(&[9u8; 32]);
        assert!(manifest.verify(&[other.verifying_key()]).is_err());
    }

    #[test]
    fn rejects_empty_key_set() {
        let manifest = signed(manifest());
        let error = manifest.verify(&[]).unwrap_err();
        assert!(error.to_string().contains("no trusted public keys"));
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
    fn signs_manifest_for_database_bytes() {
        let database = b"openav-sigdb 2\n";
        let manifest =
            sign_manifest(&signing_key(), "2026.05.01", "openav.sigdb", database).unwrap();
        manifest.verify(&[signing_key().verifying_key()]).unwrap();
        assert_eq!(manifest.size, database.len() as u64);
        assert_eq!(manifest.sha256.len(), 64);
        assert_eq!(manifest.database_version, "2026.05.01");
    }

    #[test]
    fn parses_private_key_hex() {
        let key = signing_key();
        let text = openav_core::hex::encode(key.as_bytes());
        let parsed = parse_signing_key(&format!("# key\n{text}\n")).unwrap();
        assert_eq!(parsed.verifying_key(), key.verifying_key());

        assert!(parse_signing_key("# no key\n").is_err());
        assert!(parse_signing_key("zz").is_err());
    }

    #[test]
    fn schema_two_covers_next_key_in_signature() {
        let next = SigningKey::from_bytes(&[9u8; 32]).verifying_key();
        let manifest = sign_manifest_with_next(
            &signing_key(),
            "2026.06.01",
            "openav.sigdb",
            b"data",
            Some(&next),
        )
        .unwrap();
        assert_eq!(manifest.schema, 2);
        assert_eq!(
            manifest.next_public_key,
            Some(openav_core::hex::encode(next.as_bytes()))
        );
        manifest.verify(&[signing_key().verifying_key()]).unwrap();

        let mut tampered = manifest.clone();
        tampered.next_public_key = Some("cd".repeat(32));
        assert!(tampered.verify(&[signing_key().verifying_key()]).is_err());
    }

    #[test]
    fn next_key_requires_schema_two() {
        let mut manifest = manifest();
        manifest.next_public_key = Some("ab".repeat(32));
        assert!(manifest.validate_shape().is_err());
    }

    #[test]
    fn parses_public_key_text() {
        let first = openav_core::hex::encode(signing_key().verifying_key().as_bytes());
        let second = openav_core::hex::encode(
            SigningKey::from_bytes(&[9u8; 32])
                .verifying_key()
                .as_bytes(),
        );
        let parsed =
            parse_public_keys(&format!("# trusted keys\n{first}\n{second}\n{first}\n")).unwrap();
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed[0], signing_key().verifying_key());

        assert!(parse_public_keys("# only comments\n").is_err());
        assert!(parse_public_keys("zz").is_err());
    }
}

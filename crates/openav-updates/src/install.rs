//! Verification, atomic installation, state tracking, and rollback.

use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use ed25519_dalek::VerifyingKey;
use openav_core::{OpenAvError, Result};
use openav_signatures::SignatureDatabase;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::manifest::UpdateManifest;
use crate::source::UpdateSource;

/// File name of the active database inside the signatures directory.
pub const CURRENT_DATABASE: &str = "current.sigdb";
/// File name of the previous database kept for rollback.
pub const PREVIOUS_DATABASE: &str = "previous.sigdb";
/// File name of the active installation metadata.
pub const STATE_FILE: &str = "state.json";
/// File name of the previous installation metadata.
pub const PREVIOUS_STATE_FILE: &str = "previous-state.json";

const HASH_BUFFER_SIZE: usize = 64 * 1024;

/// Metadata for an installed signature database.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateState {
    /// Database version from the signed manifest.
    pub version: String,
    /// Unix timestamp (seconds) of installation.
    pub installed_at: u64,
    /// SHA-256 digest of the installed database.
    pub sha256: String,
    /// Installed size in bytes.
    pub size: u64,
    /// Display name declared by the database itself.
    pub database_name: String,
}

/// Result of checking an update source against the installed state.
#[derive(Debug, Clone)]
pub struct UpdateCheck {
    /// Verified manifest from the source.
    pub manifest: UpdateManifest,
    /// Currently installed version, if any.
    pub installed_version: Option<String>,
    /// Whether the manifest version sorts after the installed version.
    pub is_newer: bool,
}

/// Reads and validates the installed state.
///
/// The database on disk is verified against its recorded size and digest, so
/// a crash during installation is detected (fail closed) instead of being
/// silently trusted.
///
/// # Errors
///
/// Returns [`OpenAvError::Update`] when state or database is missing or
/// inconsistent.
pub fn installed_state(signatures_dir: &Path) -> Result<Option<UpdateState>> {
    let state_path = signatures_dir.join(STATE_FILE);
    if !state_path.is_file() {
        return Ok(None);
    }
    let contents = fs::read_to_string(&state_path)?;
    let state: UpdateState = serde_json::from_str(&contents)
        .map_err(|error| update_error(format!("invalid update state: {error}")))?;
    let database_path = signatures_dir.join(CURRENT_DATABASE);
    let metadata = fs::metadata(&database_path).map_err(|error| {
        update_error(format!("installed signature database is missing: {error}"))
    })?;
    if metadata.len() != state.size {
        return Err(update_error(
            "installed signature database size does not match its metadata",
        ));
    }
    if sha256_file(&database_path)? != state.sha256 {
        return Err(update_error(
            "installed signature database does not match its metadata",
        ));
    }
    Ok(Some(state))
}

/// Verifies the manifest from `source` and compares it with installed state.
///
/// # Errors
///
/// Returns [`OpenAvError::Update`] when the manifest is malformed, its
/// signature is invalid, or installed state is inconsistent.
pub fn check_update(
    source: &dyn UpdateSource,
    public_keys: &[VerifyingKey],
    signatures_dir: &Path,
) -> Result<UpdateCheck> {
    let manifest = UpdateManifest::parse(&source.read_manifest()?)?;
    manifest.verify(public_keys)?;
    let installed_version = installed_state(signatures_dir)?.map(|state| state.version);
    let is_newer = installed_version
        .as_deref()
        .is_none_or(|current| manifest.database_version.as_str() > current);
    Ok(UpdateCheck {
        manifest,
        installed_version,
        is_newer,
    })
}

/// Result of a successful update installation.
#[derive(Debug, Clone)]
pub struct AppliedUpdate {
    /// Installed database state.
    pub state: UpdateState,
    /// Successor signing key authorized by the manifest, if any.
    ///
    /// Callers that manage a [`TrustStore`](crate::TrustStore) should persist
    /// this key after a successful install to complete automated rotation.
    pub next_public_key: Option<VerifyingKey>,
}

/// Verifies, validates, and atomically installs a signed update.
///
/// The previous generation is preserved for [`rollback`].
///
/// # Errors
///
/// Returns [`OpenAvError::Update`] for signature, size, digest, or database
/// validation failures, and I/O errors when writing.
pub fn apply_update(
    source: &dyn UpdateSource,
    public_keys: &[VerifyingKey],
    signatures_dir: &Path,
) -> Result<AppliedUpdate> {
    let manifest = UpdateManifest::parse(&source.read_manifest()?)?;
    manifest.verify(public_keys)?;

    let next_public_key = match &manifest.next_public_key {
        Some(encoded) => {
            let bytes = openav_core::hex::decode_exact::<32>(encoded)
                .ok_or_else(|| update_error("next public key must be 64 hex characters"))?;
            Some(
                VerifyingKey::from_bytes(&bytes)
                    .map_err(|error| update_error(format!("invalid next public key: {error}")))?,
            )
        }
        None => None,
    };

    // The manifest is trusted at this point, but the source still bounds the
    // read by the declared size limits.
    let database_bytes = source.read_database(&manifest)?;
    if database_bytes.len() as u64 != manifest.size {
        return Err(update_error(format!(
            "database is {} bytes but the manifest declares {}",
            database_bytes.len(),
            manifest.size
        )));
    }
    let digest = sha256_bytes(&database_bytes);
    if !digest.eq_ignore_ascii_case(&manifest.sha256) {
        return Err(update_error(
            "database SHA-256 does not match the signed manifest",
        ));
    }
    let text = std::str::from_utf8(&database_bytes)
        .map_err(|_| update_error("signature database is not valid UTF-8"))?;
    let database = SignatureDatabase::parse(text)
        .map_err(|error| update_error(format!("update database failed validation: {error}")))?;

    fs::create_dir_all(signatures_dir)?;
    let current = signatures_dir.join(CURRENT_DATABASE);
    let state_path = signatures_dir.join(STATE_FILE);
    let previous = signatures_dir.join(PREVIOUS_DATABASE);
    let previous_state = signatures_dir.join(PREVIOUS_STATE_FILE);

    if current.is_file() && state_path.is_file() {
        fs::copy(&current, &previous)?;
        fs::copy(&state_path, &previous_state)?;
    }

    let state = UpdateState {
        version: manifest.database_version,
        installed_at: unix_timestamp(),
        sha256: digest,
        size: manifest.size,
        database_name: database.name().to_string(),
    };

    write_atomic(&current, &database_bytes)?;
    let encoded = serde_json::to_vec_pretty(&state)
        .map_err(|error| update_error(format!("could not encode update state: {error}")))?;
    write_atomic(&state_path, &encoded)?;
    Ok(AppliedUpdate {
        state,
        next_public_key,
    })
}

/// Rolls back to the previously installed database.
///
/// # Errors
///
/// Returns [`OpenAvError::Update`] when no previous generation exists or it
/// fails integrity verification.
pub fn rollback(signatures_dir: &Path) -> Result<UpdateState> {
    let previous = signatures_dir.join(PREVIOUS_DATABASE);
    let previous_state = signatures_dir.join(PREVIOUS_STATE_FILE);
    if !previous.is_file() || !previous_state.is_file() {
        return Err(update_error(
            "no previous update is available to roll back to",
        ));
    }
    let contents = fs::read_to_string(&previous_state)?;
    let state: UpdateState = serde_json::from_str(&contents)
        .map_err(|error| update_error(format!("invalid previous update state: {error}")))?;
    let metadata = fs::metadata(&previous)?;
    if metadata.len() != state.size || sha256_file(&previous)? != state.sha256 {
        return Err(update_error(
            "previous signature database failed integrity verification",
        ));
    }

    let bytes = fs::read(&previous)?;
    write_atomic(&signatures_dir.join(CURRENT_DATABASE), &bytes)?;
    let encoded = serde_json::to_vec_pretty(&state)
        .map_err(|error| update_error(format!("could not encode update state: {error}")))?;
    write_atomic(&signatures_dir.join(STATE_FILE), &encoded)?;
    fs::remove_file(previous)?;
    fs::remove_file(previous_state)?;
    Ok(state)
}

fn write_atomic(path: &Path, contents: &[u8]) -> Result<()> {
    let temp: PathBuf = path.with_extension("tmp");
    let mut file = fs::File::create(&temp)?;
    file.write_all(contents)?;
    file.sync_all()?;
    drop(file);

    // Windows cannot rename over an existing file.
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

fn sha256_bytes(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    openav_core::hex::encode(digest.as_ref())
}

fn sha256_file(path: &Path) -> Result<String> {
    let mut file = fs::File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buffer = vec![0u8; HASH_BUFFER_SIZE];
    loop {
        let read = file.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
    }
    Ok(openav_core::hex::encode(hasher.finalize().as_ref()))
}

fn unix_timestamp() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0)
}

fn update_error(reason: impl Into<String>) -> OpenAvError {
    OpenAvError::update(reason)
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicU64, Ordering};

    use ed25519_dalek::SigningKey;

    use super::{
        CURRENT_DATABASE, STATE_FILE, apply_update, check_update, installed_state, rollback,
    };
    use crate::manifest::UpdateManifest;
    use crate::source::DirectorySource;

    const DATABASE_V1: &str = "\
openav-sigdb 1
name Test Database v1
updated 2026-01-01
sha256 aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa high malware Test.One
";

    const DATABASE_V2: &str = "\
openav-sigdb 1
name Test Database v2
updated 2026-02-01
sha256 aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa high malware Test.One
sha256 bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb high malware Test.Two
";

    struct TempDir {
        path: PathBuf,
    }

    impl TempDir {
        fn new(label: &str) -> Self {
            static COUNTER: AtomicU64 = AtomicU64::new(0);
            let unique = COUNTER.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "openav-updates-{label}-{}-{unique}",
                std::process::id()
            ));
            fs::create_dir_all(&path).unwrap();
            Self { path }
        }

        fn path(&self) -> &Path {
            &self.path
        }

        fn write(&self, relative: &str, contents: &[u8]) -> PathBuf {
            let path = self.path.join(relative);
            if let Some(parent) = path.parent() {
                fs::create_dir_all(parent).unwrap();
            }
            fs::write(&path, contents).unwrap();
            path
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    fn signing_key() -> SigningKey {
        SigningKey::from_bytes(&[7u8; 32])
    }

    fn publish(
        dir: &TempDir,
        version: &str,
        database: &str,
        next: Option<&ed25519_dalek::VerifyingKey>,
    ) -> DirectorySource {
        let manifest = crate::manifest::sign_manifest_with_next(
            &signing_key(),
            version,
            "openav.sigdb",
            database.as_bytes(),
            next,
        )
        .unwrap();
        dir.write(
            "source/manifest.json",
            &serde_json::to_vec_pretty(&manifest).unwrap(),
        );
        dir.write("source/openav.sigdb", database.as_bytes());
        DirectorySource::new(dir.path().join("source"))
    }

    #[test]
    fn applies_checks_and_rolls_back_updates() {
        let dir = TempDir::new("apply");
        let signatures = dir.path().join("signatures");
        let key = signing_key().verifying_key();

        let source_v1 = publish(&dir, "2026.01.01", DATABASE_V1, None);
        assert!(installed_state(&signatures).unwrap().is_none());

        let check = check_update(&source_v1, std::slice::from_ref(&key), &signatures).unwrap();
        assert!(check.is_newer);
        assert_eq!(check.installed_version, None);

        let applied = apply_update(&source_v1, std::slice::from_ref(&key), &signatures).unwrap();
        assert_eq!(applied.state.version, "2026.01.01");
        assert_eq!(applied.state.database_name, "Test Database v1");
        assert!(applied.next_public_key.is_none());
        assert!(signatures.join(CURRENT_DATABASE).is_file());
        assert!(signatures.join(STATE_FILE).is_file());

        let check = check_update(&source_v1, std::slice::from_ref(&key), &signatures).unwrap();
        assert!(!check.is_newer);

        let source_v2 = publish(&dir, "2026.02.01", DATABASE_V2, None);
        let applied = apply_update(&source_v2, std::slice::from_ref(&key), &signatures).unwrap();
        assert_eq!(applied.state.version, "2026.02.01");

        let rolled_back = rollback(&signatures).unwrap();
        assert_eq!(rolled_back.version, "2026.01.01");
        let installed = installed_state(&signatures).unwrap().unwrap();
        assert_eq!(installed.version, "2026.01.01");
    }

    #[test]
    fn reports_authorized_next_key() {
        let dir = TempDir::new("next-key");
        let signatures = dir.path().join("signatures");
        let next = SigningKey::from_bytes(&[9u8; 32]).verifying_key();
        let source = publish(&dir, "2026.03.01", DATABASE_V1, Some(&next));

        let applied = apply_update(&source, &[signing_key().verifying_key()], &signatures).unwrap();
        assert_eq!(applied.next_public_key, Some(next));
    }

    #[test]
    fn rejects_unsigned_or_tampered_manifest() {
        let dir = TempDir::new("tamper-manifest");
        let signatures = dir.path().join("signatures");
        let source = publish(&dir, "2026.01.01", DATABASE_V1, None);
        let key = signing_key().verifying_key();

        let manifest_path = dir.path().join("source/manifest.json");
        let mut manifest: UpdateManifest =
            serde_json::from_slice(&fs::read(&manifest_path).unwrap()).unwrap();
        manifest.database_version = "2026.09.09".to_string();
        fs::write(
            &manifest_path,
            serde_json::to_vec_pretty(&manifest).unwrap(),
        )
        .unwrap();

        let error = apply_update(&source, std::slice::from_ref(&key), &signatures).unwrap_err();
        assert!(error.to_string().contains("signature"));
        assert!(!signatures.join(CURRENT_DATABASE).exists());
    }

    #[test]
    fn rejects_database_that_does_not_match_manifest() {
        let dir = TempDir::new("tamper-database");
        let signatures = dir.path().join("signatures");
        let source = publish(&dir, "2026.01.01", DATABASE_V1, None);
        let key = signing_key().verifying_key();

        dir.write(
            "source/openav.sigdb",
            DATABASE_V1.replace("Test.One", "Test.Ome").as_bytes(),
        );

        let error = apply_update(&source, std::slice::from_ref(&key), &signatures).unwrap_err();
        assert!(error.to_string().contains("SHA-256"));
    }

    #[test]
    fn rejects_revoked_or_wrong_key() {
        let dir = TempDir::new("wrong-key");
        let signatures = dir.path().join("signatures");
        let source = publish(&dir, "2026.01.01", DATABASE_V1, None);
        let other = SigningKey::from_bytes(&[9u8; 32]);
        assert!(apply_update(&source, &[other.verifying_key()], &signatures).is_err());
    }

    #[test]
    fn detects_inconsistent_installed_state() {
        let dir = TempDir::new("inconsistent");
        let signatures = dir.path().join("signatures");
        let key = signing_key().verifying_key();
        let source = publish(&dir, "2026.01.01", DATABASE_V1, None);
        apply_update(&source, std::slice::from_ref(&key), &signatures).unwrap();

        fs::write(signatures.join(CURRENT_DATABASE), b"tampered").unwrap();
        let error = installed_state(&signatures).unwrap_err();
        assert!(error.to_string().contains("metadata"));
    }

    #[test]
    fn rollback_without_previous_fails() {
        let dir = TempDir::new("no-rollback");
        let signatures = dir.path().join("signatures");
        fs::create_dir_all(&signatures).unwrap();
        assert!(rollback(&signatures).is_err());
    }
}

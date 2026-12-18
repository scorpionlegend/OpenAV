//! Persistent trust store for update signing keys.
//!
//! Successor keys authorized by a signed manifest are appended here so
//! rotation does not require out-of-band distribution. The store is protected
//! with owner-only permissions on Unix: anyone who can modify it can bypass
//! update signature verification. On Windows it inherits user-profile ACLs.

use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use ed25519_dalek::VerifyingKey;
use openav_core::{OpenAvError, Result};
use serde::{Deserialize, Serialize};

/// One trusted update signing key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrustedKey {
    /// Ed25519 public key as 64 hex characters.
    pub key: String,
    /// Unix timestamp (seconds) when the key was trusted.
    pub added_at: u64,
    /// Why the key was trusted.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

/// Trusted keys persisted alongside installed updates.
#[derive(Debug)]
pub struct TrustStore {
    path: PathBuf,
    keys: Vec<TrustedKey>,
}

impl TrustStore {
    /// Loads the store, or returns an empty one when the file is absent.
    ///
    /// # Errors
    ///
    /// Returns an error when the file is unreadable, malformed, contains
    /// invalid keys, or (on Unix) is accessible by other users.
    pub fn load(path: impl Into<PathBuf>) -> Result<Self> {
        let path = path.into();
        let keys = if path.exists() {
            check_permissions(&path)?;
            let contents = fs::read_to_string(&path)?;
            serde_json::from_str(&contents).map_err(|error| {
                OpenAvError::update(format!("invalid trust store {}: {error}", path.display()))
            })?
        } else {
            Vec::new()
        };
        let store = Self { path, keys };
        store.validate()?;
        Ok(store)
    }

    /// Path of the backing file.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Stored entries.
    #[must_use]
    pub fn entries(&self) -> &[TrustedKey] {
        &self.keys
    }

    /// Parses stored keys.
    ///
    /// # Errors
    ///
    /// Returns an error when an entry is not a valid Ed25519 public key.
    pub fn keys(&self) -> Result<Vec<VerifyingKey>> {
        self.keys
            .iter()
            .map(|entry| {
                let bytes = openav_core::hex::decode_exact::<32>(&entry.key)
                    .ok_or_else(|| OpenAvError::update("trust store contains an invalid key"))?;
                VerifyingKey::from_bytes(&bytes).map_err(|error| {
                    OpenAvError::update(format!("trust store contains an invalid key: {error}"))
                })
            })
            .collect()
    }

    /// Built-in keys plus stored keys, without duplicates.
    ///
    /// # Errors
    ///
    /// Returns an error when a stored key is invalid.
    pub fn combined_keys(&self, builtin: &[VerifyingKey]) -> Result<Vec<VerifyingKey>> {
        let mut keys = builtin.to_vec();
        for stored in self.keys()? {
            if !keys
                .iter()
                .any(|existing| existing.as_bytes() == stored.as_bytes())
            {
                keys.push(stored);
            }
        }
        Ok(keys)
    }

    /// Adds a key. Returns `false` when it was already present.
    ///
    /// # Errors
    ///
    /// Returns an error when the store cannot be persisted.
    pub fn add(&mut self, key: &VerifyingKey, note: Option<&str>) -> Result<bool> {
        let encoded = openav_core::hex::encode(key.as_bytes());
        if self
            .keys
            .iter()
            .any(|entry| entry.key.eq_ignore_ascii_case(&encoded))
        {
            return Ok(false);
        }
        self.keys.push(TrustedKey {
            key: encoded,
            added_at: now(),
            note: note.map(ToString::to_string),
        });
        self.save()?;
        Ok(true)
    }

    /// Removes a key. Returns `false` when it was not present.
    ///
    /// # Errors
    ///
    /// Returns an error when the store cannot be persisted.
    pub fn remove(&mut self, key: &VerifyingKey) -> Result<bool> {
        let encoded = openav_core::hex::encode(key.as_bytes());
        let before = self.keys.len();
        self.keys
            .retain(|entry| !entry.key.eq_ignore_ascii_case(&encoded));
        let removed = self.keys.len() != before;
        if removed {
            self.save()?;
        }
        Ok(removed)
    }

    fn save(&self) -> Result<()> {
        let encoded = serde_json::to_vec_pretty(&self.keys).map_err(|error| {
            OpenAvError::update(format!("could not encode trust store: {error}"))
        })?;
        if let Some(parent) = self.path.parent() {
            create_private_dir(parent)?;
        }
        write_private_file(&self.path, &encoded)?;
        Ok(())
    }

    fn validate(&self) -> Result<()> {
        let mut seen = std::collections::HashSet::new();
        for entry in &self.keys {
            if openav_core::hex::decode_exact::<32>(&entry.key).is_none() {
                return Err(OpenAvError::update(format!(
                    "trust store contains invalid key '{}'",
                    entry.key
                )));
            }
            if !seen.insert(entry.key.to_ascii_lowercase()) {
                return Err(OpenAvError::update("trust store contains duplicate keys"));
            }
        }
        Ok(())
    }
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0)
}

fn create_private_dir(path: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;

        let mut builder = fs::DirBuilder::new();
        builder.recursive(true).mode(0o700);
        builder.create(path)
    }
    #[cfg(not(unix))]
    {
        fs::create_dir_all(path)
    }
}

fn write_private_file(path: &Path, contents: &[u8]) -> io::Result<()> {
    let temp = path.with_extension("json.tmp");
    let mut options = fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;

        options.mode(0o600);
    }
    let mut file = options.open(&temp)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;

        // `mode` only applies on creation; force it for pre-existing temps.
        file.set_permissions(fs::Permissions::from_mode(0o600))?;
    }
    file.write_all(contents)?;
    file.sync_all()?;
    drop(file);

    if let Err(error) = fs::rename(&temp, path) {
        if path.exists() {
            fs::remove_file(path)?;
            fs::rename(&temp, path)?;
        } else {
            return Err(error);
        }
    }
    Ok(())
}

#[cfg(unix)]
fn check_permissions(path: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;

    let mode = fs::metadata(path)?.permissions().mode() & 0o777;
    if mode & 0o077 != 0 {
        return Err(OpenAvError::update(format!(
            "trust store {} is accessible by other users (mode {mode:o}); run chmod 600",
            path.display()
        )));
    }
    Ok(())
}

#[cfg(not(unix))]
fn check_permissions(_path: &Path) -> Result<()> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    use ed25519_dalek::SigningKey;

    use super::TrustStore;

    fn temp_dir(label: &str) -> PathBuf {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let unique = COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "openav-trust-{label}-{}-{unique}",
            std::process::id()
        ));
        fs::create_dir_all(&path).unwrap();
        path
    }

    fn key() -> ed25519_dalek::VerifyingKey {
        SigningKey::from_bytes(&[7u8; 32]).verifying_key()
    }

    #[test]
    fn adds_and_removes_keys_persistently() {
        let dir = temp_dir("persist");
        let path = dir.join("updates/trusted-keys.json");

        {
            let mut store = TrustStore::load(&path).unwrap();
            assert!(store.add(&key(), Some("unit test")).unwrap());
            assert!(!store.add(&key(), None).unwrap());
            assert_eq!(store.entries().len(), 1);
        }
        {
            let mut store = TrustStore::load(&path).unwrap();
            assert_eq!(store.entries().len(), 1);
            assert_eq!(store.entries()[0].note.as_deref(), Some("unit test"));
            assert_eq!(store.keys().unwrap()[0].as_bytes(), key().as_bytes());
            assert!(store.remove(&key()).unwrap());
            assert!(store.entries().is_empty());
        }

        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn combined_keys_dedupe_builtin() {
        let dir = temp_dir("combined");
        let path = dir.join("trusted-keys.json");
        let mut store = TrustStore::load(&path).unwrap();
        store.add(&key(), None).unwrap();

        let combined = store.combined_keys(&[key()]).unwrap();
        assert_eq!(combined.len(), 1);

        let other = SigningKey::from_bytes(&[9u8; 32]).verifying_key();
        let combined = store.combined_keys(&[other]).unwrap();
        assert_eq!(combined.len(), 2);

        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn rejects_malformed_stores() {
        let dir = temp_dir("malformed");
        let path = dir.join("trusted-keys.json");
        fs::write(&path, b"not json").unwrap();
        assert!(TrustStore::load(&path).is_err());

        fs::write(&path, br#"[{"key": "zz", "added_at": 1}]"#).unwrap();
        assert!(TrustStore::load(&path).is_err());

        let _ = fs::remove_dir_all(dir);
    }

    #[cfg(unix)]
    #[test]
    fn world_accessible_store_is_rejected() {
        use std::os::unix::fs::PermissionsExt;

        let dir = temp_dir("permissions");
        let path = dir.join("trusted-keys.json");
        {
            let mut store = TrustStore::load(&path).unwrap();
            store.add(&key(), None).unwrap();
        }
        let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);

        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        let error = TrustStore::load(&path).unwrap_err();
        assert!(error.to_string().contains("accessible by other users"));

        let _ = fs::remove_dir_all(dir);
    }
}

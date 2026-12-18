//! Persistent digest allowlist for reviewed false positives.
//!
//! Entries are explicit trust decisions. They are stored separately from
//! threat history so scans can consult them without loading anything else.

use std::fs;
use std::path::PathBuf;

use openav_core::{OpenAvError, Result};
use serde::{Deserialize, Serialize};

use crate::history::unix_timestamp;
use crate::storage::write_private_file;

/// One trusted file digest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AllowlistEntry {
    /// SHA-256 digest, lowercase hexadecimal.
    pub sha256: String,
    /// Unix timestamp (seconds).
    pub added_at: u64,
    /// Why the digest was trusted.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

/// Allowlist persisted as one JSON document.
#[derive(Debug)]
pub(crate) struct Allowlist {
    path: PathBuf,
    entries: Vec<AllowlistEntry>,
}

impl Allowlist {
    /// Loads and validates the allowlist, or returns an empty one when the
    /// file does not exist.
    pub fn load(path: PathBuf) -> Result<Self> {
        let entries = if path.exists() {
            let contents = fs::read_to_string(&path)?;
            serde_json::from_str(&contents).map_err(|error| {
                OpenAvError::threat_management(format!(
                    "invalid allowlist {}: {error}",
                    path.display()
                ))
            })?
        } else {
            Vec::new()
        };
        let allowlist = Self { path, entries };
        allowlist.validate()?;
        Ok(allowlist)
    }

    pub fn entries(&self) -> &[AllowlistEntry] {
        &self.entries
    }

    pub fn hashes(&self) -> impl Iterator<Item = &str> {
        self.entries.iter().map(|entry| entry.sha256.as_str())
    }

    /// Adds a digest. Returns `false` when it was already present.
    pub fn add(&mut self, sha256: &str, note: Option<&str>) -> Result<bool> {
        let normalized = sha256.to_ascii_lowercase();
        if openav_core::hex::decode_exact::<32>(&normalized).is_none() {
            return Err(OpenAvError::threat_management(
                "allowlist entry must be a 64-character SHA-256 digest",
            ));
        }
        if self.entries.iter().any(|entry| entry.sha256 == normalized) {
            return Ok(false);
        }
        self.entries.push(AllowlistEntry {
            sha256: normalized,
            added_at: unix_timestamp(),
            note: note.map(ToString::to_string),
        });
        self.save()?;
        Ok(true)
    }

    /// Removes a digest. Returns `false` when it was not present.
    pub fn remove(&mut self, sha256: &str) -> Result<bool> {
        let normalized = sha256.to_ascii_lowercase();
        let before = self.entries.len();
        self.entries.retain(|entry| entry.sha256 != normalized);
        let removed = self.entries.len() != before;
        if removed {
            self.save()?;
        }
        Ok(removed)
    }

    fn save(&self) -> Result<()> {
        let encoded = serde_json::to_vec_pretty(&self.entries).map_err(|error| {
            OpenAvError::threat_management(format!("could not encode allowlist: {error}"))
        })?;
        let temp = self.path.with_extension("json.tmp");
        write_private_file(&temp, &encoded)?;
        if let Err(error) = fs::rename(&temp, &self.path) {
            if self.path.exists() {
                fs::remove_file(&self.path)?;
                fs::rename(&temp, &self.path)?;
            } else {
                return Err(error.into());
            }
        }
        Ok(())
    }

    fn validate(&self) -> Result<()> {
        let mut seen = std::collections::HashSet::new();
        for entry in &self.entries {
            if openav_core::hex::decode_exact::<32>(&entry.sha256).is_none() {
                return Err(OpenAvError::threat_management(format!(
                    "allowlist contains an invalid digest '{}'",
                    entry.sha256
                )));
            }
            if !seen.insert(entry.sha256.as_str()) {
                return Err(OpenAvError::threat_management(format!(
                    "allowlist contains duplicate digest '{}'",
                    entry.sha256
                )));
            }
        }
        Ok(())
    }
}

//! Hardened quarantine vault.
//!
//! Stored objects use a non-executable extension, private permissions, and
//! are verified by SHA-256 before restoration. IDs are validated before being
//! joined to any path, which prevents traversal outside the vault.

use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use openav_core::{
    Confidence, Detection, DetectorKind, OpenAvError, Result, Severity, ThreatClassification,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::history::unix_timestamp;
use crate::id;
use crate::storage::{create_private_file, write_private_file};

const COPY_BUFFER_SIZE: usize = 64 * 1024;
const OBJECT_EXTENSION: &str = "quarantine";

/// Metadata for one quarantined file.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct QuarantineEntry {
    /// Unique identifier and file stem in the vault.
    pub id: String,
    /// Unix timestamp (seconds) when the file was quarantined.
    pub quarantined_at: u64,
    /// Path the file was moved from.
    pub original_path: String,
    /// Size in bytes.
    pub file_size: u64,
    /// SHA-256 digest of the stored bytes, lowercase hexadecimal.
    pub sha256: String,
    /// Threat or test-file name.
    pub threat_name: String,
    /// Finding category.
    pub classification: ThreatClassification,
    /// Assigned severity.
    pub severity: Severity,
    /// Detector confidence.
    pub confidence: Confidence,
    /// Detector that produced the finding.
    pub detector: DetectorKind,
    /// Why the file was flagged.
    pub explanation: String,
}

impl QuarantineEntry {
    fn validate(&self) -> Result<()> {
        id::validate(&self.id)?;
        if self.original_path.trim().is_empty() {
            return Err(OpenAvError::threat_management(
                "quarantine entry has an empty original path",
            ));
        }
        if self.threat_name.trim().is_empty() {
            return Err(OpenAvError::threat_management(
                "quarantine entry has an empty threat name",
            ));
        }
        if openav_core::hex::decode_exact::<32>(&self.sha256).is_none() {
            return Err(OpenAvError::threat_management(format!(
                "quarantine entry '{}' has an invalid SHA-256 digest",
                self.id
            )));
        }
        Ok(())
    }
}

/// File-backed quarantine store.
#[derive(Debug, Clone)]
pub(crate) struct QuarantineVault {
    objects: PathBuf,
    metadata: PathBuf,
}

impl QuarantineVault {
    pub fn new(quarantine_root: PathBuf) -> Self {
        Self {
            objects: quarantine_root.join("objects"),
            metadata: quarantine_root.join("meta"),
        }
    }

    /// Moves `source` into quarantine after storing its contents and
    /// metadata. The original is only removed once both are durable.
    pub fn quarantine_file(&self, source: &Path, detection: &Detection) -> Result<QuarantineEntry> {
        let metadata = fs::metadata(source)?;
        if !metadata.is_file() {
            return Err(OpenAvError::threat_management(format!(
                "{} is not a regular file",
                source.display()
            )));
        }

        let threat_id = id::generate(source, metadata.len());
        let object_path = self.object_path(&threat_id);
        let meta_path = self.meta_path(&threat_id);
        if object_path.exists() || meta_path.exists() {
            return Err(OpenAvError::threat_management(
                "quarantine id collision; try again",
            ));
        }

        let mut source_file = fs::File::open(source)?;
        let mut object_file = create_private_file(&object_path)?;
        let mut hasher = Sha256::new();
        let mut total = 0u64;
        let mut buffer = vec![0u8; COPY_BUFFER_SIZE];

        let copy_result = (|| -> std::io::Result<()> {
            loop {
                let read = source_file.read(&mut buffer)?;
                if read == 0 {
                    break;
                }
                hasher.update(&buffer[..read]);
                object_file.write_all(&buffer[..read])?;
                total += read as u64;
            }
            object_file.sync_all()
        })();

        if let Err(error) = copy_result {
            drop(object_file);
            let _ = fs::remove_file(&object_path);
            return Err(error.into());
        }
        drop(object_file);

        let entry = QuarantineEntry {
            id: threat_id.clone(),
            quarantined_at: unix_timestamp(),
            original_path: source.display().to_string(),
            file_size: total,
            sha256: openav_core::hex::encode(&hasher.finalize()),
            threat_name: detection.threat_name.clone(),
            classification: detection.classification,
            severity: detection.severity,
            confidence: detection.confidence,
            detector: detection.detector,
            explanation: detection.explanation.clone(),
        };

        let encoded = serde_json::to_vec_pretty(&entry).map_err(|error| {
            OpenAvError::threat_management(format!("could not encode quarantine metadata: {error}"))
        })?;
        if let Err(error) = write_private_file(&meta_path, &encoded) {
            let _ = fs::remove_file(&object_path);
            return Err(error.into());
        }

        if let Err(error) = fs::remove_file(source) {
            let _ = fs::remove_file(&object_path);
            let _ = fs::remove_file(&meta_path);
            return Err(error.into());
        }

        Ok(entry)
    }

    /// Returns metadata for one entry after path and digest validation.
    pub fn get(&self, threat_id: &str) -> Result<QuarantineEntry> {
        id::validate(threat_id)?;
        let meta_path = self.meta_path(threat_id);
        if !meta_path.is_file() {
            return Err(OpenAvError::threat_management(format!(
                "quarantine entry '{threat_id}' not found"
            )));
        }
        let contents = fs::read_to_string(&meta_path)?;
        let entry: QuarantineEntry = serde_json::from_str(&contents).map_err(|error| {
            OpenAvError::threat_management(format!(
                "invalid quarantine metadata {}: {error}",
                meta_path.display()
            ))
        })?;
        entry.validate()?;
        if entry.id != threat_id {
            return Err(OpenAvError::threat_management(format!(
                "quarantine metadata id '{}' does not match file name '{threat_id}'",
                entry.id
            )));
        }
        if !self.object_path(threat_id).is_file() {
            return Err(OpenAvError::threat_management(format!(
                "quarantine object for '{threat_id}' is missing"
            )));
        }
        Ok(entry)
    }

    /// Lists every valid entry, newest first.
    pub fn list(&self) -> Result<Vec<QuarantineEntry>> {
        let mut entries = Vec::new();
        for item in fs::read_dir(&self.metadata)? {
            let item = item?;
            if !item.file_type()?.is_file() {
                continue;
            }
            let path = item.path();
            if path.extension().and_then(|extension| extension.to_str()) != Some("json") {
                continue;
            }
            let contents = fs::read_to_string(&path)?;
            let entry: QuarantineEntry = serde_json::from_str(&contents).map_err(|error| {
                OpenAvError::threat_management(format!(
                    "invalid quarantine metadata {}: {error}",
                    path.display()
                ))
            })?;
            entry.validate()?;
            entries.push(entry);
        }
        entries.sort_by(|left, right| {
            right
                .quarantined_at
                .cmp(&left.quarantined_at)
                .then_with(|| left.id.cmp(&right.id))
        });
        Ok(entries)
    }

    /// Restores an entry after verifying its digest and size.
    ///
    /// The destination must not exist. Data is written to a temporary file in
    /// the destination directory and renamed into place only after the digest
    /// matches.
    pub fn restore(&self, threat_id: &str, destination: Option<&Path>) -> Result<PathBuf> {
        let entry = self.get(threat_id)?;
        let object_path = self.object_path(threat_id);
        let destination =
            destination.map_or_else(|| PathBuf::from(&entry.original_path), Path::to_path_buf);
        if destination.exists() {
            return Err(OpenAvError::threat_management(format!(
                "destination {} already exists; refusing to overwrite",
                destination.display()
            )));
        }

        let parent = destination.parent().unwrap_or_else(|| Path::new("."));
        fs::create_dir_all(parent)?;
        let file_name = destination.file_name().ok_or_else(|| {
            OpenAvError::threat_management("restore destination has no file name")
        })?;
        let temp_path = destination.with_file_name(format!(
            ".{}-openav-restore-{threat_id}",
            file_name.to_string_lossy()
        ));

        let mut source = fs::File::open(&object_path)?;
        let mut options = fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;

            options.mode(0o644);
        }
        let mut temp_file = options.open(&temp_path)?;

        let mut hasher = Sha256::new();
        let mut total = 0u64;
        let mut buffer = vec![0u8; COPY_BUFFER_SIZE];
        let copy_result = (|| -> std::io::Result<()> {
            loop {
                let read = source.read(&mut buffer)?;
                if read == 0 {
                    break;
                }
                hasher.update(&buffer[..read]);
                temp_file.write_all(&buffer[..read])?;
                total += read as u64;
            }
            temp_file.sync_all()
        })();

        if let Err(error) = copy_result {
            drop(temp_file);
            let _ = fs::remove_file(&temp_path);
            return Err(error.into());
        }
        drop(temp_file);

        let digest = openav_core::hex::encode(&hasher.finalize());
        if total != entry.file_size || digest != entry.sha256 {
            let _ = fs::remove_file(&temp_path);
            return Err(OpenAvError::threat_management(format!(
                "quarantine entry '{threat_id}' failed integrity verification"
            )));
        }

        if let Err(error) = fs::rename(&temp_path, &destination) {
            let _ = fs::remove_file(&temp_path);
            return Err(error.into());
        }

        // Cleanup failures leave an orphaned entry but never lose the
        // restored file. Remove metadata first so a listing cannot point at a
        // missing object.
        let _ = fs::remove_file(self.meta_path(threat_id));
        let _ = fs::remove_file(&object_path);
        Ok(destination)
    }

    /// Permanently deletes a quarantined copy.
    pub fn remove(&self, threat_id: &str) -> Result<()> {
        let _entry = self.get(threat_id)?;
        fs::remove_file(self.object_path(threat_id))?;
        fs::remove_file(self.meta_path(threat_id))?;
        Ok(())
    }

    fn object_path(&self, threat_id: &str) -> PathBuf {
        self.objects.join(format!("{threat_id}.{OBJECT_EXTENSION}"))
    }

    fn meta_path(&self, threat_id: &str) -> PathBuf {
        self.metadata.join(format!("{threat_id}.json"))
    }
}

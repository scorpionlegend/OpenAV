//! High-level threat management tying history and quarantine together.

use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};

use openav_core::{Detection, OpenAvError, Result};
use sha2::{Digest, Sha256};

use crate::allowlist::{Allowlist, AllowlistEntry};
use crate::history::{ThreatAction, ThreatHistory, ThreatRecord, unix_timestamp};
use crate::quarantine::{QuarantineEntry, QuarantineVault};
use crate::storage::{DataPaths, default_data_dir};

const HASH_BUFFER_SIZE: usize = 64 * 1024;

/// Coordinates threat history and the quarantine vault under one data
/// directory.
#[derive(Debug)]
pub struct ThreatManager {
    data_dir: PathBuf,
    history: ThreatHistory,
    quarantine: QuarantineVault,
    allowlist: Allowlist,
}

impl ThreatManager {
    /// Opens (and creates) a threat store rooted at `data_dir`.
    ///
    /// # Errors
    ///
    /// Returns an error when the layout cannot be created or existing history
    /// is corrupt.
    pub fn open(data_dir: impl Into<PathBuf>) -> Result<Self> {
        let paths = DataPaths::new(data_dir);
        paths.ensure_layout()?;
        let history = ThreatHistory::load(paths.history_file.clone())?;
        let quarantine = QuarantineVault::new(paths.quarantine_root.clone());
        let allowlist = Allowlist::load(paths.allowlist_file.clone())?;
        Ok(Self {
            data_dir: paths.root,
            history,
            quarantine,
            allowlist,
        })
    }

    /// Opens the platform default data directory.
    ///
    /// # Errors
    ///
    /// Returns an error when no directory can be determined (set
    /// `OPENAV_DATA_DIR`) or the store cannot be opened.
    pub fn open_default() -> Result<Self> {
        let directory = default_data_dir().ok_or_else(|| {
            OpenAvError::threat_management(
                "could not determine a data directory; set OPENAV_DATA_DIR",
            )
        })?;
        Self::open(directory)
    }

    /// Root directory holding history and quarantine data.
    #[must_use]
    pub fn data_dir(&self) -> &Path {
        &self.data_dir
    }

    /// All threat records, oldest first.
    #[must_use]
    pub fn history(&self) -> &[ThreatRecord] {
        self.history.records()
    }

    /// Quarantined entries, newest first.
    ///
    /// # Errors
    ///
    /// Returns an error when vault metadata is unreadable or corrupt.
    pub fn quarantine_entries(&self) -> Result<Vec<QuarantineEntry>> {
        self.quarantine.list()
    }

    /// Returns one quarantined entry by ID.
    ///
    /// # Errors
    ///
    /// Returns an error for invalid IDs, missing entries, or corrupt metadata.
    pub fn quarantine_entry(&self, threat_id: &str) -> Result<QuarantineEntry> {
        self.quarantine.get(threat_id)
    }

    /// Records a detection without touching the file.
    ///
    /// # Errors
    ///
    /// Returns an error when the file cannot be hashed or history cannot be
    /// persisted.
    pub fn record_detection(&mut self, detection: &Detection, path: &Path) -> Result<ThreatRecord> {
        let (size, digest) = hash_file(path)?;
        let record = ThreatRecord::from_detection(
            crate::id::generate(path, size),
            detection,
            path,
            size,
            digest,
            ThreatAction::Detected,
        );
        self.history.append(record.clone())?;
        Ok(record)
    }

    /// Moves a detected file into quarantine and records it in history.
    ///
    /// # Errors
    ///
    /// Returns an error when the vault or history cannot be written. The
    /// original file is only removed after the vault copy is durable.
    pub fn quarantine_file(&mut self, detection: &Detection, path: &Path) -> Result<ThreatRecord> {
        let entry = self.quarantine.quarantine_file(path, detection)?;
        let record = ThreatRecord {
            id: entry.id.clone(),
            recorded_at: unix_timestamp(),
            threat_name: entry.threat_name.clone(),
            classification: entry.classification,
            severity: entry.severity,
            confidence: entry.confidence,
            detector: entry.detector,
            explanation: entry.explanation.clone(),
            original_path: entry.original_path.clone(),
            file_size: entry.file_size,
            sha256: entry.sha256.clone(),
            action: ThreatAction::Quarantined,
            note: None,
        };
        self.history.append(record.clone())?;
        Ok(record)
    }

    /// Restores a quarantined file after integrity verification.
    ///
    /// # Errors
    ///
    /// Returns an error for unknown IDs, tampered objects, or an existing
    /// destination.
    pub fn restore(&mut self, threat_id: &str, destination: Option<&Path>) -> Result<PathBuf> {
        let restored = self.quarantine.restore(threat_id, destination)?;
        if self.history.find(threat_id).is_some() {
            self.history
                .update(threat_id, ThreatAction::Restored, None)?;
        }
        Ok(restored)
    }

    /// Permanently removes a quarantined copy.
    ///
    /// # Errors
    ///
    /// Returns an error for unknown IDs or filesystem failures.
    pub fn remove(&mut self, threat_id: &str) -> Result<()> {
        self.quarantine.remove(threat_id)?;
        if self.history.find(threat_id).is_some() {
            self.history
                .update(threat_id, ThreatAction::Removed, None)?;
        }
        Ok(())
    }

    /// Marks a history record as a false positive.
    ///
    /// # Errors
    ///
    /// Returns an error when the record does not exist or history cannot be
    /// persisted.
    pub fn mark_false_positive(&mut self, threat_id: &str, note: Option<&str>) -> Result<()> {
        self.history
            .update(threat_id, ThreatAction::ReportedFalsePositive, note)
    }

    /// Reviewed allowlist entries.
    #[must_use]
    pub fn allowlist_entries(&self) -> &[AllowlistEntry] {
        self.allowlist.entries()
    }

    /// Adds a digest to the allowlist.
    ///
    /// # Errors
    ///
    /// Returns an error for invalid digests or when the allowlist cannot be
    /// persisted.
    pub fn add_allowlist_entry(&mut self, sha256: &str, note: Option<&str>) -> Result<bool> {
        self.allowlist.add(sha256, note)
    }

    /// Removes a digest from the allowlist.
    ///
    /// # Errors
    ///
    /// Returns an error when the allowlist cannot be persisted.
    pub fn remove_allowlist_entry(&mut self, sha256: &str) -> Result<bool> {
        self.allowlist.remove(sha256)
    }
}

fn hash_file(path: &Path) -> Result<(u64, String)> {
    let mut file = fs::File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buffer = vec![0u8; HASH_BUFFER_SIZE];
    let mut total = 0u64;
    loop {
        let read = file.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
        total += read as u64;
    }
    Ok((total, openav_core::hex::encode(&hasher.finalize())))
}

#[cfg(test)]
mod tests {
    use std::fs;

    use openav_core::{Confidence, Detection, DetectorKind, Severity, ThreatClassification};

    use super::ThreatManager;
    use crate::history::ThreatAction;
    use crate::test_support::TempDir;

    fn detection() -> Detection {
        Detection::new(
            "Test.Threat",
            ThreatClassification::Malware,
            Severity::High,
            Confidence::CERTAIN,
            DetectorKind::Signature,
            "test signature matched",
        )
    }

    fn manager(dir: &TempDir) -> ThreatManager {
        ThreatManager::open(dir.path().join("data")).unwrap()
    }

    #[test]
    fn quarantine_then_restore_round_trips() {
        let dir = TempDir::new("threat-restore");
        let sample = dir.write("sample.bin", b"harmless quarantine fixture");
        let mut manager = manager(&dir);

        let record = manager.quarantine_file(&detection(), &sample).unwrap();
        assert!(!sample.exists());
        assert_eq!(manager.history().len(), 1);
        assert_eq!(manager.history()[0].action, ThreatAction::Quarantined);

        let entries = manager.quarantine_entries().unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].id, record.id);

        let restored = manager.restore(&record.id, None).unwrap();
        assert_eq!(restored, sample);
        assert_eq!(fs::read(&sample).unwrap(), b"harmless quarantine fixture");
        assert!(manager.quarantine_entries().unwrap().is_empty());
        assert_eq!(manager.history()[0].action, ThreatAction::Restored);
    }

    #[test]
    fn restore_to_explicit_destination() {
        let dir = TempDir::new("threat-destination");
        let sample = dir.write("sample.bin", b"payload");
        let mut manager = manager(&dir);
        let record = manager.quarantine_file(&detection(), &sample).unwrap();

        let destination = dir.path().join("restored").join("copy.bin");
        let restored = manager.restore(&record.id, Some(&destination)).unwrap();
        assert_eq!(restored, destination);
        assert_eq!(fs::read(&destination).unwrap(), b"payload");
    }

    #[test]
    fn restore_refuses_existing_destination() {
        let dir = TempDir::new("threat-existing");
        let sample = dir.write("sample.bin", b"payload");
        let mut manager = manager(&dir);
        let record = manager.quarantine_file(&detection(), &sample).unwrap();

        let destination = dir.write("occupied.bin", b"do not overwrite");
        let error = manager.restore(&record.id, Some(&destination)).unwrap_err();
        assert!(error.to_string().contains("already exists"));
        assert_eq!(fs::read(&destination).unwrap(), b"do not overwrite");
    }

    #[test]
    fn tampered_object_fails_integrity_check() {
        let dir = TempDir::new("threat-tamper");
        let sample = dir.write("sample.bin", b"original bytes");
        let mut manager = manager(&dir);
        let record = manager.quarantine_file(&detection(), &sample).unwrap();

        let object = dir
            .path()
            .join("data")
            .join("quarantine")
            .join("objects")
            .join(format!("{}.quarantine", record.id));
        fs::write(&object, b"tampered!").unwrap();

        let destination = dir.path().join("restored.bin");
        let error = manager.restore(&record.id, Some(&destination)).unwrap_err();
        assert!(error.to_string().contains("integrity"));
        assert!(!destination.exists());
    }

    #[test]
    fn remove_deletes_quarantined_copy() {
        let dir = TempDir::new("threat-remove");
        let sample = dir.write("sample.bin", b"payload");
        let mut manager = manager(&dir);
        let record = manager.quarantine_file(&detection(), &sample).unwrap();

        manager.remove(&record.id).unwrap();
        assert!(manager.quarantine_entries().unwrap().is_empty());
        assert_eq!(manager.history()[0].action, ThreatAction::Removed);
        assert!(!sample.exists());
    }

    #[test]
    fn record_only_leaves_file_in_place() {
        let dir = TempDir::new("threat-record");
        let sample = dir.write("sample.bin", b"payload");
        let mut manager = manager(&dir);

        let record = manager.record_detection(&detection(), &sample).unwrap();
        assert!(sample.exists());
        assert_eq!(record.action, ThreatAction::Detected);
        assert_eq!(record.file_size, 7);
        assert_eq!(record.sha256.len(), 64);
        assert!(record.sha256.bytes().all(|byte| byte.is_ascii_hexdigit()));
    }

    #[test]
    fn false_positive_updates_history() {
        let dir = TempDir::new("threat-fp");
        let sample = dir.write("sample.bin", b"payload");
        let mut manager = manager(&dir);
        let record = manager.record_detection(&detection(), &sample).unwrap();

        manager
            .mark_false_positive(&record.id, Some("legitimate installer"))
            .unwrap();
        let updated = &manager.history()[0];
        assert_eq!(updated.action, ThreatAction::ReportedFalsePositive);
        assert_eq!(updated.note.as_deref(), Some("legitimate installer"));
    }

    #[test]
    fn rejects_path_traversal_ids() {
        let dir = TempDir::new("threat-traversal");
        let mut manager = manager(&dir);
        let error = manager.restore("../../escape", None).unwrap_err();
        assert!(error.to_string().contains("invalid threat id"));
    }

    #[test]
    fn allowlist_entries_persist_and_remove() {
        let dir = TempDir::new("threat-allowlist");
        let digest = "ab".repeat(32);

        {
            let mut manager = manager(&dir);
            assert!(
                manager
                    .add_allowlist_entry(&digest, Some("vendor tool"))
                    .unwrap()
            );
            assert!(!manager.add_allowlist_entry(&digest, None).unwrap());
            assert_eq!(manager.allowlist_entries().len(), 1);
            assert_eq!(
                manager.allowlist_entries()[0].note.as_deref(),
                Some("vendor tool")
            );
            assert_eq!(
                crate::load_allowlist_hashes(&dir.path().join("data")).unwrap(),
                vec![digest.clone()]
            );
        }

        {
            let mut manager = manager(&dir);
            assert_eq!(manager.allowlist_entries().len(), 1);
            assert!(manager.remove_allowlist_entry(&digest).unwrap());
            assert!(manager.allowlist_entries().is_empty());
        }
    }

    #[cfg(unix)]
    #[test]
    fn vault_permissions_are_private() {
        use std::os::unix::fs::PermissionsExt;

        let dir = TempDir::new("threat-permissions");
        let sample = dir.write("sample.bin", b"payload");
        let mut manager = manager(&dir);
        let record = manager.quarantine_file(&detection(), &sample).unwrap();

        let object = dir
            .path()
            .join("data")
            .join("quarantine")
            .join("objects")
            .join(format!("{}.quarantine", record.id));
        let mode = fs::metadata(&object).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);

        let vault = dir.path().join("data").join("quarantine");
        let mode = fs::metadata(vault).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o700);
    }
}

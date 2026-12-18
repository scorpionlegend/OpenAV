//! Persistent threat history.

use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use openav_core::{
    Confidence, Detection, DetectorKind, OpenAvError, Result, Severity, ThreatClassification,
};
use serde::{Deserialize, Serialize};

use crate::id;
use crate::storage::write_private_file;

/// Last known action for a threat record.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ThreatAction {
    /// File was detected but left untouched.
    Detected,
    /// File was moved into quarantine.
    Quarantined,
    /// File was restored from quarantine.
    Restored,
    /// Quarantined copy was deleted.
    Removed,
    /// Finding was reported as a false positive.
    ReportedFalsePositive,
}

impl ThreatAction {
    /// Lowercase identifier used in reports.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Detected => "detected",
            Self::Quarantined => "quarantined",
            Self::Restored => "restored",
            Self::Removed => "removed",
            Self::ReportedFalsePositive => "reported-false-positive",
        }
    }
}

/// One detection and its lifecycle.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ThreatRecord {
    /// Unique identifier, also used as the quarantine entry ID.
    pub id: String,
    /// Unix timestamp (seconds).
    pub recorded_at: u64,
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
    /// Path the file was found at.
    pub original_path: String,
    /// Size in bytes.
    pub file_size: u64,
    /// SHA-256 digest as lowercase hexadecimal.
    pub sha256: String,
    /// Last known action.
    pub action: ThreatAction,
    /// Optional analyst note (for example a false-positive reason).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

impl ThreatRecord {
    /// Builds a record from a detection and file facts.
    #[must_use]
    pub fn from_detection(
        id: String,
        detection: &Detection,
        path: &Path,
        file_size: u64,
        sha256: String,
        action: ThreatAction,
    ) -> Self {
        Self {
            id,
            recorded_at: unix_timestamp(),
            threat_name: detection.threat_name.clone(),
            classification: detection.classification,
            severity: detection.severity,
            confidence: detection.confidence,
            detector: detection.detector,
            explanation: detection.explanation.clone(),
            original_path: path.display().to_string(),
            file_size,
            sha256,
            action,
            note: None,
        }
    }
}

/// Current Unix timestamp in seconds.
pub(crate) fn unix_timestamp() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0)
}

/// Append-oriented history persisted as one JSON document.
#[derive(Debug)]
pub(crate) struct ThreatHistory {
    path: PathBuf,
    records: Vec<ThreatRecord>,
}

impl ThreatHistory {
    /// Loads history from disk, validating every record.
    pub fn load(path: PathBuf) -> Result<Self> {
        let records = if path.exists() {
            let contents = fs::read_to_string(&path)?;
            serde_json::from_str(&contents).map_err(|error| {
                OpenAvError::threat_management(format!(
                    "invalid threat history {}: {error}",
                    path.display()
                ))
            })?
        } else {
            Vec::new()
        };
        let history = Self { path, records };
        history.validate()?;
        Ok(history)
    }

    pub fn records(&self) -> &[ThreatRecord] {
        &self.records
    }

    pub fn find(&self, threat_id: &str) -> Option<&ThreatRecord> {
        self.records.iter().find(|record| record.id == threat_id)
    }

    /// Appends a record and persists the history atomically.
    pub fn append(&mut self, record: ThreatRecord) -> Result<()> {
        if self.find(&record.id).is_some() {
            return Err(OpenAvError::threat_management(format!(
                "threat record '{}' already exists",
                record.id
            )));
        }
        self.records.push(record);
        self.save()
    }

    /// Updates the action (and optionally the note) of a record.
    pub fn update(
        &mut self,
        threat_id: &str,
        action: ThreatAction,
        note: Option<&str>,
    ) -> Result<()> {
        let record = self
            .records
            .iter_mut()
            .find(|record| record.id == threat_id)
            .ok_or_else(|| {
                OpenAvError::threat_management(format!("threat record '{threat_id}' not found"))
            })?;
        record.action = action;
        if let Some(note) = note {
            record.note = Some(note.to_string());
        }
        self.save()
    }

    fn save(&self) -> Result<()> {
        let encoded = serde_json::to_vec_pretty(&self.records).map_err(|error| {
            OpenAvError::threat_management(format!("could not encode threat history: {error}"))
        })?;
        let temp = self.path.with_extension("json.tmp");
        write_private_file(&temp, &encoded)?;

        // Windows cannot rename over an existing file, so replace explicitly.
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
        let mut seen = HashSet::new();
        for record in &self.records {
            id::validate(&record.id)?;
            if !seen.insert(record.id.as_str()) {
                return Err(OpenAvError::threat_management(format!(
                    "duplicate threat record id '{}'",
                    record.id
                )));
            }
            if record.threat_name.trim().is_empty() {
                return Err(OpenAvError::threat_management(
                    "threat history contains a record without a threat name",
                ));
            }
            if openav_core::hex::decode_exact::<32>(&record.sha256).is_none() {
                return Err(OpenAvError::threat_management(format!(
                    "threat record '{}' has an invalid SHA-256 digest",
                    record.id
                )));
            }
        }
        Ok(())
    }
}

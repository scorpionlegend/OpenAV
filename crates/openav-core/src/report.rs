//! Aggregated scan results.

use std::path::PathBuf;

use serde::Serialize;

use crate::detection::Detection;

/// A non-fatal problem encountered while scanning.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ScanError {
    /// Path that could not be processed.
    pub path: String,
    /// Human-readable description of the problem.
    pub message: String,
}

impl ScanError {
    /// Creates a scan error for a path.
    #[must_use]
    pub fn new(path: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            path: path.into(),
            message: message.into(),
        }
    }
}

/// Summary of a completed (or cancelled) scan.
///
/// Per-file errors do not abort a scan; they are collected here so a caller
/// can decide how to report them.
#[derive(Debug, Clone, Serialize)]
pub struct ScanReport {
    /// Root path the scan started from.
    pub root: PathBuf,
    /// Number of files fully inspected.
    pub files_scanned: u64,
    /// Number of entries deliberately not inspected.
    pub files_skipped: u64,
    /// Total bytes read while scanning, including archive members.
    pub bytes_scanned: u64,
    /// Archive members inspected.
    pub archive_entries_scanned: u64,
    /// Archive members deliberately skipped.
    pub archive_entries_skipped: u64,
    /// Files skipped by detectors because their digest was allowlisted.
    pub files_allowed: u64,
    /// Findings produced by detectors.
    pub detections: Vec<Detection>,
    /// Recoverable errors encountered during the scan.
    pub errors: Vec<ScanError>,
    /// Wall-clock duration of the scan.
    pub duration_ms: u64,
    /// Whether the scan stopped early because it was cancelled.
    pub cancelled: bool,
}

impl ScanReport {
    /// Creates an empty report rooted at `root`.
    #[must_use]
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self {
            root: root.into(),
            files_scanned: 0,
            files_skipped: 0,
            bytes_scanned: 0,
            archive_entries_scanned: 0,
            archive_entries_skipped: 0,
            files_allowed: 0,
            detections: Vec::new(),
            errors: Vec::new(),
            duration_ms: 0,
            cancelled: false,
        }
    }

    /// Returns `true` when no detections were produced.
    #[must_use]
    pub fn is_clean(&self) -> bool {
        self.detections.is_empty()
    }

    /// Returns `true` when recoverable errors were recorded.
    #[must_use]
    pub fn has_errors(&self) -> bool {
        !self.errors.is_empty()
    }

    /// Returns the number of detections.
    #[must_use]
    pub fn detection_count(&self) -> usize {
        self.detections.len()
    }

    /// Merges another report into this one, keeping this report's root.
    pub fn merge(&mut self, other: Self) {
        self.files_scanned += other.files_scanned;
        self.files_skipped += other.files_skipped;
        self.bytes_scanned += other.bytes_scanned;
        self.archive_entries_scanned += other.archive_entries_scanned;
        self.archive_entries_skipped += other.archive_entries_skipped;
        self.files_allowed += other.files_allowed;
        self.detections.extend(other.detections);
        self.errors.extend(other.errors);
        self.duration_ms += other.duration_ms;
        self.cancelled |= other.cancelled;
    }
}

#[cfg(test)]
mod tests {
    use super::ScanReport;
    use crate::DetectorKind;
    use crate::detection::Detection;
    use crate::threat::{Confidence, Severity, ThreatClassification};

    #[test]
    fn empty_report_is_clean() {
        let report = ScanReport::new(".");
        assert!(report.is_clean());
        assert!(!report.has_errors());
    }

    #[test]
    fn report_with_detection_is_not_clean() {
        let mut report = ScanReport::new(".");
        report.detections.push(Detection::new(
            "Test",
            ThreatClassification::Malware,
            Severity::High,
            Confidence::CERTAIN,
            DetectorKind::Signature,
            "test",
        ));
        assert!(!report.is_clean());
        assert_eq!(report.detection_count(), 1);
    }

    #[test]
    fn merge_accumulates_counters() {
        let mut first = ScanReport::new("a");
        first.files_scanned = 1;
        first.bytes_scanned = 10;
        let mut second = ScanReport::new("b");
        second.files_scanned = 2;
        second.bytes_scanned = 20;
        second.errors.push(crate::ScanError::new("b/x", "denied"));
        first.merge(second);
        assert_eq!(first.files_scanned, 3);
        assert_eq!(first.bytes_scanned, 30);
        assert_eq!(first.errors.len(), 1);
        assert_eq!(first.root, std::path::PathBuf::from("a"));
    }
}

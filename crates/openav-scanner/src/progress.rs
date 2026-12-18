//! Scan progress reporting.

use std::path::Path;

use openav_core::{Detection, ScanReport};

/// Receives progress events during a scan.
///
/// All methods have no-op defaults so implementations only override what they
/// need. Returning `true` from [`ProgressReporter::is_cancelled`] stops the
/// scan at the next safe boundary.
pub trait ProgressReporter {
    /// Called once before traversal starts.
    fn on_scan_start(&mut self, _root: &Path) {}

    /// Called after a file was fully inspected.
    fn on_file_scanned(&mut self, _path: &Path, _size: u64) {}

    /// Called when an entry is deliberately not inspected.
    fn on_file_skipped(&mut self, _path: &Path, _reason: &str) {}

    /// Called for every detection.
    fn on_detection(&mut self, _detection: &Detection) {}

    /// Called for recoverable errors.
    fn on_error(&mut self, _path: &Path, _message: &str) {}

    /// Called once after the report is complete.
    fn on_scan_complete(&mut self, _report: &ScanReport) {}

    /// Whether the scan should stop as soon as possible.
    fn is_cancelled(&self) -> bool {
        false
    }
}

/// Reporter that discards every event.
#[derive(Debug, Default, Clone, Copy)]
pub struct NoopReporter;

impl ProgressReporter for NoopReporter {}

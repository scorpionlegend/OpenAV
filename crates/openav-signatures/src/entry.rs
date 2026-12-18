//! One malware signature entry.

use openav_core::{Severity, ThreatClassification};

/// A known file identified by its SHA-256 digest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignatureEntry {
    /// SHA-256 digest of the complete file contents.
    pub sha256: [u8; 32],
    /// Threat or test-file name.
    pub threat_name: String,
    /// Severity assigned by the database author.
    pub severity: Severity,
    /// Category of the finding.
    pub classification: ThreatClassification,
}

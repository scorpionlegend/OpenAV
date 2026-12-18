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
    /// Where the indicator came from, when recorded.
    pub source: Option<String>,
    /// License the indicator was contributed under, when recorded.
    pub license: Option<String>,
}

impl SignatureEntry {
    /// Creates an entry without provenance.
    #[must_use]
    pub fn new(
        sha256: [u8; 32],
        threat_name: impl Into<String>,
        severity: Severity,
        classification: ThreatClassification,
    ) -> Self {
        Self {
            sha256,
            threat_name: threat_name.into(),
            severity,
            classification,
            source: None,
            license: None,
        }
    }

    /// Attaches source and license provenance.
    #[must_use]
    pub fn with_provenance(mut self, source: Option<String>, license: Option<String>) -> Self {
        self.source = source;
        self.license = license;
        self
    }
}

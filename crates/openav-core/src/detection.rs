//! Detection results and the detector extension point.

use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::hex;
use crate::threat::{Confidence, Severity, ThreatClassification};

/// Which detection technology produced a finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum DetectorKind {
    /// Exact signature matching (for example SHA-256 hashes).
    Signature,
    /// Heuristic scoring of file characteristics.
    Heuristic,
    /// Structural file analysis.
    Analyzer,
    /// Runtime behavioral monitoring.
    Behavior,
    /// Machine-learning model scoring.
    Model,
}

impl DetectorKind {
    /// Returns the lowercase identifier used in reports.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Signature => "signature",
            Self::Heuristic => "heuristic",
            Self::Analyzer => "analyzer",
            Self::Behavior => "behavior",
            Self::Model => "model",
        }
    }
}

/// A single detection produced by a detector.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Detection {
    /// Name identifying the threat or test file.
    pub threat_name: String,
    /// Broad category of the finding.
    pub classification: ThreatClassification,
    /// How serious the finding is.
    pub severity: Severity,
    /// How confident the detector is in the finding.
    pub confidence: Confidence,
    /// Detection technology that produced the finding.
    pub detector: DetectorKind,
    /// Human-readable explanation of why the file was flagged.
    pub explanation: String,
    /// File the finding applies to, when known.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub location: Option<String>,
}

impl Detection {
    /// Builds a detection.
    #[must_use]
    pub fn new(
        threat_name: impl Into<String>,
        classification: ThreatClassification,
        severity: Severity,
        confidence: Confidence,
        detector: DetectorKind,
        explanation: impl Into<String>,
    ) -> Self {
        Self {
            threat_name: threat_name.into(),
            classification,
            severity,
            confidence,
            detector,
            explanation: explanation.into(),
            location: None,
        }
    }

    /// Attaches the location the detection applies to.
    #[must_use]
    pub fn with_location(mut self, location: impl Into<String>) -> Self {
        self.location = Some(location.into());
        self
    }
}

/// Everything a detector may inspect about one file.
///
/// The header is a bounded prefix of the file, never the whole file, so
/// detectors cannot accidentally allocate memory proportional to file size.
pub struct FileScanInput<'a> {
    /// Path of the file being scanned.
    pub path: &'a Path,
    /// Full size of the file in bytes.
    pub size: u64,
    /// SHA-256 digest of the complete file contents.
    pub sha256: [u8; 32],
    /// Bounded prefix of the file contents.
    pub header: &'a [u8],
}

impl FileScanInput<'_> {
    /// Returns the SHA-256 digest as lowercase hexadecimal.
    #[must_use]
    pub fn sha256_hex(&self) -> String {
        hex::encode(&self.sha256)
    }
}

/// Extension point implemented by detection engines.
///
/// Detectors must be side-effect free and must never execute the file they
/// inspect. Implementations are shared across scans, so they must be
/// thread-safe even if the current scanner runs them sequentially.
pub trait Detector: Send + Sync {
    /// Short name used in logs and status output.
    fn name(&self) -> &str;

    /// Inspects one file and returns any findings.
    fn inspect(&self, input: &FileScanInput<'_>) -> Vec<Detection>;
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::{Detection, DetectorKind, FileScanInput};
    use crate::threat::{Confidence, Severity, ThreatClassification};

    #[test]
    fn builds_detection_with_location() {
        let detection = Detection::new(
            "Test.Threat",
            ThreatClassification::Suspicious,
            Severity::Low,
            Confidence::new(0.5),
            DetectorKind::Heuristic,
            "because",
        )
        .with_location("/tmp/file");
        assert_eq!(detection.location.as_deref(), Some("/tmp/file"));
        assert_eq!(detection.detector.as_str(), "heuristic");
    }

    #[test]
    fn formats_hash_as_hex() {
        let input = FileScanInput {
            path: Path::new("file"),
            size: 0,
            sha256: [0xab; 32],
            header: &[],
        };
        assert_eq!(
            input.sha256_hex(),
            "abababababababababababababababababababababababababababababababab"
        );
    }
}

//! Signature-based detector.

use openav_core::{Confidence, Detection, Detector, DetectorKind, FileScanInput};

use crate::database::SignatureDatabase;

/// Matches files against a SHA-256 signature database.
#[derive(Debug, Clone)]
pub struct SignatureDetector {
    database: SignatureDatabase,
}

impl SignatureDetector {
    /// Creates a detector backed by `database`.
    #[must_use]
    pub fn new(database: SignatureDatabase) -> Self {
        Self { database }
    }

    /// Returns the loaded database.
    #[must_use]
    pub fn database(&self) -> &SignatureDatabase {
        &self.database
    }
}

impl Detector for SignatureDetector {
    fn name(&self) -> &str {
        "signatures"
    }

    fn inspect(&self, input: &FileScanInput<'_>) -> Vec<Detection> {
        let Some(entry) = self.database.lookup(&input.sha256) else {
            return Vec::new();
        };
        vec![
            Detection::new(
                entry.threat_name.clone(),
                entry.classification,
                entry.severity,
                Confidence::CERTAIN,
                DetectorKind::Signature,
                format!(
                    "SHA-256 digest {} matches a known signature",
                    input.sha256_hex()
                ),
            )
            .with_location(input.path.display().to_string()),
        ]
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use openav_core::{Detector, FileScanInput};

    use super::SignatureDetector;
    use crate::SignatureDatabase;

    #[test]
    fn matches_known_digest() {
        let database = SignatureDatabase::parse(
            "openav-sigdb 1\nsha256 aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa high malware Test.Threat\n",
        )
        .unwrap();
        let detector = SignatureDetector::new(database);
        let input = FileScanInput {
            path: Path::new("sample.bin"),
            size: 3,
            sha256: [0xaa; 32],
            header: b"abc",
        };
        let detections = detector.inspect(&input);
        assert_eq!(detections.len(), 1);
        assert_eq!(detections[0].threat_name, "Test.Threat");
        assert_eq!(detections[0].location.as_deref(), Some("sample.bin"));
    }

    #[test]
    fn ignores_unknown_digest() {
        let database = SignatureDatabase::parse("openav-sigdb 1\n").unwrap();
        let detector = SignatureDetector::new(database);
        let input = FileScanInput {
            path: Path::new("sample.bin"),
            size: 0,
            sha256: [0x00; 32],
            header: &[],
        };
        assert!(detector.inspect(&input).is_empty());
    }
}

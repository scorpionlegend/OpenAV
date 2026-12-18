//! Detector adapter for pattern rule sets.

use openav_core::{Confidence, Detection, Detector, DetectorKind, FileScanInput};

use crate::rules::PatternRuleSet;

/// Maximum findings reported for one file.
pub const MAX_DETECTIONS_PER_FILE: usize = 64;

/// Runs pattern rules over each file's bounded header.
#[derive(Debug)]
pub struct PatternDetector {
    rules: PatternRuleSet,
}

impl PatternDetector {
    /// Creates a detector from a validated rule set.
    #[must_use]
    pub fn new(rules: PatternRuleSet) -> Self {
        Self { rules }
    }

    /// Creates a detector with the built-in rules.
    ///
    /// # Errors
    ///
    /// Returns an error if the embedded rules fail validation.
    pub fn with_builtin_rules() -> openav_core::Result<Self> {
        Ok(Self::new(PatternRuleSet::builtin()?))
    }

    /// Returns the loaded rule set.
    #[must_use]
    pub fn rules(&self) -> &PatternRuleSet {
        &self.rules
    }
}

impl Detector for PatternDetector {
    fn name(&self) -> &str {
        "patterns"
    }

    fn inspect(&self, input: &FileScanInput<'_>) -> Vec<Detection> {
        self.rules
            .matching(input)
            .take(MAX_DETECTIONS_PER_FILE)
            .map(|rule| {
                Detection::new(
                    rule.threat_name.clone(),
                    rule.classification,
                    rule.severity,
                    Confidence::new(0.75),
                    DetectorKind::Signature,
                    format!("matches pattern rule '{}'", rule.id),
                )
                .with_location(input.path.display().to_string())
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use openav_core::{Detector, DetectorKind, FileScanInput};

    use super::PatternDetector;
    use crate::rules::PatternRuleSet;

    const RULE: &str = r#"
[[rule]]
id = "unit-pattern"
name = "Unit.Pattern"
severity = "high"
classification = "malware"
source = "unit-test"
license = "mit"
ascii = ["MALWARE"]
"#;

    #[test]
    fn reports_matching_rules() {
        let detector = PatternDetector::new(PatternRuleSet::parse(RULE).unwrap());
        let header = b"MALWARE payload";
        let input = FileScanInput {
            path: Path::new("sample.bin"),
            size: header.len() as u64,
            sha256: [0u8; 32],
            header,
        };
        let detections = detector.inspect(&input);
        assert_eq!(detections.len(), 1);
        assert_eq!(detections[0].threat_name, "Unit.Pattern");
        assert_eq!(detections[0].detector, DetectorKind::Signature);
        assert_eq!(detections[0].location.as_deref(), Some("sample.bin"));
        assert!(detections[0].explanation.contains("unit-pattern"));
    }

    #[test]
    fn ignores_non_matching_files() {
        let detector = PatternDetector::new(PatternRuleSet::parse(RULE).unwrap());
        let header = b"clean content";
        let input = FileScanInput {
            path: Path::new("sample.bin"),
            size: header.len() as u64,
            sha256: [0u8; 32],
            header,
        };
        assert!(detector.inspect(&input).is_empty());
    }
}

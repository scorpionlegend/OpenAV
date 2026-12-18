//! Threat classification, severity, and confidence types.

use std::fmt;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// How serious a detection is.
///
/// Variants are ordered from least to most severe, so they can be compared
/// directly (`Severity::Low < Severity::High`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Severity {
    /// Purely informational finding.
    Informational,
    /// Low severity, often a weak heuristic signal.
    Low,
    /// Medium severity.
    Medium,
    /// High severity, such as a known malware signature.
    High,
    /// Critical severity.
    Critical,
}

impl Severity {
    /// Returns the lowercase identifier used in configuration and databases.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Informational => "informational",
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::Critical => "critical",
        }
    }

    /// Parses a severity identifier.
    #[must_use]
    pub fn parse(token: &str) -> Option<Self> {
        match token.to_ascii_lowercase().as_str() {
            "informational" | "info" => Some(Self::Informational),
            "low" => Some(Self::Low),
            "medium" | "med" => Some(Self::Medium),
            "high" => Some(Self::High),
            "critical" | "crit" => Some(Self::Critical),
            _ => None,
        }
    }
}

impl fmt::Display for Severity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// What kind of thing a detection represents.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ThreatClassification {
    /// Known or strongly indicated malware.
    Malware,
    /// Behavior or structure is suspicious but not confirmed malicious.
    Suspicious,
    /// Legitimate software that is unwanted or risky (adware, toolbars, ...).
    PotentiallyUnwanted,
    /// A harmless industry test file, such as EICAR.
    TestFile,
}

impl ThreatClassification {
    /// Returns the lowercase identifier used in configuration and databases.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Malware => "malware",
            Self::Suspicious => "suspicious",
            Self::PotentiallyUnwanted => "potentially-unwanted",
            Self::TestFile => "test-file",
        }
    }

    /// Parses a threat classification identifier.
    #[must_use]
    pub fn parse(token: &str) -> Option<Self> {
        match token.to_ascii_lowercase().as_str() {
            "malware" | "malicious" => Some(Self::Malware),
            "suspicious" => Some(Self::Suspicious),
            "potentially-unwanted" | "pua" | "unwanted" => Some(Self::PotentiallyUnwanted),
            "test-file" | "test" => Some(Self::TestFile),
            _ => None,
        }
    }
}

impl fmt::Display for ThreatClassification {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A normalized confidence value in the inclusive range `0.0..=1.0`.
#[derive(Debug, Clone, Copy, PartialEq, PartialOrd)]
pub struct Confidence(f32);

impl Confidence {
    /// Certainty, used for exact signature matches.
    pub const CERTAIN: Self = Self(1.0);

    /// Creates a confidence value, clamping out-of-range input.
    #[must_use]
    pub fn new(value: f32) -> Self {
        if value.is_nan() {
            return Self(0.0);
        }
        Self(value.clamp(0.0, 1.0))
    }

    /// Returns the underlying value.
    #[must_use]
    pub const fn value(self) -> f32 {
        self.0
    }
}

impl Default for Confidence {
    fn default() -> Self {
        Self(0.0)
    }
}

impl fmt::Display for Confidence {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:.0}%", self.0 * 100.0)
    }
}

impl Serialize for Confidence {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_f32(self.0)
    }
}

impl<'de> Deserialize<'de> for Confidence {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let value = f32::deserialize(deserializer)?;
        Ok(Self::new(value))
    }
}

#[cfg(test)]
mod tests {
    use super::{Confidence, Severity, ThreatClassification};

    #[test]
    fn severity_is_ordered() {
        assert!(Severity::Informational < Severity::Low);
        assert!(Severity::Low < Severity::Critical);
    }

    #[test]
    fn severity_round_trips() {
        for severity in [
            Severity::Informational,
            Severity::Low,
            Severity::Medium,
            Severity::High,
            Severity::Critical,
        ] {
            assert_eq!(Severity::parse(severity.as_str()), Some(severity));
        }
        assert_eq!(Severity::parse("unknown"), None);
    }

    #[test]
    fn classification_round_trips() {
        for classification in [
            ThreatClassification::Malware,
            ThreatClassification::Suspicious,
            ThreatClassification::PotentiallyUnwanted,
            ThreatClassification::TestFile,
        ] {
            assert_eq!(
                ThreatClassification::parse(classification.as_str()),
                Some(classification)
            );
        }
        assert_eq!(ThreatClassification::parse("clean"), None);
    }

    #[test]
    fn confidence_clamps_to_unit_interval() {
        assert_eq!(Confidence::new(1.5).value(), 1.0);
        assert_eq!(Confidence::new(-0.5).value(), 0.0);
        assert_eq!(Confidence::new(f32::NAN).value(), 0.0);
        assert_eq!(Confidence::new(0.5).value(), 0.5);
    }
}

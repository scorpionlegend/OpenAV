//! Scoring engine for behavioral observations.

use openav_core::{Confidence, Detection, DetectorKind, Severity, ThreatClassification};

use crate::process::ProcessObservation;
use crate::rules::{BehaviorRule, default_rules};

/// Default score at which a behavioral result is reported.
pub const DEFAULT_THRESHOLD: u32 = 50;

/// Maximum behavioral score.
pub const MAX_SCORE: u32 = 100;

/// One rule that contributed to a behavioral score.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MatchedBehaviorRule {
    /// Stable rule identifier.
    pub id: &'static str,
    /// Human-readable description.
    pub description: &'static str,
    /// Points contributed.
    pub weight: u32,
}

/// Outcome of evaluating rules against one process.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BehaviorResult {
    /// Total score, capped at [`MAX_SCORE`].
    pub score: u32,
    /// Threshold used to decide whether this is a finding.
    pub threshold: u32,
    /// Rules that matched, in engine order.
    pub matched_rules: Vec<MatchedBehaviorRule>,
}

impl BehaviorResult {
    /// Returns `true` when the score reaches the threshold.
    #[must_use]
    pub fn triggered(&self) -> bool {
        self.score >= self.threshold
    }

    /// Confidence derived from the score, capped at 80%.
    #[must_use]
    pub fn confidence(&self) -> Confidence {
        Confidence::new((self.score as f32 / MAX_SCORE as f32) * 0.8)
    }

    /// Severity derived from the score.
    #[must_use]
    pub fn severity(&self) -> Severity {
        if self.score >= 80 {
            Severity::High
        } else if self.score >= 60 {
            Severity::Medium
        } else {
            Severity::Low
        }
    }

    /// Explanation listing every matched rule.
    #[must_use]
    pub fn explanation(&self) -> String {
        if self.matched_rules.is_empty() {
            return format!(
                "behavior score {}/{MAX_SCORE} with no matched rules",
                self.score
            );
        }
        let parts = self
            .matched_rules
            .iter()
            .map(|rule| format!("{} (+{})", rule.description, rule.weight))
            .collect::<Vec<_>>()
            .join("; ");
        format!(
            "behavior score {}/{MAX_SCORE} (threshold {}): {parts}",
            self.score, self.threshold
        )
    }
}

/// Weighted behavioral rule engine.
#[derive(Debug, Clone)]
pub struct BehaviorEngine {
    rules: Vec<BehaviorRule>,
    threshold: u32,
}

impl BehaviorEngine {
    /// Creates an engine from an explicit rule set and threshold.
    ///
    /// The threshold is clamped to `1..=MAX_SCORE`.
    #[must_use]
    pub fn new(rules: Vec<BehaviorRule>, threshold: u32) -> Self {
        Self {
            rules,
            threshold: threshold.clamp(1, MAX_SCORE),
        }
    }

    /// Creates an engine with the built-in rules.
    #[must_use]
    pub fn with_default_rules() -> Self {
        Self::new(default_rules(), DEFAULT_THRESHOLD)
    }

    /// Rules in evaluation order.
    #[must_use]
    pub fn rules(&self) -> &[BehaviorRule] {
        &self.rules
    }

    /// Score threshold for reporting a finding.
    #[must_use]
    pub fn threshold(&self) -> u32 {
        self.threshold
    }

    /// Evaluates every rule against `observation`.
    #[must_use]
    pub fn evaluate(&self, observation: &ProcessObservation) -> BehaviorResult {
        let mut score = 0u32;
        let mut matched_rules = Vec::new();
        for rule in &self.rules {
            if rule.matches(observation) {
                score = score.saturating_add(rule.weight).min(MAX_SCORE);
                matched_rules.push(MatchedBehaviorRule {
                    id: rule.id,
                    description: rule.description,
                    weight: rule.weight,
                });
            }
        }
        BehaviorResult {
            score,
            threshold: self.threshold,
            matched_rules,
        }
    }

    /// Returns a suspicious-process detection when the score crosses the
    /// threshold.
    #[must_use]
    pub fn detection(&self, observation: &ProcessObservation) -> Option<Detection> {
        let result = self.evaluate(observation);
        if !result.triggered() {
            return None;
        }
        let location = observation.executable.as_ref().map_or_else(
            || observation.name.clone(),
            |path| path.display().to_string(),
        );
        Some(
            Detection::new(
                "Behavior.Suspicious.Process",
                ThreatClassification::Suspicious,
                result.severity(),
                result.confidence(),
                DetectorKind::Behavior,
                result.explanation(),
            )
            .with_location(location),
        )
    }
}

impl Default for BehaviorEngine {
    fn default() -> Self {
        Self::with_default_rules()
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use openav_core::{DetectorKind, Severity, ThreatClassification};

    use super::{BehaviorEngine, MAX_SCORE};
    use crate::process::ProcessObservation;

    fn observation(name: &str, executable: &str, command_line: &str) -> ProcessObservation {
        ProcessObservation {
            pid: 100,
            parent_pid: Some(1),
            name: name.to_string(),
            executable: Some(PathBuf::from(executable)),
            command_line: Some(command_line.to_string()),
        }
    }

    fn powershell_from_temp() -> ProcessObservation {
        observation(
            "powershell.exe",
            r"C:\Users\Alice\AppData\Local\Temp\stage\powershell.exe",
            "powershell.exe -NoP -W Hidden -ExecutionPolicy Bypass -EncodedCommand SQBFAFgA",
        )
    }

    #[test]
    fn clean_process_does_not_trigger() {
        let engine = BehaviorEngine::default();
        let process = observation(
            "cargo.exe",
            r"C:\Users\Alice\.cargo\bin\cargo.exe",
            "cargo test",
        );
        let result = engine.evaluate(&process);
        assert_eq!(result.score, 0);
        assert!(!result.triggered());
        assert!(engine.detection(&process).is_none());
    }

    #[test]
    fn temp_location_alone_stays_below_threshold() {
        let engine = BehaviorEngine::default();
        let process = observation(
            "installer.exe",
            r"C:\Users\Alice\AppData\Local\Temp\installer.exe",
            "installer.exe /quiet",
        );
        let result = engine.evaluate(&process);
        assert_eq!(result.score, 30);
        assert!(!result.triggered());
        assert!(engine.detection(&process).is_none());
    }

    #[test]
    fn encoded_powershell_from_temp_triggers() {
        let engine = BehaviorEngine::default();
        let process = powershell_from_temp();
        let result = engine.evaluate(&process);
        assert_eq!(result.score, 30 + 35 + 25);
        assert!(result.triggered());

        let detection = engine.detection(&process).unwrap();
        assert_eq!(detection.classification, ThreatClassification::Suspicious);
        assert_eq!(detection.detector, DetectorKind::Behavior);
        assert_eq!(detection.severity, Severity::High);
        assert_eq!(detection.threat_name, "Behavior.Suspicious.Process");
        assert!(detection.explanation.contains("encoded command"));
        assert!(detection.location.is_some());
    }

    #[test]
    fn masquerading_binary_in_temp_triggers() {
        let engine = BehaviorEngine::default();
        let process = observation(
            "svchost.exe",
            r"C:\Users\Alice\AppData\Local\Temp\svchost.exe",
            "svchost.exe",
        );
        let result = engine.evaluate(&process);
        assert_eq!(result.score, 30 + 40);
        assert!(result.triggered());
    }

    #[test]
    fn score_is_capped() {
        let engine = BehaviorEngine::default();
        let process = observation(
            "powershell.exe",
            r"C:\Users\Alice\Downloads\Temp\powershell.exe",
            "powershell.exe -W Hidden -ExecutionPolicy Bypass -EncodedCommand SQBFAFgA",
        );
        let result = engine.evaluate(&process);
        assert_eq!(result.score, MAX_SCORE);
        assert!(result.confidence().value() <= 0.8);
    }

    #[test]
    fn threshold_is_configurable() {
        let engine = BehaviorEngine::new(crate::rules::default_rules(), 20);
        let process = observation(
            "tool.exe",
            r"C:\Users\Alice\AppData\Local\Temp\tool.exe",
            "tool.exe",
        );
        assert!(engine.evaluate(&process).triggered());
        assert!(engine.detection(&process).is_some());
    }
}

#! Scoring engine for behavioral observations.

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

/// Outcome of evaluating rules against one process, with enforcement logic.
#[derive(Debug, Clone)]
pub enum BehaviorOutcome {
    /// Suspicious behavior detected, advisory only (no automatic action).
    Suspicious(BehaviorResult),
    /// Behavior exceeds threshold, enforcement action taken.
    Blocked(BlockAction),
    /// Behavior evaluated, explicitly allowed.
    Allowed(BehaviorResult),
}

/// Action taken when behavioral threshold is exceeded.
#[derive(Debug, Clone)]
pub enum BlockAction {
    /// File/process quarantined.
    Quarantined,
    /// Process execution blocked.
    BlockExecution,
    /// User alert shown (no automatic action).
    Alerted(String),
}

/// How the behavioral engine should act on findings.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BehaviorEnforcementMode {
    /// Advisory only: findings reported, no automatic action.
    Advisory,
    /// Enforced: automatic actions taken based on thresholds.
    Enforced,
    /// Prompt user: findings reported, user must explicitly act.
    Prompt,
}

/// Configuration for behavioral engine operation.
#[derive(Debug, Clone)]
pub struct BehaviorConfig {
    /// Enforcement mode: Advisory | Enforced | Prompt.
    pub mode: BehaviorEnforcementMode,
    /// Score threshold for enforcement (0.0 - 1.0).
    pub enforcement_threshold: f32,
    /// Whether to auto-quarantine on detection.
    pub auto_quarantine: bool,
    /// Whether to show user prompts.
    pub show_prompts: bool,
    /// Behavior rules for enforcement mode.
    pub rules: Vec<BehaviorRule>,
}

impl Default for BehaviorConfig {
    /// Advisory mode, no automatic action. Enforcement must be opted into
    /// explicitly.
    fn default() -> Self {
        Self {
            mode: BehaviorEnforcementMode::Advisory,
            enforcement_threshold: 0.7,
            auto_quarantine: false,
            show_prompts: false,
            rules: crate::rules::default_rules(),
        }
    }
}

/// Result of evaluating rules against one process.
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

    /// Creates an engine with enforcement config.
    pub fn with_enforcement_config(config: BehaviorConfig) -> Result<Self, String> {
        if config.enforcement_threshold < 0.0 || config.enforcement_threshold > 1.0 {
            return Err(format!(
                "enforcement threshold must be between 0.0 and 1.0, got {}",
                config.enforcement_threshold
            ));
        }
        if config.mode == BehaviorEnforcementMode::Advisory && config.auto_quarantine {
            return Err("advisory mode cannot have auto_quarantine".to_string());
        }
        if config.rules.is_empty() && config.mode != BehaviorEnforcementMode::Advisory {
            return Err("at least one rule is required for enforcement mode".to_string());
        }
        Ok(Self::new(
            config.rules.clone(),
            config.enforcement_threshold as u32,
        ))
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

    /// Evaluates every rule against `observation` with enforcement logic.
    #[must_use]
    pub fn evaluate_with_enforcement(
        &self,
        observation: &ProcessObservation,
        config: &BehaviorConfig,
    ) -> BehaviorOutcome {
        let result = self.evaluate(observation);
        let score_f = result.score as f32 / MAX_SCORE as f32;

        match config.mode {
            BehaviorEnforcementMode::Advisory => BehaviorOutcome::Suspicious(result),
            BehaviorEnforcementMode::Enforced => {
                if score_f >= config.enforcement_threshold {
                    BehaviorOutcome::Blocked(BlockAction::Quarantined)
                } else {
                    BehaviorOutcome::Allowed(result)
                }
            }
            BehaviorEnforcementMode::Prompt => {
                if score_f >= config.enforcement_threshold {
                    BehaviorOutcome::Blocked(BlockAction::Alerted(
                        "Behavioral threshold exceeded - prompt user".to_string(),
                    ))
                } else {
                    BehaviorOutcome::Allowed(result)
                }
            }
        }
    }

    /// Check if a score exceeds the enforcement threshold.
    #[must_use]
    pub fn exceeds_threshold(&self, score: u32, config: &BehaviorConfig) -> bool {
        let score_f = score as f32 / MAX_SCORE as f32;
        score_f >= config.enforcement_threshold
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

    use super::{
        BehaviorConfig, BehaviorEnforcementMode, BehaviorEngine, BehaviorOutcome, MAX_SCORE,
    };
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
        let process = observation(
            "powershell.exe",
            r"C:\Users\Alice\AppData\Local\Temp\stage\powershell.exe",
            "powershell.exe -NoP -W Hidden -ExecutionPolicy Bypass -EncodedCommand SQBFAFgA",
        );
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

    #[test]
    fn advisory_is_the_default_mode() {
        let config = BehaviorConfig::default();
        assert_eq!(config.mode, BehaviorEnforcementMode::Advisory);
        assert!(!config.auto_quarantine);
        assert!(!config.show_prompts);
    }

    #[test]
    fn default_config_never_blocks() {
        let engine = BehaviorEngine::default();
        // A process that would be blocked in enforced mode.
        let process = observation(
            "powershell.exe",
            r"C:\Users\Alice\AppData\Local\Temp\powershell.exe",
            "powershell.exe -enc AAAA",
        );
        let outcome = engine.evaluate_with_enforcement(&process, &BehaviorConfig::default());
        assert!(
            matches!(
                outcome,
                BehaviorOutcome::Suspicious(_) | BehaviorOutcome::Allowed(_)
            ),
            "default configuration must stay advisory, got {outcome:?}"
        );
    }

    #[test]
    fn behavior_outcome_suspicious() {
        let engine = BehaviorEngine::default();
        let process = observation(
            "installer.exe",
            r"C:\Users\Alice\AppData\Local\Temp\installer.exe",
            "installer.exe /quiet",
        );
        let config = BehaviorConfig {
            mode: BehaviorEnforcementMode::Advisory,
            enforcement_threshold: 0.7,
            auto_quarantine: false,
            show_prompts: false,
            rules: crate::rules::default_rules(),
        };
        let outcome = engine.evaluate_with_enforcement(&process, &config);
        match outcome {
            BehaviorOutcome::Suspicious(result) => {
                assert_eq!(result.score, 30);
            }
            _ => panic!("Expected Suspicious outcome"),
        }
    }

    #[test]
    fn behavior_outcome_allowed() {
        let engine = BehaviorEngine::default();
        let process = observation(
            "cargo.exe",
            r"C:\Users\Alice\.cargo\bin\cargo.exe",
            "cargo test",
        );
        let config = BehaviorConfig {
            mode: BehaviorEnforcementMode::Enforced,
            enforcement_threshold: 0.9, // high threshold, won't be exceeded by clean process
            auto_quarantine: false,
            show_prompts: false,
            rules: crate::rules::default_rules(),
        };
        let outcome = engine.evaluate_with_enforcement(&process, &config);
        match outcome {
            BehaviorOutcome::Allowed(result) => {
                assert_eq!(result.score, 0);
            }
            _ => panic!("Expected Allowed outcome"),
        }
    }

    #[test]
    fn behavior_outcome_blocked() {
        let engine = BehaviorEngine::default();
        let process = observation(
            "powershell.exe",
            r"C:\Users\Alice\AppData\Local\Temp\stage\powershell.exe",
            "powershell.exe -NoP -W Hidden -ExecutionPolicy Bypass -EncodedCommand SQBFAFgA",
        );
        let config = BehaviorConfig {
            mode: BehaviorEnforcementMode::Enforced,
            enforcement_threshold: 0.3, // low threshold, will be exceeded
            auto_quarantine: false,
            show_prompts: false,
            rules: crate::rules::default_rules(),
        };
        let outcome = engine.evaluate_with_enforcement(&process, &config);
        match outcome {
            BehaviorOutcome::Blocked(_) => {
                // Blocked action taken
            }
            _ => panic!("Expected Blocked outcome"),
        }
    }

    #[test]
    fn exceeds_threshold_true() {
        let engine = BehaviorEngine::default();
        let config = BehaviorConfig {
            mode: BehaviorEnforcementMode::Advisory,
            enforcement_threshold: 0.3,
            auto_quarantine: false,
            show_prompts: false,
            rules: crate::rules::default_rules(),
        };
        assert!(engine.exceeds_threshold(80, &config));
    }

    #[test]
    fn exceeds_threshold_false() {
        let engine = BehaviorEngine::default();
        let config = BehaviorConfig {
            mode: BehaviorEnforcementMode::Advisory,
            enforcement_threshold: 0.9,
            auto_quarantine: false,
            show_prompts: false,
            rules: crate::rules::default_rules(),
        };
        assert!(!engine.exceeds_threshold(30, &config));
    }

    #[test]
    fn behavior_config_invalid_threshold() {
        let config = BehaviorConfig {
            mode: BehaviorEnforcementMode::Advisory,
            enforcement_threshold: 1.5, // > 1.0
            auto_quarantine: false,
            show_prompts: false,
            rules: crate::rules::default_rules(),
        };
        let result = BehaviorEngine::with_enforcement_config(config);
        assert!(result.is_err());
    }

    #[test]
    fn behavior_config_empty_rules_enforced() {
        let config = BehaviorConfig {
            mode: BehaviorEnforcementMode::Enforced,
            enforcement_threshold: 0.3,
            auto_quarantine: false,
            show_prompts: false,
            rules: Vec::new(),
        };
        let result = BehaviorEngine::with_enforcement_config(config);
        assert!(result.is_err());
    }

    #[test]
    fn behavior_config_inconsistent_thresholds() {
        let config = BehaviorConfig {
            mode: BehaviorEnforcementMode::Advisory,
            enforcement_threshold: 0.0,
            auto_quarantine: true, // inconsistent with advisory mode
            show_prompts: false,
            rules: crate::rules::default_rules(),
        };
        let result = BehaviorEngine::with_enforcement_config(config);
        assert!(result.is_err());
    }
}

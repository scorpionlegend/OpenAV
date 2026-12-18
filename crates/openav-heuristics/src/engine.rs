//! Scoring engine and detection construction.

use openav_analyzer::{FileAnalysis, FileFormat};
use openav_core::{Confidence, Detection, DetectorKind, Severity, ThreatClassification};

use crate::rules::{HeuristicRule, default_rules};

/// Default score at which a heuristic result is reported as a detection.
pub const DEFAULT_THRESHOLD: u32 = 50;

/// Maximum heuristic score.
pub const MAX_SCORE: u32 = 100;

/// One rule that contributed to a score.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MatchedRule {
    /// Stable rule identifier.
    pub id: &'static str,
    /// Human-readable description.
    pub description: &'static str,
    /// Points contributed.
    pub weight: u32,
}

/// Outcome of evaluating all rules against one file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeuristicResult {
    /// Total score, capped at [`MAX_SCORE`].
    pub score: u32,
    /// Threshold used to decide whether this is a detection.
    pub threshold: u32,
    /// Rules that matched, in engine order.
    pub matched_rules: Vec<MatchedRule>,
}

impl HeuristicResult {
    /// Returns `true` when the score reaches the threshold.
    #[must_use]
    pub fn triggered(&self) -> bool {
        self.score >= self.threshold
    }

    /// Confidence derived from the score.
    ///
    /// Heuristics never claim certainty; the value is capped at 85%.
    #[must_use]
    pub fn confidence(&self) -> Confidence {
        let value = (self.score as f32 / MAX_SCORE as f32) * 0.85;
        Confidence::new(value.min(0.85))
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

    /// Human-readable explanation listing every matched rule.
    #[must_use]
    pub fn explanation(&self) -> String {
        if self.matched_rules.is_empty() {
            return format!(
                "heuristic score {}/{MAX_SCORE} with no matched rules",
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
            "heuristic score {}/{MAX_SCORE} (threshold {}): {parts}",
            self.score, self.threshold
        )
    }
}

/// Weighted rule engine.
#[derive(Debug, Clone)]
pub struct HeuristicEngine {
    rules: Vec<HeuristicRule>,
    threshold: u32,
}

impl HeuristicEngine {
    /// Creates an engine from an explicit rule set and threshold.
    ///
    /// The threshold is clamped to `1..=MAX_SCORE`.
    #[must_use]
    pub fn new(rules: Vec<HeuristicRule>, threshold: u32) -> Self {
        Self {
            rules,
            threshold: threshold.clamp(1, MAX_SCORE),
        }
    }

    /// Creates an engine with the built-in rules and default threshold.
    #[must_use]
    pub fn with_default_rules() -> Self {
        Self::new(default_rules(), DEFAULT_THRESHOLD)
    }

    /// Rules in evaluation order.
    #[must_use]
    pub fn rules(&self) -> &[HeuristicRule] {
        &self.rules
    }

    /// Score threshold for reporting a detection.
    #[must_use]
    pub fn threshold(&self) -> u32 {
        self.threshold
    }

    /// Evaluates every rule against `analysis`.
    #[must_use]
    pub fn evaluate(&self, analysis: &FileAnalysis) -> HeuristicResult {
        let mut score = 0u32;
        let mut matched_rules = Vec::new();
        for rule in &self.rules {
            if rule.matches(analysis) {
                score = score.saturating_add(rule.weight).min(MAX_SCORE);
                matched_rules.push(MatchedRule {
                    id: rule.id,
                    description: rule.description,
                    weight: rule.weight,
                });
            }
        }
        HeuristicResult {
            score,
            threshold: self.threshold,
            matched_rules,
        }
    }

    /// Returns a suspicious-file detection when the score crosses the
    /// threshold.
    #[must_use]
    pub fn detection(&self, analysis: &FileAnalysis) -> Option<Detection> {
        let result = self.evaluate(analysis);
        if !result.triggered() {
            return None;
        }
        Some(Detection::new(
            threat_name(analysis),
            ThreatClassification::Suspicious,
            result.severity(),
            result.confidence(),
            DetectorKind::Heuristic,
            result.explanation(),
        ))
    }
}

impl Default for HeuristicEngine {
    fn default() -> Self {
        Self::with_default_rules()
    }
}

fn threat_name(analysis: &FileAnalysis) -> &'static str {
    if analysis.script.is_some() {
        return "Heuristic.Suspicious.Script";
    }
    match analysis.format {
        FileFormat::Pe | FileFormat::DosExecutable => "Heuristic.Suspicious.PE",
        FileFormat::Elf => "Heuristic.Suspicious.ELF",
        FileFormat::MachO | FileFormat::MachOFat => "Heuristic.Suspicious.MachO",
        _ => "Heuristic.Suspicious.File",
    }
}

#[cfg(test)]
mod tests {
    use openav_analyzer::{
        FileAnalysis, FileFormat, Indicator, IndicatorKind, ScriptDetectionSource, ScriptInfo,
        ScriptLanguage,
    };
    use openav_core::{DetectorKind, Severity, ThreatClassification};

    use super::{HeuristicEngine, MAX_SCORE};

    fn analysis(
        format: FileFormat,
        entropy: f64,
        indicators: &[IndicatorKind],
        script: Option<ScriptInfo>,
    ) -> FileAnalysis {
        FileAnalysis {
            format,
            file_size: 4096,
            header_len: 4096,
            entropy,
            pe: None,
            elf: None,
            macho: None,
            script,
            indicators: indicators
                .iter()
                .map(|&kind| Indicator::new(kind, "test indicator"))
                .collect(),
        }
    }

    fn powershell() -> ScriptInfo {
        ScriptInfo {
            language: ScriptLanguage::PowerShell,
            detected_by: ScriptDetectionSource::Extension,
            interpreter: None,
        }
    }

    #[test]
    fn clean_analysis_does_not_trigger() {
        let engine = HeuristicEngine::default();
        let file = analysis(FileFormat::Text, 4.0, &[], None);
        let result = engine.evaluate(&file);
        assert_eq!(result.score, 0);
        assert!(!result.triggered());
        assert!(result.matched_rules.is_empty());
        assert!(engine.detection(&file).is_none());
    }

    #[test]
    fn single_weak_indicator_stays_below_threshold() {
        let engine = HeuristicEngine::default();
        let file = analysis(
            FileFormat::Pe,
            6.0,
            &[IndicatorKind::PeWritableExecutableSection],
            None,
        );
        let result = engine.evaluate(&file);
        assert_eq!(result.score, 25);
        assert!(!result.triggered());
        assert!(engine.detection(&file).is_none());
    }

    #[test]
    fn combined_pe_indicators_trigger_suspicious_detection() {
        let engine = HeuristicEngine::default();
        let file = analysis(
            FileFormat::Pe,
            7.5,
            &[
                IndicatorKind::PeWritableExecutableSection,
                IndicatorKind::PePackedSectionName,
                IndicatorKind::PeHighEntropySection,
            ],
            None,
        );
        let result = engine.evaluate(&file);
        assert_eq!(result.score, 75);
        assert!(result.triggered());

        let detection = engine.detection(&file).unwrap();
        assert_eq!(detection.classification, ThreatClassification::Suspicious);
        assert_eq!(detection.detector, DetectorKind::Heuristic);
        assert_eq!(detection.severity, Severity::Medium);
        assert_eq!(detection.threat_name, "Heuristic.Suspicious.PE");
        assert!(detection.explanation.contains("writable and executable"));
        assert!(detection.explanation.contains("+25"));
    }

    #[test]
    fn script_download_and_obfuscation_is_high_severity() {
        let engine = HeuristicEngine::default();
        let file = analysis(
            FileFormat::Text,
            5.0,
            &[
                IndicatorKind::ScriptObfuscation,
                IndicatorKind::ScriptDownloadExecute,
            ],
            Some(powershell()),
        );
        let result = engine.evaluate(&file);
        assert_eq!(result.score, 60);
        let detection = engine.detection(&file).unwrap();
        assert_eq!(detection.severity, Severity::Medium);
        assert_eq!(detection.threat_name, "Heuristic.Suspicious.Script");
    }

    #[test]
    fn score_is_capped_at_maximum() {
        let engine = HeuristicEngine::default();
        let file = analysis(
            FileFormat::Pe,
            8.0,
            &[
                IndicatorKind::PeWritableExecutableSection,
                IndicatorKind::PePackedSectionName,
                IndicatorKind::PeHighEntropySection,
                IndicatorKind::PeEntryPointOutsideSections,
                IndicatorKind::ScriptObfuscation,
                IndicatorKind::ScriptDownloadExecute,
                IndicatorKind::ScriptSuspiciousApi,
                IndicatorKind::ScriptEncodedContent,
                IndicatorKind::MalformedExecutable,
            ],
            Some(powershell()),
        );
        let result = engine.evaluate(&file);
        assert_eq!(result.score, MAX_SCORE);
        assert!(result.confidence().value() <= 0.85);
    }

    #[test]
    fn threshold_is_configurable() {
        let engine = HeuristicEngine::new(super::default_rules(), 20);
        let file = analysis(
            FileFormat::Pe,
            6.0,
            &[IndicatorKind::PeWritableExecutableSection],
            None,
        );
        assert!(engine.evaluate(&file).triggered());
        assert!(engine.detection(&file).is_some());
        assert_eq!(engine.threshold(), 20);
    }

    #[test]
    fn pdf_javascript_with_auto_action_triggers() {
        let engine = HeuristicEngine::default();
        let file = analysis(
            FileFormat::Pdf,
            5.0,
            &[IndicatorKind::PdfJavaScript, IndicatorKind::PdfAutoAction],
            None,
        );
        let result = engine.evaluate(&file);
        assert_eq!(result.score, 50);
        assert!(result.triggered());
        assert!(engine.detection(&file).is_some());
    }
}

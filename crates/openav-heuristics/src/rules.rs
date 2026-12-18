//! Declarative heuristic rules.

use openav_analyzer::{FileAnalysis, IndicatorKind};

/// Condition evaluated against a file analysis.
#[derive(Debug, Clone, PartialEq)]
pub enum RuleCondition {
    /// The analyzer reported an indicator of this kind.
    Indicator(IndicatorKind),
    /// The file is a native executable whose overall entropy exceeds this
    /// value, suggesting packing or encryption.
    ExecutableEntropyAbove(f64),
}

impl RuleCondition {
    /// Evaluates the condition against `analysis`.
    #[must_use]
    pub fn matches(&self, analysis: &FileAnalysis) -> bool {
        match self {
            Self::Indicator(kind) => analysis.has_indicator(*kind),
            Self::ExecutableEntropyAbove(threshold) => {
                analysis.format.is_executable() && analysis.entropy > *threshold
            }
        }
    }
}

/// One weighted heuristic rule.
#[derive(Debug, Clone, PartialEq)]
pub struct HeuristicRule {
    /// Stable machine-readable identifier.
    pub id: &'static str,
    /// Human-readable description used in explanations.
    pub description: &'static str,
    /// Points contributed to the score when the rule matches.
    pub weight: u32,
    /// Condition that decides whether the rule matches.
    pub condition: RuleCondition,
}

impl HeuristicRule {
    /// Creates a rule.
    #[must_use]
    pub fn new(
        id: &'static str,
        description: &'static str,
        weight: u32,
        condition: RuleCondition,
    ) -> Self {
        Self {
            id,
            description,
            weight,
            condition,
        }
    }

    /// Returns `true` when the rule matches `analysis`.
    #[must_use]
    pub fn matches(&self, analysis: &FileAnalysis) -> bool {
        self.condition.matches(analysis)
    }
}

/// Returns the built-in rule set.
///
/// Weights are deliberately conservative: a single weak structural anomaly
/// stays below the default threshold, while combinations that are common in
/// malicious files cross it.
#[must_use]
pub fn default_rules() -> Vec<HeuristicRule> {
    use IndicatorKind as Kind;

    vec![
        HeuristicRule::new(
            "pe-wx-section",
            "PE section is writable and executable",
            25,
            RuleCondition::Indicator(Kind::PeWritableExecutableSection),
        ),
        HeuristicRule::new(
            "pe-packed-section",
            "PE section name matches a packer or protector",
            20,
            RuleCondition::Indicator(Kind::PePackedSectionName),
        ),
        HeuristicRule::new(
            "pe-high-entropy-section",
            "PE section has very high entropy",
            20,
            RuleCondition::Indicator(Kind::PeHighEntropySection),
        ),
        HeuristicRule::new(
            "pe-entry-point-outside",
            "PE entry point lies outside every section",
            15,
            RuleCondition::Indicator(Kind::PeEntryPointOutsideSections),
        ),
        HeuristicRule::new(
            "pe-suspicious-imports",
            "PE imports APIs commonly abused by malware",
            20,
            RuleCondition::Indicator(Kind::PeSuspiciousImportApi),
        ),
        HeuristicRule::new(
            "elf-wx-segment",
            "ELF loadable segment is writable and executable",
            25,
            RuleCondition::Indicator(Kind::ElfWritableExecutableSegment),
        ),
        HeuristicRule::new(
            "elf-executable-stack",
            "ELF stack segment is executable",
            15,
            RuleCondition::Indicator(Kind::ElfExecutableStack),
        ),
        HeuristicRule::new(
            "macho-wx-segment",
            "Mach-O segment is writable and executable",
            25,
            RuleCondition::Indicator(Kind::MachOWritableExecutableSegment),
        ),
        HeuristicRule::new(
            "pdf-javascript",
            "PDF contains JavaScript",
            25,
            RuleCondition::Indicator(Kind::PdfJavaScript),
        ),
        HeuristicRule::new(
            "pdf-auto-action",
            "PDF has an automatic action",
            25,
            RuleCondition::Indicator(Kind::PdfAutoAction),
        ),
        HeuristicRule::new(
            "pdf-launch-action",
            "PDF contains a launch action",
            35,
            RuleCondition::Indicator(Kind::PdfLaunchAction),
        ),
        HeuristicRule::new(
            "pdf-embedded-file",
            "PDF embeds a file",
            20,
            RuleCondition::Indicator(Kind::PdfEmbeddedFile),
        ),
        HeuristicRule::new(
            "office-macros",
            "OLE document contains VBA macros",
            30,
            RuleCondition::Indicator(Kind::OfficeMacros),
        ),
        HeuristicRule::new(
            "office-embedded-object",
            "OLE document contains an embedded object",
            15,
            RuleCondition::Indicator(Kind::OfficeEmbeddedObject),
        ),
        HeuristicRule::new(
            "office-encrypted",
            "OLE document is encrypted",
            10,
            RuleCondition::Indicator(Kind::OfficeEncrypted),
        ),
        HeuristicRule::new(
            "script-obfuscation",
            "script uses obfuscation or dynamic evaluation",
            25,
            RuleCondition::Indicator(Kind::ScriptObfuscation),
        ),
        HeuristicRule::new(
            "script-download-execute",
            "script downloads and executes content",
            35,
            RuleCondition::Indicator(Kind::ScriptDownloadExecute),
        ),
        HeuristicRule::new(
            "script-suspicious-api",
            "script references risky APIs or interpreters",
            15,
            RuleCondition::Indicator(Kind::ScriptSuspiciousApi),
        ),
        HeuristicRule::new(
            "script-encoded-content",
            "script contains a long encoded blob",
            15,
            RuleCondition::Indicator(Kind::ScriptEncodedContent),
        ),
        HeuristicRule::new(
            "malformed-executable",
            "executable header is malformed",
            10,
            RuleCondition::Indicator(Kind::MalformedExecutable),
        ),
        HeuristicRule::new(
            "executable-high-entropy",
            "executable has high overall entropy",
            10,
            RuleCondition::ExecutableEntropyAbove(7.0),
        ),
    ]
}

#[cfg(test)]
mod tests {
    use openav_analyzer::{FileAnalysis, FileFormat, Indicator, IndicatorKind};

    use super::{RuleCondition, default_rules};

    fn analysis(format: FileFormat, entropy: f64, indicators: &[IndicatorKind]) -> FileAnalysis {
        FileAnalysis {
            format,
            file_size: 1024,
            header_len: 1024,
            entropy,
            pe: None,
            elf: None,
            macho: None,
            script: None,
            indicators: indicators
                .iter()
                .map(|&kind| Indicator::new(kind, "test indicator"))
                .collect(),
        }
    }

    #[test]
    fn indicator_condition_matches() {
        let file = analysis(
            FileFormat::Pe,
            6.0,
            &[IndicatorKind::PeWritableExecutableSection],
        );
        assert!(
            RuleCondition::Indicator(IndicatorKind::PeWritableExecutableSection).matches(&file)
        );
        assert!(!RuleCondition::Indicator(IndicatorKind::ElfExecutableStack).matches(&file));
    }

    #[test]
    fn entropy_condition_requires_executable() {
        let pe = analysis(FileFormat::Pe, 7.5, &[]);
        assert!(RuleCondition::ExecutableEntropyAbove(7.0).matches(&pe));

        let text = analysis(FileFormat::Text, 7.5, &[]);
        assert!(!RuleCondition::ExecutableEntropyAbove(7.0).matches(&text));

        let low = analysis(FileFormat::Pe, 6.5, &[]);
        assert!(!RuleCondition::ExecutableEntropyAbove(7.0).matches(&low));
    }

    #[test]
    fn default_rules_have_unique_ids_and_positive_weights() {
        let rules = default_rules();
        assert!(!rules.is_empty());
        let mut ids: Vec<&str> = rules.iter().map(|rule| rule.id).collect();
        ids.sort_unstable();
        ids.dedup();
        assert_eq!(ids.len(), rules.len());
        assert!(rules.iter().all(|rule| rule.weight > 0));
    }
}

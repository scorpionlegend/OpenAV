//! Loading, validating, and evaluating TOML pattern rules.

use std::collections::HashSet;
use std::fs;
use std::path::Path;

use openav_core::{FileScanInput, OpenAvError, Result, Severity, ThreatClassification};
use serde::Deserialize;

use crate::matcher::BytePattern;

/// Maximum number of rules in one set.
pub const MAX_RULES: usize = 10_000;

/// Maximum number of each pattern kind per rule.
pub const MAX_PATTERNS_PER_RULE: usize = 64;

/// Maximum rule file size accepted from disk.
pub const MAX_RULE_FILE_BYTES: u64 = 4 * 1024 * 1024;

const MAX_ID_LENGTH: usize = 128;
const MAX_NAME_LENGTH: usize = 256;
const MAX_TOKEN_LENGTH: usize = 64;

const BUILTIN_RULES: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../rules/patterns/openav.toml"
));

/// Label describing the built-in rule set.
pub const BUILTIN_RULES_LABEL: &str = "built-in (rules/patterns/openav.toml)";

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RuleFile {
    #[serde(default)]
    rule: Vec<RuleSpec>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RuleSpec {
    id: String,
    name: String,
    severity: String,
    classification: String,
    source: String,
    license: String,
    #[serde(default)]
    max_size: Option<u64>,
    #[serde(default)]
    hex: Vec<String>,
    #[serde(default)]
    ascii: Vec<String>,
}

/// One compiled pattern rule.
#[derive(Debug)]
pub struct PatternRule {
    /// Stable rule identifier.
    pub id: String,
    /// Threat name used in detections.
    pub threat_name: String,
    /// Severity assigned by the rule author.
    pub severity: Severity,
    /// Category of the finding.
    pub classification: ThreatClassification,
    /// Where the rule came from.
    pub source: String,
    /// License the rule is contributed under.
    pub license: String,
    /// Largest file the rule applies to, when set.
    pub max_size: Option<u64>,
    hex: Vec<BytePattern>,
    ascii: Vec<BytePattern>,
}

impl PatternRule {
    /// Evaluates the rule against one file.
    ///
    /// `hex` and `ascii` lists are OR-ed internally and AND-ed with each
    /// other; a size limit must also hold.
    #[must_use]
    pub fn matches(&self, input: &FileScanInput<'_>) -> bool {
        if let Some(max_size) = self.max_size
            && input.size > max_size
        {
            return false;
        }
        let hex_matches =
            self.hex.is_empty() || self.hex.iter().any(|pattern| pattern.matches(input.header));
        let ascii_matches = self.ascii.is_empty()
            || self
                .ascii
                .iter()
                .any(|pattern| pattern.matches(input.header));
        hex_matches && ascii_matches
    }

    /// Number of compiled hex patterns.
    #[must_use]
    pub fn hex_pattern_count(&self) -> usize {
        self.hex.len()
    }

    /// Number of compiled ASCII patterns.
    #[must_use]
    pub fn ascii_pattern_count(&self) -> usize {
        self.ascii.len()
    }
}

/// Validated set of pattern rules.
#[derive(Debug)]
pub struct PatternRuleSet {
    rules: Vec<PatternRule>,
}

impl PatternRuleSet {
    /// Loads the rules compiled into the binary.
    ///
    /// # Errors
    ///
    /// Returns an error if the embedded rules fail validation (a build bug).
    pub fn builtin() -> Result<Self> {
        Self::parse(BUILTIN_RULES)
    }

    /// Loads and validates a rule file from disk.
    ///
    /// # Errors
    ///
    /// Returns an I/O error when unreadable and
    /// [`OpenAvError::InvalidConfig`] when invalid or oversized.
    pub fn load(path: &Path) -> Result<Self> {
        let metadata = fs::metadata(path)?;
        if !metadata.is_file() {
            return Err(rule_error(format!(
                "{} is not a regular file",
                path.display()
            )));
        }
        if metadata.len() > MAX_RULE_FILE_BYTES {
            return Err(rule_error(format!(
                "{} exceeds the {} byte rule-file limit",
                path.display(),
                MAX_RULE_FILE_BYTES
            )));
        }
        Self::parse(&fs::read_to_string(path)?)
    }

    /// Parses and validates a TOML rule document.
    ///
    /// # Errors
    ///
    /// Returns [`OpenAvError::InvalidConfig`] with a description of the first
    /// invalid rule.
    pub fn parse(text: &str) -> Result<Self> {
        let file: RuleFile = toml::from_str(text)
            .map_err(|error| rule_error(format!("invalid rule file: {error}")))?;
        if file.rule.len() > MAX_RULES {
            return Err(rule_error(format!("rule file exceeds {MAX_RULES} rules")));
        }

        let mut seen = HashSet::new();
        let mut rules = Vec::with_capacity(file.rule.len());
        for spec in file.rule {
            rules.push(compile(spec, &mut seen)?);
        }
        Ok(Self { rules })
    }

    /// Number of rules.
    #[must_use]
    pub fn len(&self) -> usize {
        self.rules.len()
    }

    /// Returns `true` when no rules are loaded.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }

    /// Rules in file order.
    #[must_use]
    pub fn rules(&self) -> &[PatternRule] {
        &self.rules
    }

    /// Iterates over rules matching one file.
    pub fn matching<'a>(
        &'a self,
        input: &'a FileScanInput<'_>,
    ) -> impl Iterator<Item = &'a PatternRule> {
        self.rules.iter().filter(move |rule| rule.matches(input))
    }
}

fn compile(spec: RuleSpec, seen: &mut HashSet<String>) -> Result<PatternRule> {
    if spec.id.is_empty()
        || spec.id.len() > MAX_ID_LENGTH
        || !spec
            .id
            .chars()
            .all(|character| character.is_ascii_graphic())
    {
        return Err(rule_error(
            "rule id must be 1..=128 printable ASCII characters",
        ));
    }
    if !seen.insert(spec.id.clone()) {
        return Err(rule_error(format!("duplicate rule id '{}'", spec.id)));
    }
    if spec.name.is_empty()
        || spec.name.len() > MAX_NAME_LENGTH
        || spec.name.chars().any(char::is_control)
    {
        return Err(rule_error(
            "rule name must be 1..=256 bytes without control characters",
        ));
    }
    let severity = Severity::parse(&spec.severity)
        .ok_or_else(|| rule_error(format!("unknown severity '{}'", spec.severity)))?;
    let classification = ThreatClassification::parse(&spec.classification)
        .ok_or_else(|| rule_error(format!("unknown classification '{}'", spec.classification)))?;
    validate_token(&spec.source, "source")?;
    validate_token(&spec.license, "license")?;
    if spec.max_size == Some(0) {
        return Err(rule_error("max_size must be greater than zero"));
    }
    if spec.hex.len() > MAX_PATTERNS_PER_RULE || spec.ascii.len() > MAX_PATTERNS_PER_RULE {
        return Err(rule_error(format!(
            "rule '{}' exceeds {MAX_PATTERNS_PER_RULE} patterns of one kind",
            spec.id
        )));
    }
    if spec.hex.is_empty() && spec.ascii.is_empty() {
        return Err(rule_error(format!(
            "rule '{}' has no hex or ascii patterns",
            spec.id
        )));
    }

    let hex = spec
        .hex
        .iter()
        .map(|pattern| BytePattern::from_hex(pattern))
        .collect::<Result<Vec<_>>>()?;
    let ascii = spec
        .ascii
        .iter()
        .map(|pattern| BytePattern::from_ascii(pattern))
        .collect::<Result<Vec<_>>>()?;

    Ok(PatternRule {
        id: spec.id,
        threat_name: spec.name,
        severity,
        classification,
        source: spec.source,
        license: spec.license,
        max_size: spec.max_size,
        hex,
        ascii,
    })
}

fn validate_token(value: &str, label: &str) -> Result<()> {
    if value.is_empty()
        || value.len() > MAX_TOKEN_LENGTH
        || !value.chars().all(|character| character.is_ascii_graphic())
    {
        return Err(rule_error(format!(
            "{label} must be 1..={MAX_TOKEN_LENGTH} printable ASCII characters"
        )));
    }
    Ok(())
}

fn rule_error(reason: impl Into<String>) -> OpenAvError {
    OpenAvError::config(format!("invalid pattern rules: {}", reason.into()))
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use openav_core::FileScanInput;

    use super::PatternRuleSet;

    const MINIMAL: &str = r#"
[[rule]]
id = "test-rule"
name = "Test.Pattern"
severity = "high"
classification = "malware"
source = "unit-test"
license = "mit"
ascii = ["MALWARE"]
"#;

    fn input<'a>(header: &'a [u8], size: u64) -> FileScanInput<'a> {
        FileScanInput {
            path: Path::new("sample.bin"),
            size,
            sha256: [0u8; 32],
            header,
        }
    }

    #[test]
    fn parses_and_matches_ascii() {
        let rules = PatternRuleSet::parse(MINIMAL).unwrap();
        assert_eq!(rules.len(), 1);
        let file = input(b"contains MALWARE inside", 100);
        assert_eq!(rules.matching(&file).count(), 1);
        let clean = input(b"nothing here", 100);
        assert_eq!(rules.matching(&clean).count(), 0);
    }

    #[test]
    fn hex_and_ascii_are_anded() {
        let text = r#"
[[rule]]
id = "combo"
name = "Combo.Pattern"
severity = "medium"
classification = "suspicious"
source = "unit-test"
license = "mit"
hex = ["4d 5a"]
ascii = ["MALWARE"]
"#;
        let rules = PatternRuleSet::parse(text).unwrap();
        assert_eq!(rules.matching(&input(b"MZ MALWARE", 10)).count(), 1);
        assert_eq!(rules.matching(&input(b"MZ clean", 10)).count(), 0);
        assert_eq!(rules.matching(&input(b"XX MALWARE", 10)).count(), 0);
    }

    #[test]
    fn size_limit_is_enforced() {
        let text = r#"
[[rule]]
id = "small-only"
name = "Small.Pattern"
severity = "low"
classification = "suspicious"
source = "unit-test"
license = "mit"
max_size = 4
ascii = ["AB"]
"#;
        let rules = PatternRuleSet::parse(text).unwrap();
        assert_eq!(rules.matching(&input(b"AB", 4)).count(), 1);
        assert_eq!(rules.matching(&input(b"AB", 5)).count(), 0);
    }

    #[test]
    fn duplicate_ids_are_rejected() {
        let duplicated = format!("{MINIMAL}{MINIMAL}");
        let error = PatternRuleSet::parse(&duplicated).unwrap_err();
        assert!(error.to_string().contains("duplicate"));
    }

    #[test]
    fn invalid_rules_are_rejected() {
        for broken in [
            MINIMAL.replace("severity = \"high\"", "severity = \"nope\""),
            MINIMAL.replace("ascii = [\"MALWARE\"]", "ascii = []"),
            MINIMAL.replace("source = \"unit-test\"", "source = \"\""),
            MINIMAL.replace("ascii = [\"MALWARE\"]", "hex = [\"??\"]"),
            MINIMAL.replace("id = \"test-rule\"", "id = \"bad id\""),
            "[[rule]]\nunknown = 1\n".to_string(),
        ] {
            assert!(PatternRuleSet::parse(&broken).is_err(), "{broken}");
        }
    }

    #[test]
    fn builtin_rules_are_valid() {
        let rules = PatternRuleSet::builtin().unwrap();
        assert!(!rules.is_empty());
    }
}

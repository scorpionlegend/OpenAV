//! Detection-quality evaluation harness.
//!
//! Runs the OpenAV detection pipeline over the labeled corpus in `eval/` and
//! reports a confusion matrix (TP/FP/TN/FN) with per-rule attribution, so no
//! threshold or rule change is made without numbers.
//!
//! The corpus never contains live malware: see `eval/README.md`.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use openav_analyzer::analyze_with_path;
use openav_core::{Detector, FileScanInput};
use openav_heuristics::HeuristicEngine;
use openav_signatures::{SignatureDatabase, SignatureDetector};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Standard EICAR test string, assembled from parts so the literal does not
/// appear contiguously in source files (which host antivirus may flag).
pub fn eicar_bytes() -> Vec<u8> {
    [
        "X5O!P", "%@AP[4", "\\PZX54", "(P^)7C", "C)7}$", "EICAR-", "STANDARD", "-ANTI", "VIRUS-",
        "TEST-", "FILE!", "$H+H*",
    ]
    .concat()
    .into_bytes()
}

/// One sample entry from the corpus manifest.
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
pub struct Sample {
    /// File on disk, relative to the corpus directory.
    pub path: Option<String>,
    /// Alternative to `path`: materialized at run time (for example `eicar`).
    pub generate: Option<String>,
    /// Expected label: `benign` or `malicious`.
    pub label: String,
    /// Coarse grouping for reporting.
    pub category: String,
    /// What the sample exercises.
    pub description: String,
    /// Origin and license.
    pub provenance: String,
}

impl Sample {
    /// Display name used in reports.
    #[must_use]
    pub fn name(&self) -> String {
        match (&self.path, &self.generate) {
            (Some(path), _) => path.clone(),
            (None, Some(kind)) => format!("generated/{kind}"),
            (None, None) => "<unlabeled>".to_string(),
        }
    }

    /// Loads the sample bytes, materializing generated samples.
    ///
    /// # Errors
    ///
    /// Fails when a disk sample cannot be read or a generator is unknown.
    pub fn bytes(&self, corpus_dir: &Path) -> Result<Vec<u8>, String> {
        if let Some(path) = &self.path {
            return std::fs::read(corpus_dir.join(path))
                .map_err(|error| format!("cannot read {path}: {error}"));
        }
        match self.generate.as_deref() {
            Some("eicar") => Ok(eicar_bytes()),
            Some(kind) => Err(format!("unknown generator {kind:?}")),
            None => Err("sample has neither path nor generator".to_string()),
        }
    }
}

/// Corpus manifest (`eval/corpus/manifest.toml`).
#[derive(Debug, Clone, Deserialize)]
pub struct Manifest {
    /// Manifest format version.
    pub version: u32,
    /// All samples.
    #[serde(rename = "sample", default)]
    pub samples: Vec<Sample>,
}

impl Manifest {
    /// Parses a manifest from TOML.
    ///
    /// # Errors
    ///
    /// Fails on invalid TOML or a shape mismatch.
    pub fn parse(text: &str) -> Result<Self, String> {
        toml::from_str(text).map_err(|error| format!("invalid manifest: {error}"))
    }
}

/// Confusion-matrix cell for one sample.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Verdict {
    /// Malicious sample that was detected.
    TruePositive,
    /// Benign sample that was flagged.
    FalsePositive,
    /// Benign sample that was not flagged.
    TrueNegative,
    /// Malicious sample that was missed.
    FalseNegative,
}

impl Verdict {
    /// Short report code.
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::TruePositive => "TP",
            Self::FalsePositive => "FP",
            Self::TrueNegative => "TN",
            Self::FalseNegative => "FN",
        }
    }

    /// Classifies one outcome.
    #[must_use]
    pub fn classify(malicious: bool, detected: bool) -> Self {
        match (malicious, detected) {
            (true, true) => Self::TruePositive,
            (true, false) => Self::FalseNegative,
            (false, true) => Self::FalsePositive,
            (false, false) => Self::TrueNegative,
        }
    }
}

/// Outcome for one sample.
#[derive(Debug, Clone, Serialize)]
pub struct SampleOutcome {
    /// Sample name (path or `generated/<kind>`).
    pub name: String,
    /// Declared label.
    pub label: String,
    /// Whether any detector produced a finding.
    pub detected: bool,
    /// Confusion-matrix cell.
    pub verdict: Verdict,
    /// Detectors and rules that contributed, like `heuristic:pdf-javascript`.
    pub attribution: Vec<String>,
}

/// Aggregated report.
#[derive(Debug, Clone, Serialize)]
pub struct Report {
    /// Corpus directory that was evaluated.
    pub corpus: String,
    /// True positives.
    pub true_positives: usize,
    /// False positives.
    pub false_positives: usize,
    /// True negatives.
    pub true_negatives: usize,
    /// False negatives.
    pub false_negatives: usize,
    /// Per-sample outcomes in manifest order.
    pub samples: Vec<SampleOutcome>,
    /// Rule attribution: rule -> (malicious hits, benign hits).
    pub attribution: BTreeMap<String, (usize, usize)>,
}

impl Report {
    /// Returns `true` when any sample was misclassified.
    #[must_use]
    pub fn has_errors(&self) -> bool {
        self.false_positives > 0 || self.false_negatives > 0
    }

    /// Human-readable report.
    #[must_use]
    pub fn to_text(&self) -> String {
        let mut out = String::new();
        out.push_str(&format!("OpenAV eval report\nCorpus: {}\n\n", self.corpus));
        out.push_str(&format!(
            "TP {} | FP {} | TN {} | FN {}\n\nSamples:\n",
            self.true_positives, self.false_positives, self.true_negatives, self.false_negatives
        ));
        for sample in &self.samples {
            let rules = if sample.attribution.is_empty() {
                "-".to_string()
            } else {
                sample.attribution.join(", ")
            };
            out.push_str(&format!(
                "  {:>2}  {:<55}  {}\n",
                sample.verdict.code(),
                sample.name,
                rules
            ));
        }
        out.push_str("\nAttribution (rule: malicious hits / benign hits):\n");
        for (rule, (malicious, benign)) in &self.attribution {
            out.push_str(&format!("  {rule}: {malicious} / {benign}\n"));
        }
        out
    }
}

/// Runs the detection pipeline over one sample's bytes.
///
/// Returns whether anything was detected plus attribution strings for every
/// contributing rule or signature.
#[must_use]
pub fn evaluate_bytes(name: &str, bytes: &[u8]) -> (bool, Vec<String>) {
    let path = Path::new(name);
    let analysis = analyze_with_path(bytes, bytes.len() as u64, path);

    let engine = HeuristicEngine::with_default_rules();
    let heuristic = engine.evaluate(&analysis);
    let mut detected = heuristic.triggered();
    let mut attribution: Vec<String> = heuristic
        .matched_rules
        .iter()
        .map(|rule| format!("heuristic:{}", rule.id))
        .collect();

    if let Ok(database) = SignatureDatabase::builtin() {
        let detector = SignatureDetector::new(database);
        let digest: [u8; 32] = Sha256::digest(bytes).into();
        let input = FileScanInput {
            path,
            size: bytes.len() as u64,
            sha256: digest,
            header: bytes,
        };
        for detection in detector.inspect(&input) {
            detected = true;
            attribution.push(format!("signature:{}", detection.threat_name));
        }
    }

    (detected, attribution)
}

/// Evaluates every sample in the manifest.
///
/// # Errors
///
/// Fails when a sample cannot be loaded or the manifest is empty.
pub fn run(corpus_dir: &Path, manifest: &Manifest) -> Result<Report, String> {
    if manifest.samples.is_empty() {
        return Err("manifest contains no samples".to_string());
    }
    let mut report = Report {
        corpus: corpus_dir.display().to_string(),
        true_positives: 0,
        false_positives: 0,
        true_negatives: 0,
        false_negatives: 0,
        samples: Vec::new(),
        attribution: BTreeMap::new(),
    };

    for sample in &manifest.samples {
        let bytes = sample.bytes(corpus_dir)?;
        let name = sample.name();
        let (detected, attribution) = evaluate_bytes(&name, &bytes);
        let malicious = sample.label == "malicious";
        if sample.label != "malicious" && sample.label != "benign" {
            return Err(format!(
                "sample {name} has unknown label {:?}",
                sample.label
            ));
        }
        let verdict = Verdict::classify(malicious, detected);
        match verdict {
            Verdict::TruePositive => report.true_positives += 1,
            Verdict::FalsePositive => report.false_positives += 1,
            Verdict::TrueNegative => report.true_negatives += 1,
            Verdict::FalseNegative => report.false_negatives += 1,
        }
        for rule in &attribution {
            let entry = report.attribution.entry(rule.clone()).or_insert((0, 0));
            if malicious {
                entry.0 += 1;
            } else {
                entry.1 += 1;
            }
        }
        report.samples.push(SampleOutcome {
            name,
            label: sample.label.clone(),
            detected,
            verdict,
            attribution,
        });
    }
    Ok(report)
}

/// Default corpus location for development builds.
#[must_use]
pub fn default_corpus_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../eval/corpus")
}

#[cfg(test)]
mod tests {
    use super::{Manifest, Report, Verdict, default_corpus_dir, eicar_bytes, evaluate_bytes, run};

    #[test]
    fn eicar_digest_matches_the_builtin_database_entry() {
        use sha2::{Digest, Sha256};
        let digest = Sha256::digest(eicar_bytes());
        assert_eq!(
            openav_core::hex::encode(&digest),
            "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"
        );
    }

    #[test]
    fn eicar_is_detected_by_the_signature_detector() {
        let (detected, attribution) = evaluate_bytes("eicar.txt", &eicar_bytes());
        assert!(detected);
        assert!(
            attribution
                .iter()
                .any(|rule| rule.starts_with("signature:"))
        );
    }

    #[test]
    fn verdict_classification_is_exhaustive() {
        assert_eq!(Verdict::classify(true, true), Verdict::TruePositive);
        assert_eq!(Verdict::classify(true, false), Verdict::FalseNegative);
        assert_eq!(Verdict::classify(false, true), Verdict::FalsePositive);
        assert_eq!(Verdict::classify(false, false), Verdict::TrueNegative);
    }

    #[test]
    fn checked_in_manifest_parses() {
        let manifest = Manifest::parse(include_str!("../../../eval/corpus/manifest.toml")).unwrap();
        assert_eq!(manifest.version, 1);
        assert!(manifest.samples.len() >= 7);
        assert!(
            manifest
                .samples
                .iter()
                .all(|sample| { sample.label == "benign" || sample.label == "malicious" })
        );
    }

    #[test]
    fn checked_in_corpus_has_no_misclassifications() {
        let corpus = default_corpus_dir();
        let manifest = Manifest::parse(include_str!("../../../eval/corpus/manifest.toml")).unwrap();
        let report = run(&corpus, &manifest).unwrap();
        assert!(
            !report.has_errors(),
            "expected no FP/FN, got:\n{}",
            report.to_text()
        );
        assert_eq!(report.false_positives, 0);
        assert_eq!(report.false_negatives, 0);
        assert!(report.true_positives >= 4);
        assert!(report.true_negatives >= 3);
    }

    #[test]
    fn attribution_records_rules_for_both_labels() {
        let corpus = default_corpus_dir();
        let manifest = Manifest::parse(include_str!("../../../eval/corpus/manifest.toml")).unwrap();
        let report = run(&corpus, &manifest).unwrap();
        assert!(
            report
                .attribution
                .iter()
                .any(|(rule, (malicious, _))| rule.starts_with("heuristic:") && *malicious > 0)
        );
        // Benign samples must not be attributed to any rule.
        assert!(report.attribution.values().all(|(_, benign)| *benign == 0));
    }

    #[test]
    fn empty_manifest_is_rejected() {
        let manifest = Manifest::parse("version = 1\n").unwrap();
        assert!(run(&default_corpus_dir(), &manifest).is_err());
    }

    #[test]
    fn report_errors_flag_reflects_the_matrix() {
        let clean = Report {
            corpus: "x".into(),
            true_positives: 1,
            false_positives: 0,
            true_negatives: 1,
            false_negatives: 0,
            samples: Vec::new(),
            attribution: Default::default(),
        };
        assert!(!clean.has_errors());
        let dirty = Report {
            false_positives: 1,
            ..clean.clone()
        };
        assert!(dirty.has_errors());
        let missed = Report {
            false_negatives: 1,
            ..clean
        };
        assert!(missed.has_errors());
    }
}

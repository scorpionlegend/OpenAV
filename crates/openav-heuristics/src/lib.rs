//! Explainable heuristic malware detection for OpenAV.
//!
//! The engine evaluates weighted rules over structural facts produced by
//! [`openav_analyzer`]. Findings are always classified as
//! [`Suspicious`](openav_core::ThreatClassification::Suspicious), never as
//! confirmed malware, and every result lists the rules that contributed to
//! its score.
//!
//! Heuristics are advisory: OpenAV never deletes or quarantines a file based
//! on a heuristic finding alone.

pub mod detector;
pub mod engine;
pub mod model;
pub mod rules;

pub use detector::HeuristicDetector;
pub use engine::{DEFAULT_THRESHOLD, HeuristicEngine, HeuristicResult, MAX_SCORE, MatchedRule};
pub use model::{FEATURE_COUNT, FEATURE_SCHEMA, FeatureSpec, FeatureVector, Model, ModelDetector};
#[cfg(feature = "reference-model")]
pub use model::{LogisticModel, LogisticModelFile};
pub use rules::{HeuristicRule, RuleCondition, default_rules};

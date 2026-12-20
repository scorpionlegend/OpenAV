//! Behavioral process monitoring for OpenAV.
//!
//! The crate evaluates weighted rules over process observations (executable
//! path, command line, process name) and produces explainable suspicious
//! findings. It is advisory: it never terminates, suspends, or quarantines a
//! process, and findings are always classified as suspicious rather than
//! confirmed malware.
//!
//! Process enumeration is the only platform-specific part and is isolated in
//! [`process`]. The rule engine itself is portable and testable with
//! synthetic observations.

pub mod engine;
pub mod process;
pub mod rules;
pub mod timeline;

pub use engine::{
    BehaviorEngine, BehaviorResult, DEFAULT_THRESHOLD, MAX_SCORE, MatchedBehaviorRule,
};
pub use process::{ProcessMonitor, ProcessObservation};
pub use rules::{BehaviorCondition, BehaviorRule, default_rules};
pub use timeline::{TimelineEngine, TimelineMatch, TimelineRule, default_timeline_rules};

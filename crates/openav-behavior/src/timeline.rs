//! Rules evaluated over a bounded process timeline.
//!
//! Unlike [`crate::rules`], which scores one observation at a time, these
//! rules reason about sequences: repeated spawns inside a window, interpreter
//! chains, and processes launched from temporary directories. They are
//! advisory - a match is a finding, never an automatic kill.

use std::collections::HashMap;

use crate::process::{ProcessEvent, ProcessTimeline};
use crate::rules::BehaviorCondition;

/// Interpreters that are suspicious when they spawn each other.
const INTERPRETERS: &[&str] = &[
    "powershell",
    "pwsh",
    "cmd",
    "wscript",
    "cscript",
    "mshta",
    "bash",
    "sh",
    "python",
    "python3",
    "perl",
    "node",
];

/// Returns `true` for known interpreter names, with or without `.exe`.
fn is_interpreter(name: &str) -> bool {
    let name = name.to_ascii_lowercase();
    let base = name.strip_suffix(".exe").unwrap_or(&name);
    INTERPRETERS.contains(&base)
}

/// Kind of timeline rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TimelineRuleKind {
    /// The same process name spawned at least `min_spawns` times inside a
    /// `window_ms` window.
    RapidRespawn {
        /// Window length in milliseconds.
        window_ms: u64,
        /// How many spawns within the window trigger the rule.
        min_spawns: usize,
    },
    /// An interpreter process spawned by another interpreter.
    InterpreterChain,
    /// A process spawned from a temporary directory.
    DroppedAndRunInTemp,
}

/// One timeline rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TimelineRule {
    /// Stable machine-readable identifier.
    pub id: &'static str,
    /// Human-readable description.
    pub description: &'static str,
    /// Points contributed when the rule matches.
    pub weight: u32,
    /// What the rule looks for.
    pub kind: TimelineRuleKind,
}

/// One rule match with the evidence that produced it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TimelineMatch {
    /// Rule identifier.
    pub rule_id: &'static str,
    /// Rule description.
    pub description: &'static str,
    /// Rule weight.
    pub weight: u32,
    /// Process the match is attributed to.
    pub pid: u32,
    /// Short human-readable evidence.
    pub evidence: String,
}

/// Engine over timeline rules.
#[derive(Debug, Clone, Default)]
pub struct TimelineEngine {
    rules: Vec<TimelineRule>,
}

impl TimelineEngine {
    /// Creates an engine from an explicit rule set.
    #[must_use]
    pub fn new(rules: Vec<TimelineRule>) -> Self {
        Self { rules }
    }

    /// Creates an engine with the built-in rules.
    #[must_use]
    pub fn with_default_rules() -> Self {
        Self::new(default_timeline_rules())
    }

    /// Rules in evaluation order.
    #[must_use]
    pub fn rules(&self) -> &[TimelineRule] {
        &self.rules
    }

    /// Evaluates every rule over `timeline`.
    #[must_use]
    pub fn evaluate(&self, timeline: &ProcessTimeline) -> Vec<TimelineMatch> {
        let mut matches = Vec::new();
        for rule in &self.rules {
            matches.extend(evaluate_rule(rule, timeline));
        }
        matches
    }
}

/// Built-in timeline rules with conservative weights.
#[must_use]
pub fn default_timeline_rules() -> Vec<TimelineRule> {
    vec![
        TimelineRule {
            id: "timeline-rapid-respawn",
            description: "same process respawns rapidly",
            weight: 20,
            kind: TimelineRuleKind::RapidRespawn {
                window_ms: 60_000,
                min_spawns: 3,
            },
        },
        TimelineRule {
            id: "timeline-interpreter-chain",
            description: "interpreter spawned by another interpreter",
            weight: 25,
            kind: TimelineRuleKind::InterpreterChain,
        },
        TimelineRule {
            id: "timeline-dropped-and-run-in-temp",
            description: "process spawned from a temporary directory",
            weight: 20,
            kind: TimelineRuleKind::DroppedAndRunInTemp,
        },
    ]
}

fn evaluate_rule(rule: &TimelineRule, timeline: &ProcessTimeline) -> Vec<TimelineMatch> {
    match &rule.kind {
        TimelineRuleKind::RapidRespawn {
            window_ms,
            min_spawns,
        } => rapid_respawn(rule, timeline, *window_ms, *min_spawns),
        TimelineRuleKind::InterpreterChain => interpreter_chain(rule, timeline),
        TimelineRuleKind::DroppedAndRunInTemp => dropped_and_run_in_temp(rule, timeline),
    }
}

fn rapid_respawn(
    rule: &TimelineRule,
    timeline: &ProcessTimeline,
    window_ms: u64,
    min_spawns: usize,
) -> Vec<TimelineMatch> {
    let mut spawns: HashMap<String, Vec<(u64, u32)>> = HashMap::new();
    for entry in timeline.entries() {
        if let ProcessEvent::Spawned(observation) = &entry.event {
            spawns
                .entry(observation.normalized_name())
                .or_default()
                .push((entry.at_ms, observation.pid));
        }
    }

    let mut matches = Vec::new();
    for (name, times) in spawns {
        if times.len() < min_spawns {
            continue;
        }
        if let Some(window) = times.windows(min_spawns).find(|window| {
            let first = window.first().map(|entry| entry.0).unwrap_or(0);
            let last = window.last().map(|entry| entry.0).unwrap_or(0);
            last.saturating_sub(first) <= window_ms
        }) {
            let pid = window.last().map(|entry| entry.1).unwrap_or(0);
            matches.push(TimelineMatch {
                rule_id: rule.id,
                description: rule.description,
                weight: rule.weight,
                pid,
                evidence: format!("{name} spawned {min_spawns} times within {window_ms} ms"),
            });
        }
    }
    matches
}

fn interpreter_chain(rule: &TimelineRule, timeline: &ProcessTimeline) -> Vec<TimelineMatch> {
    let mut observed: HashMap<u32, String> = HashMap::new();
    let mut matches = Vec::new();
    for entry in timeline.entries() {
        let ProcessEvent::Spawned(observation) = &entry.event else {
            continue;
        };
        if let Some(parent_pid) = observation.parent_pid
            && let Some(parent_name) = observed.get(&parent_pid)
            && is_interpreter(parent_name)
            && is_interpreter(&observation.name)
        {
            matches.push(TimelineMatch {
                rule_id: rule.id,
                description: rule.description,
                weight: rule.weight,
                pid: observation.pid,
                evidence: format!("{} spawned by {}", observation.name, parent_name),
            });
        }
        observed.insert(observation.pid, observation.name.clone());
    }
    matches
}

fn dropped_and_run_in_temp(rule: &TimelineRule, timeline: &ProcessTimeline) -> Vec<TimelineMatch> {
    let condition = BehaviorCondition::ExecutablePathContains(&["/temp/", "/tmp/", "/var/tmp/"]);
    timeline
        .entries()
        .filter_map(|entry| match &entry.event {
            ProcessEvent::Spawned(observation) if condition.matches(observation) => {
                Some(TimelineMatch {
                    rule_id: rule.id,
                    description: rule.description,
                    weight: rule.weight,
                    pid: observation.pid,
                    evidence: format!(
                        "{} runs from {}",
                        observation.name,
                        observation.normalized_executable()
                    ),
                })
            }
            _ => None,
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::{TimelineEngine, is_interpreter};
    use crate::process::{ProcessEvent, ProcessObservation, ProcessTimeline};

    fn observation(pid: u32, name: &str) -> ProcessObservation {
        ProcessObservation {
            pid,
            name: name.to_string(),
            ..ProcessObservation::default()
        }
    }

    fn child(pid: u32, parent: u32, name: &str) -> ProcessObservation {
        ProcessObservation {
            parent_pid: Some(parent),
            ..observation(pid, name)
        }
    }

    fn engine() -> TimelineEngine {
        TimelineEngine::with_default_rules()
    }

    #[test]
    fn interpreter_names_are_recognized_with_extension() {
        assert!(is_interpreter("powershell.exe"));
        assert!(is_interpreter("cmd"));
        assert!(!is_interpreter("notepad.exe"));
    }

    #[test]
    fn rapid_respawn_matches_inside_the_window() {
        let mut timeline = ProcessTimeline::new(100);
        timeline.record_at(0, ProcessEvent::Spawned(observation(1, "loop.exe")));
        timeline.record_at(1_000, ProcessEvent::Spawned(observation(2, "loop.exe")));
        timeline.record_at(2_000, ProcessEvent::Spawned(observation(3, "loop.exe")));
        let matches = engine().evaluate(&timeline);
        assert!(
            matches
                .iter()
                .any(|m| m.rule_id == "timeline-rapid-respawn")
        );
    }

    #[test]
    fn rapid_respawn_ignores_spawns_outside_the_window() {
        let mut timeline = ProcessTimeline::new(100);
        timeline.record_at(0, ProcessEvent::Spawned(observation(1, "slow.exe")));
        timeline.record_at(120_000, ProcessEvent::Spawned(observation(2, "slow.exe")));
        timeline.record_at(240_000, ProcessEvent::Spawned(observation(3, "slow.exe")));
        let matches = engine().evaluate(&timeline);
        assert!(
            !matches
                .iter()
                .any(|m| m.rule_id == "timeline-rapid-respawn")
        );
    }

    #[test]
    fn interpreter_chain_matches_interpreter_child_of_interpreter() {
        let mut timeline = ProcessTimeline::new(100);
        timeline.record(ProcessEvent::Spawned(observation(10, "powershell.exe")));
        timeline.record(ProcessEvent::Spawned(child(11, 10, "cmd.exe")));
        let matches = engine().evaluate(&timeline);
        assert_eq!(
            matches
                .iter()
                .filter(|m| m.rule_id == "timeline-interpreter-chain")
                .count(),
            1
        );
    }

    #[test]
    fn interpreter_chain_ignores_plain_children() {
        let mut timeline = ProcessTimeline::new(100);
        timeline.record(ProcessEvent::Spawned(observation(10, "powershell.exe")));
        timeline.record(ProcessEvent::Spawned(child(11, 10, "notepad.exe")));
        let matches = engine().evaluate(&timeline);
        assert!(
            !matches
                .iter()
                .any(|m| m.rule_id == "timeline-interpreter-chain")
        );
    }

    #[test]
    fn dropped_and_run_in_temp_matches_temp_executables() {
        let mut timeline = ProcessTimeline::new(100);
        timeline.record(ProcessEvent::Spawned(ProcessObservation {
            executable: Some(PathBuf::from(
                r"C:\Users\Alice\AppData\Local\Temp\dropper.exe",
            )),
            ..observation(5, "dropper.exe")
        }));
        timeline.record(ProcessEvent::Spawned(ProcessObservation {
            executable: Some(PathBuf::from(r"C:\Users\Alice\Downloads\tool.exe")),
            ..observation(6, "tool.exe")
        }));
        let matches = engine().evaluate(&timeline);
        let temp_matches: Vec<_> = matches
            .iter()
            .filter(|m| m.rule_id == "timeline-dropped-and-run-in-temp")
            .collect();
        assert_eq!(temp_matches.len(), 1);
        assert_eq!(temp_matches[0].pid, 5);
    }

    #[test]
    fn rules_only_see_what_the_bounded_timeline_kept() {
        let mut timeline = ProcessTimeline::new(2);
        timeline.record_at(0, ProcessEvent::Spawned(observation(1, "loop.exe")));
        timeline.record_at(1_000, ProcessEvent::Spawned(observation(2, "loop.exe")));
        timeline.record_at(2_000, ProcessEvent::Spawned(observation(3, "loop.exe")));
        // Capacity 2 evicted the first spawn, so the window holds only two.
        let matches = engine().evaluate(&timeline);
        assert!(
            !matches
                .iter()
                .any(|m| m.rule_id == "timeline-rapid-respawn")
        );
        assert_eq!(timeline.dropped(), 1);
    }

    #[test]
    fn empty_timeline_produces_no_matches() {
        let timeline = ProcessTimeline::new(10);
        assert!(engine().evaluate(&timeline).is_empty());
    }
}

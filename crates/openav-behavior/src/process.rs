//! Portable process observations.
//!
//! The struct is populated by the platform monitor in [`crate::process`] and
//! consumed by the rule engine. Keeping it plain data makes rules testable
//! without spawning processes.

use std::collections::{HashMap, VecDeque};
use std::path::PathBuf;
use std::time::Instant;

use openav_core::{OpenAvError, Result};
use serde::Serialize;
use sysinfo::{ProcessesToUpdate, System};

/// What the monitor knows about one process at one point in time.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct ProcessObservation {
    /// Process identifier.
    pub pid: u32,
    /// Parent process identifier, when available.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub parent_pid: Option<u32>,
    /// Process (image) name, for example `powershell.exe`.
    pub name: String,
    /// Full executable path, when readable.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub executable: Option<PathBuf>,
    /// Full command line, when readable.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub command_line: Option<String>,
}

impl ProcessObservation {
    /// Lowercase executable path with forward slashes, or an empty string.
    #[must_use]
    pub fn normalized_executable(&self) -> String {
        self.executable
            .as_ref()
            .map(|path| {
                path.to_string_lossy()
                    .replace('\\', "/")
                    .to_ascii_lowercase()
            })
            .unwrap_or_default()
    }

    /// Lowercase process name.
    #[must_use]
    pub fn normalized_name(&self) -> String {
        self.name.to_ascii_lowercase()
    }

    /// Lowercase command line, or an empty string.
    #[must_use]
    pub fn normalized_command_line(&self) -> String {
        self.command_line
            .as_deref()
            .unwrap_or_default()
            .to_ascii_lowercase()
    }
}

/// One event in a process timeline.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case", tag = "kind")]
pub enum ProcessEvent {
    /// Process was observed for the first time.
    Spawned(ProcessObservation),
    /// Process disappeared between polls.
    Exited {
        /// Process identifier.
        pid: u32,
        /// Process name last observed.
        name: String,
    },
}

/// One timestamped timeline entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TimelineEntry {
    /// Milliseconds since the timeline was created.
    pub at_ms: u64,
    /// What happened.
    pub event: ProcessEvent,
}

/// Bounded, chronological record of process events.
///
/// Unlike a bare snapshot, it keeps spawn and exit events with timestamps so
/// rules can reason about sequences (rapid respawn, dropped-and-run). The
/// oldest entries are evicted once `capacity` is reached, so memory use is
/// fixed no matter how long the monitor runs.
#[derive(Debug)]
pub struct ProcessTimeline {
    entries: VecDeque<TimelineEntry>,
    capacity: usize,
    started: Instant,
    dropped: u64,
}

impl ProcessTimeline {
    /// Creates a timeline holding at most `capacity` entries (minimum 1).
    #[must_use]
    pub fn new(capacity: usize) -> Self {
        Self {
            entries: VecDeque::new(),
            capacity: capacity.max(1),
            started: Instant::now(),
            dropped: 0,
        }
    }

    /// Appends an event with the current elapsed timestamp, evicting the
    /// oldest entry when full.
    pub fn record(&mut self, event: ProcessEvent) {
        let at_ms = u64::try_from(self.started.elapsed().as_millis()).unwrap_or(u64::MAX);
        self.record_at(at_ms, event);
    }

    /// Appends an event with an explicit timestamp, evicting the oldest entry
    /// when full.
    ///
    /// Useful for replaying recorded timelines and for deterministic tests.
    pub fn record_at(&mut self, at_ms: u64, event: ProcessEvent) {
        if self.entries.len() == self.capacity {
            self.entries.pop_front();
            self.dropped += 1;
        }
        self.entries.push_back(TimelineEntry { at_ms, event });
    }

    /// Entries in chronological order.
    pub fn entries(&self) -> impl Iterator<Item = &TimelineEntry> {
        self.entries.iter()
    }

    /// Entries for one process, in chronological order.
    #[must_use]
    pub fn for_pid(&self, pid: u32) -> Vec<&TimelineEntry> {
        self.entries
            .iter()
            .filter(|entry| match &entry.event {
                ProcessEvent::Spawned(observation) => observation.pid == pid,
                ProcessEvent::Exited { pid: exited, .. } => *exited == pid,
            })
            .collect()
    }

    /// Number of retained entries.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns `true` when no entries are retained.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Entries evicted so far because of the capacity bound.
    #[must_use]
    pub fn dropped(&self) -> u64 {
        self.dropped
    }

    /// Maximum number of retained entries.
    #[must_use]
    pub fn capacity(&self) -> usize {
        self.capacity
    }
}

/// Polls the operating system for newly appeared processes.
///
/// This is a polling monitor, not a kernel hook: very short-lived processes
/// can be missed between polls. It never interacts with the processes it
/// observes. Every poll also feeds a bounded [`ProcessTimeline`] with spawn
/// and exit events, so consumers are not limited to point-in-time snapshots.
pub struct ProcessMonitor {
    system: System,
    seen: HashMap<u32, String>,
    timeline: ProcessTimeline,
}

/// Default number of timeline entries kept by a monitor.
pub const DEFAULT_TIMELINE_CAPACITY: usize = 10_000;

impl ProcessMonitor {
    /// Creates a monitor.
    ///
    /// Call [`ProcessMonitor::prime`] before the first real poll so processes
    /// that were already running are not reported as new.
    ///
    /// # Errors
    ///
    /// Returns an error when the platform process table cannot be initialized.
    pub fn new() -> Result<Self> {
        let system = System::new().map_err(|error| {
            OpenAvError::scan(format!("could not initialize process monitor: {error}"))
        })?;
        Ok(Self {
            system,
            seen: HashMap::new(),
            timeline: ProcessTimeline::new(DEFAULT_TIMELINE_CAPACITY),
        })
    }

    /// Creates a monitor with an explicit timeline capacity.
    ///
    /// # Errors
    ///
    /// Returns an error when the platform process table cannot be initialized.
    pub fn with_timeline_capacity(capacity: usize) -> Result<Self> {
        let mut monitor = Self::new()?;
        monitor.timeline = ProcessTimeline::new(capacity);
        Ok(monitor)
    }

    /// The bounded timeline of spawn and exit events recorded so far.
    #[must_use]
    pub fn timeline(&self) -> &ProcessTimeline {
        &self.timeline
    }

    /// Records currently running processes without returning them.
    pub fn prime(&mut self) {
        let _ = self.poll();
    }

    /// Refreshes process information and returns processes not seen before.
    ///
    /// Spawn and exit events are appended to the bounded timeline.
    pub fn poll(&mut self) -> Vec<ProcessObservation> {
        self.system.refresh_processes(ProcessesToUpdate::All, true);

        let current: HashMap<u32, String> = self
            .system
            .processes()
            .iter()
            .map(|(pid, process)| (pid.as_u32(), process.name().to_string_lossy().into_owned()))
            .collect();

        // Record exits, then forget them so a reused PID is reported again.
        let exited: Vec<(u32, String)> = self
            .seen
            .iter()
            .filter(|(pid, _)| !current.contains_key(pid))
            .map(|(pid, name)| (*pid, name.clone()))
            .collect();
        for (pid, name) in exited {
            self.seen.remove(&pid);
            self.timeline.record(ProcessEvent::Exited { pid, name });
        }

        let mut discovered = Vec::new();
        for (pid, process) in self.system.processes() {
            let pid_value = pid.as_u32();
            if self.seen.contains_key(&pid_value) {
                continue;
            }
            let command_line = {
                let command = process.cmd();
                if command.is_empty() {
                    None
                } else {
                    Some(
                        command
                            .iter()
                            .map(|part| part.to_string_lossy())
                            .collect::<Vec<_>>()
                            .join(" "),
                    )
                }
            };
            let observation = ProcessObservation {
                pid: pid_value,
                parent_pid: process.parent().map(|parent| parent.as_u32()),
                name: process.name().to_string_lossy().into_owned(),
                executable: process.exe().map(std::path::Path::to_path_buf),
                command_line,
            };
            self.seen.insert(pid_value, observation.name.clone());
            self.timeline
                .record(ProcessEvent::Spawned(observation.clone()));
            discovered.push(observation);
        }
        discovered
    }
}

#[cfg(test)]
mod tests {
    use super::{ProcessEvent, ProcessObservation, ProcessTimeline};

    fn observation(pid: u32, name: &str) -> ProcessObservation {
        ProcessObservation {
            pid,
            name: name.to_string(),
            ..ProcessObservation::default()
        }
    }

    #[test]
    fn timeline_keeps_events_in_order() {
        let mut timeline = ProcessTimeline::new(10);
        timeline.record(ProcessEvent::Spawned(observation(1, "a.exe")));
        timeline.record(ProcessEvent::Exited {
            pid: 1,
            name: "a.exe".to_string(),
        });
        let events: Vec<_> = timeline
            .entries()
            .map(|entry| entry.event.clone())
            .collect();
        assert_eq!(events.len(), 2);
        assert!(matches!(events[0], ProcessEvent::Spawned(_)));
        assert!(matches!(events[1], ProcessEvent::Exited { .. }));
    }

    #[test]
    fn timeline_is_bounded_and_counts_dropped_entries() {
        let mut timeline = ProcessTimeline::new(3);
        for pid in 1..=5 {
            timeline.record(ProcessEvent::Spawned(observation(pid, "p.exe")));
        }
        assert_eq!(timeline.len(), 3);
        assert_eq!(timeline.dropped(), 2);
        // Oldest entries were evicted: pids 1 and 2 are gone.
        let pids: Vec<u32> = timeline
            .entries()
            .filter_map(|entry| match &entry.event {
                ProcessEvent::Spawned(observation) => Some(observation.pid),
                ProcessEvent::Exited { .. } => None,
            })
            .collect();
        assert_eq!(pids, vec![3, 4, 5]);
    }

    #[test]
    fn timeline_filters_by_pid() {
        let mut timeline = ProcessTimeline::new(10);
        timeline.record(ProcessEvent::Spawned(observation(7, "x.exe")));
        timeline.record(ProcessEvent::Spawned(observation(8, "y.exe")));
        timeline.record(ProcessEvent::Exited {
            pid: 7,
            name: "x.exe".to_string(),
        });
        assert_eq!(timeline.for_pid(7).len(), 2);
        assert_eq!(timeline.for_pid(8).len(), 1);
        assert!(timeline.for_pid(9).is_empty());
    }

    #[test]
    fn zero_capacity_is_clamped_to_one() {
        let mut timeline = ProcessTimeline::new(0);
        timeline.record(ProcessEvent::Spawned(observation(1, "a")));
        timeline.record(ProcessEvent::Spawned(observation(2, "b")));
        assert_eq!(timeline.capacity(), 1);
        assert_eq!(timeline.len(), 1);
        assert_eq!(timeline.dropped(), 1);
    }
}

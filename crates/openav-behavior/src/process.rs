//! Portable process observations.
//!
//! The struct is populated by the platform monitor in [`crate::process`] and
//! consumed by the rule engine. Keeping it plain data makes rules testable
//! without spawning processes.

use std::collections::HashSet;
use std::path::PathBuf;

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

/// Polls the operating system for newly appeared processes.
///
/// This is a polling monitor, not a kernel hook: very short-lived processes
/// can be missed between polls. It never interacts with the processes it
/// observes.
pub struct ProcessMonitor {
    system: System,
    seen: HashSet<u32>,
}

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
            seen: HashSet::new(),
        })
    }

    /// Records currently running processes without returning them.
    pub fn prime(&mut self) {
        let _ = self.poll();
    }

    /// Refreshes process information and returns processes not seen before.
    pub fn poll(&mut self) -> Vec<ProcessObservation> {
        self.system.refresh_processes(ProcessesToUpdate::All, true);

        let current: HashSet<u32> = self
            .system
            .processes()
            .keys()
            .map(|pid| pid.as_u32())
            .collect();
        // Forget exited processes so a reused PID is reported again.
        self.seen.retain(|pid| current.contains(pid));

        let mut discovered = Vec::new();
        for (pid, process) in self.system.processes() {
            let pid_value = pid.as_u32();
            if !self.seen.insert(pid_value) {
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
            discovered.push(ProcessObservation {
                pid: pid_value,
                parent_pid: process.parent().map(|parent| parent.as_u32()),
                name: process.name().to_string_lossy().into_owned(),
                executable: process.exe().map(std::path::Path::to_path_buf),
                command_line,
            });
        }
        discovered
    }
}

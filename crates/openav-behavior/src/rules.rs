//! Declarative behavioral rules for process observations.

use crate::process::ProcessObservation;

/// Condition evaluated against a process observation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BehaviorCondition {
    /// Every condition must match.
    All(Vec<Self>),
    /// At least one condition must match.
    Any(Vec<Self>),
    /// Executable path contains one of these lowercase, `/`-separated fragments.
    ExecutablePathContains(&'static [&'static str]),
    /// Process name is one of these lowercase names.
    NameIs(&'static [&'static str]),
    /// Command line contains this lowercase fragment.
    CommandLineContains(&'static str),
    /// A Windows system binary name appears outside System32/SysWOW64.
    MasqueradesAsSystemBinary,
    /// File name has an executable extension after another extension.
    DoubleExtension,
}

impl BehaviorCondition {
    /// Evaluates the condition.
    #[must_use]
    pub fn matches(&self, observation: &ProcessObservation) -> bool {
        match self {
            Self::All(conditions) => conditions
                .iter()
                .all(|condition| condition.matches(observation)),
            Self::Any(conditions) => conditions
                .iter()
                .any(|condition| condition.matches(observation)),
            Self::ExecutablePathContains(fragments) => {
                let path = observation.normalized_executable();
                !path.is_empty() && fragments.iter().any(|fragment| path.contains(fragment))
            }
            Self::NameIs(names) => {
                let name = observation.normalized_name();
                names.iter().any(|candidate| name == *candidate)
            }
            Self::CommandLineContains(fragment) => {
                observation.normalized_command_line().contains(fragment)
            }
            Self::MasqueradesAsSystemBinary => masquerades_as_system_binary(observation),
            Self::DoubleExtension => has_double_extension(observation),
        }
    }
}

/// One weighted behavioral rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BehaviorRule {
    /// Stable machine-readable identifier.
    pub id: &'static str,
    /// Human-readable description used in explanations.
    pub description: &'static str,
    /// Points contributed when the rule matches.
    pub weight: u32,
    /// Condition that decides whether the rule matches.
    pub condition: BehaviorCondition,
}

impl BehaviorRule {
    /// Creates a rule.
    #[must_use]
    pub fn new(
        id: &'static str,
        description: &'static str,
        weight: u32,
        condition: BehaviorCondition,
    ) -> Self {
        Self {
            id,
            description,
            weight,
            condition,
        }
    }

    /// Returns `true` when the rule matches `observation`.
    #[must_use]
    pub fn matches(&self, observation: &ProcessObservation) -> bool {
        self.condition.matches(observation)
    }
}

const POWERSHELL: &[&str] = &["powershell.exe", "powershell", "pwsh.exe", "pwsh"];
const SCRIPT_HOSTS: &[&str] = &[
    "powershell.exe",
    "powershell",
    "pwsh.exe",
    "pwsh",
    "mshta.exe",
    "wscript.exe",
    "cscript.exe",
    "rundll32.exe",
    "regsvr32.exe",
];

/// Returns the built-in behavioral rule set.
///
/// Weights are conservative: a single weak location signal stays below the
/// default threshold, while a suspicious interpreter invocation from a
/// user-writable directory crosses it.
#[must_use]
pub fn default_rules() -> Vec<BehaviorRule> {
    use BehaviorCondition as Condition;

    vec![
        BehaviorRule::new(
            "process-from-temp",
            "process runs from a temporary directory",
            30,
            Condition::ExecutablePathContains(&["/temp/", "/tmp/", "/var/tmp/"]),
        ),
        BehaviorRule::new(
            "process-from-downloads",
            "process runs from a downloads directory",
            20,
            Condition::ExecutablePathContains(&["/downloads/", "/download/"]),
        ),
        BehaviorRule::new(
            "powershell-encoded-command",
            "PowerShell runs an encoded command",
            35,
            Condition::All(vec![
                Condition::NameIs(POWERSHELL),
                Condition::Any(vec![
                    Condition::CommandLineContains("-encodedcommand"),
                    Condition::CommandLineContains("-enc "),
                    Condition::CommandLineContains("-e "),
                ]),
            ]),
        ),
        BehaviorRule::new(
            "powershell-hidden-bypass",
            "PowerShell hides its window and bypasses execution policy",
            25,
            Condition::All(vec![
                Condition::NameIs(POWERSHELL),
                Condition::CommandLineContains("hidden"),
                Condition::CommandLineContains("bypass"),
            ]),
        ),
        BehaviorRule::new(
            "script-host-network-execution",
            "script host combines network access with dynamic execution",
            35,
            Condition::All(vec![
                Condition::NameIs(SCRIPT_HOSTS),
                Condition::Any(vec![
                    Condition::CommandLineContains("http://"),
                    Condition::CommandLineContains("https://"),
                ]),
                Condition::Any(vec![
                    Condition::CommandLineContains("downloadstring"),
                    Condition::CommandLineContains("downloadfile"),
                    Condition::CommandLineContains("frombase64string"),
                    Condition::CommandLineContains("invoke-expression"),
                    Condition::CommandLineContains("iex"),
                ]),
            ]),
        ),
        BehaviorRule::new(
            "living-off-the-land-download",
            "system tool used to download content",
            30,
            Condition::All(vec![
                Condition::NameIs(&["certutil.exe", "bitsadmin.exe"]),
                Condition::Any(vec![
                    Condition::CommandLineContains("http://"),
                    Condition::CommandLineContains("https://"),
                ]),
                Condition::Any(vec![
                    Condition::CommandLineContains("urlcache"),
                    Condition::CommandLineContains("transfer"),
                ]),
            ]),
        ),
        BehaviorRule::new(
            "masquerading-system-binary",
            "system binary name runs outside the Windows system directories",
            40,
            Condition::MasqueradesAsSystemBinary,
        ),
        BehaviorRule::new(
            "double-extension",
            "executable uses a double file extension",
            20,
            Condition::DoubleExtension,
        ),
    ]
}

fn masquerades_as_system_binary(observation: &ProcessObservation) -> bool {
    const SYSTEM_NAMES: &[&str] = &[
        "lsass.exe",
        "svchost.exe",
        "csrss.exe",
        "winlogon.exe",
        "services.exe",
        "explorer.exe",
    ];
    let name = observation.normalized_name();
    if !SYSTEM_NAMES.contains(&name.as_str()) {
        return false;
    }
    let path = observation.normalized_executable();
    !path.is_empty() && !path.contains("/windows/system32/") && !path.contains("/windows/syswow64/")
}

fn has_double_extension(observation: &ProcessObservation) -> bool {
    const EXECUTABLE_EXTENSIONS: &[&str] = &[
        "exe", "dll", "scr", "com", "pif", "bat", "cmd", "js", "vbs", "ps1", "msi", "hta",
    ];
    let name = observation.normalized_name();
    // At least two dots and an executable final extension: invoice.pdf.exe.
    if name.matches('.').count() < 2 {
        return false;
    }
    let last = name.rsplit('.').next().unwrap_or_default();
    EXECUTABLE_EXTENSIONS.contains(&last)
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::{BehaviorCondition, default_rules};
    use crate::process::ProcessObservation;

    fn observation(name: &str, executable: &str, command_line: &str) -> ProcessObservation {
        ProcessObservation {
            pid: 42,
            parent_pid: Some(1),
            name: name.to_string(),
            executable: Some(PathBuf::from(executable)),
            command_line: Some(command_line.to_string()),
        }
    }

    #[test]
    fn path_condition_is_case_insensitive_and_normalizes_separators() {
        let process = observation(
            "tool.exe",
            r"C:\Users\Alice\AppData\Local\Temp\tool.exe",
            "tool.exe",
        );
        assert!(BehaviorCondition::ExecutablePathContains(&["/temp/"]).matches(&process));
        assert!(!BehaviorCondition::ExecutablePathContains(&["/downloads/"]).matches(&process));
    }

    #[test]
    fn all_and_any_compose() {
        let process = observation(
            "powershell.exe",
            r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
            "powershell.exe -enc SQBFAFgA",
        );
        let condition = BehaviorCondition::All(vec![
            BehaviorCondition::NameIs(&["powershell.exe"]),
            BehaviorCondition::Any(vec![
                BehaviorCondition::CommandLineContains("-enc "),
                BehaviorCondition::CommandLineContains("-encodedcommand"),
            ]),
        ]);
        assert!(condition.matches(&process));
    }

    #[test]
    fn masquerading_detects_wrong_directory() {
        let fake = observation("svchost.exe", r"C:\Users\Alice\svchost.exe", "svchost.exe");
        assert!(BehaviorCondition::MasqueradesAsSystemBinary.matches(&fake));

        let real = observation(
            "svchost.exe",
            r"C:\Windows\System32\svchost.exe",
            "svchost.exe",
        );
        assert!(!BehaviorCondition::MasqueradesAsSystemBinary.matches(&real));
    }

    #[test]
    fn double_extension_requires_executable_suffix() {
        assert!(BehaviorCondition::DoubleExtension.matches(&observation(
            "invoice.pdf.exe",
            r"C:\x\invoice.pdf.exe",
            ""
        )));
        assert!(!BehaviorCondition::DoubleExtension.matches(&observation(
            "notes.txt",
            r"C:\x\notes.txt",
            ""
        )));
        assert!(!BehaviorCondition::DoubleExtension.matches(&observation(
            "tool.exe",
            r"C:\x\tool.exe",
            ""
        )));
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

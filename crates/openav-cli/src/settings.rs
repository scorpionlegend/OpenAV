//! Optional TOML configuration for the CLI.
//!
//! Configuration only supplies defaults: explicit command-line flags always
//! win. Unknown fields are rejected so typos fail loudly.

use std::path::{Path, PathBuf};

use openav_core::{OpenAvError, Result, ScanConfig};
use serde::Deserialize;

/// Root configuration document.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct FileConfig {
    #[serde(default)]
    pub scan: ScanSettings,
    #[serde(default)]
    pub signatures: SignatureSettings,
    #[serde(default)]
    pub storage: StorageSettings,
}

/// `[scan]` defaults.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ScanSettings {
    pub recursive: Option<bool>,
    pub follow_symlinks: Option<bool>,
    pub max_file_size: Option<u64>,
    pub exclude: Option<Vec<String>>,
    pub header_size_limit: Option<usize>,
    pub max_depth: Option<usize>,
    pub scan_archives: Option<bool>,
    pub max_archive_entries: Option<usize>,
    pub max_archive_entry_size: Option<u64>,
    pub max_archive_total_size: Option<u64>,
    pub max_archive_compression_ratio: Option<u64>,
    pub worker_threads: Option<usize>,
    pub heuristics: Option<bool>,
}

/// `[signatures]` defaults.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct SignatureSettings {
    pub path: Option<PathBuf>,
    pub rules: Option<PathBuf>,
}

/// `[storage]` defaults.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct StorageSettings {
    pub data_dir: Option<PathBuf>,
}

/// Loads and validates a TOML configuration file.
///
/// # Errors
///
/// Returns [`OpenAvError::InvalidConfig`] when the file cannot be read or does
/// not match the schema.
pub(crate) fn load(path: &Path) -> Result<FileConfig> {
    let text = std::fs::read_to_string(path)?;
    toml::from_str(&text)
        .map_err(|error| OpenAvError::config(format!("invalid config {}: {error}", path.display())))
}

impl FileConfig {
    /// Applies `[scan]` defaults over a base configuration.
    ///
    /// Boolean traversal settings are OR-ed with the CLI values; size limits
    /// from the CLI take precedence; exclusions are appended.
    pub(crate) fn scan_config(&self, base: ScanConfig) -> ScanConfig {
        let settings = &self.scan;
        let mut config = base;
        if let Some(value) = settings.recursive {
            config.recursive |= value;
        }
        if let Some(value) = settings.follow_symlinks {
            config.follow_symlinks |= value;
        }
        if let Some(value) = settings.max_file_size {
            config.max_file_size.get_or_insert(value);
        }
        if let Some(value) = settings.header_size_limit {
            config.header_size_limit = value;
        }
        if let Some(value) = settings.max_depth {
            config.max_depth = value;
        }
        if let Some(value) = settings.max_archive_entries {
            config.max_archive_entries = value;
        }
        if let Some(value) = settings.max_archive_entry_size {
            config.max_archive_entry_size = value;
        }
        if let Some(value) = settings.max_archive_total_size {
            config.max_archive_total_size = value;
        }
        if let Some(value) = settings.max_archive_compression_ratio {
            config.max_archive_compression_ratio = value;
        }
        if let Some(exclude) = &settings.exclude {
            config.exclusions.extend(exclude.iter().cloned());
        }
        config
    }

    /// Resolves the signature database path: CLI first, then config.
    pub(crate) fn signatures_path(&self, explicit: Option<&Path>) -> Option<PathBuf> {
        explicit
            .map(Path::to_path_buf)
            .or_else(|| self.signatures.path.clone())
    }

    /// Whether heuristic scoring should run.
    pub(crate) fn heuristics_enabled(&self, cli_disabled: bool) -> bool {
        !cli_disabled && self.scan.heuristics.unwrap_or(true)
    }

    /// Whether archive members should be inspected.
    pub(crate) fn archives_enabled(&self, cli_disabled: bool) -> bool {
        !cli_disabled && self.scan.scan_archives.unwrap_or(true)
    }
}

#[cfg(test)]
mod tests {
    use openav_core::ScanConfig;

    use super::FileConfig;

    fn parse(text: &str) -> FileConfig {
        toml::from_str(text).unwrap()
    }

    #[test]
    fn applies_scan_defaults() {
        let config =
            parse("[scan]\nrecursive = true\nexclude = [\"*.tmp\"]\nmax_archive_entries = 7\n");
        let scan = config.scan_config(ScanConfig::default());
        assert!(scan.recursive);
        assert_eq!(scan.exclusions, vec!["*.tmp".to_string()]);
        assert_eq!(scan.max_archive_entries, 7);
    }

    #[test]
    fn cli_exclusions_and_size_limits_win() {
        let config = parse("[scan]\nexclude = [\"cfg\"]\nmax_file_size = 10\n");
        let base = ScanConfig {
            exclusions: vec!["cli".to_string()],
            max_file_size: Some(20),
            ..ScanConfig::default()
        };
        let scan = config.scan_config(base);
        assert_eq!(scan.exclusions, vec!["cli".to_string(), "cfg".to_string()]);
        assert_eq!(scan.max_file_size, Some(20));
    }

    #[test]
    fn toggles_respect_cli_disable() {
        let config = parse("[scan]\nheuristics = false\nscan_archives = false\n");
        assert!(!config.heuristics_enabled(false));
        assert!(!config.heuristics_enabled(true));
        assert!(!config.archives_enabled(false));
        assert!(!config.archives_enabled(true));

        let enabled = FileConfig::default();
        assert!(enabled.heuristics_enabled(false));
        assert!(!enabled.heuristics_enabled(true));
    }

    #[test]
    fn unknown_fields_are_rejected() {
        assert!(toml::from_str::<FileConfig>("[scan]\nunknown = 1\n").is_err());
    }
}

//! Scan configuration.

use std::time::Duration;

use crate::error::{OpenAvError, Result};

/// Default number of bytes passed to detectors as a file header.
pub const DEFAULT_HEADER_SIZE_LIMIT: usize = 1024 * 1024;

/// Default maximum directory nesting when walking the filesystem.
pub const DEFAULT_MAX_DEPTH: usize = 64;

/// Per-file resource budgets.
///
/// The time budget is wall-clock time, the portable proxy for CPU time:
/// `std` exposes no CPU clock, so work stops when the deadline passes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileBudget {
    /// Wall-clock time allowed per file; `None` means no limit.
    pub max_time: Option<Duration>,
    /// Maximum bytes buffered in memory for one file (header and archive
    /// member buffers are capped to this).
    pub max_memory_bytes: u64,
    /// Maximum archive members visited per file, summed across archives.
    pub max_archive_members: usize,
}

impl Default for FileBudget {
    fn default() -> Self {
        Self {
            max_time: None,
            max_memory_bytes: 80 * 1024 * 1024,
            max_archive_members: 10_000,
        }
    }
}

/// Settings that control how a scan runs.
#[derive(Debug, Clone)]
pub struct ScanConfig {
    /// Descend into subdirectories.
    pub recursive: bool,
    /// Follow symbolic links. Directory cycles are always detected.
    pub follow_symlinks: bool,
    /// Skip files larger than this many bytes, if set.
    pub max_file_size: Option<u64>,
    /// Glob patterns for paths that should not be scanned.
    pub exclusions: Vec<String>,
    /// Maximum number of leading bytes passed to detectors.
    pub header_size_limit: usize,
    /// Maximum directory depth when walking the filesystem.
    pub max_depth: usize,
    /// Inspect archive members (currently ZIP).
    pub scan_archives: bool,
    /// Maximum number of members read from one archive.
    pub max_archive_entries: usize,
    /// Maximum uncompressed size of one archive member.
    pub max_archive_entry_size: u64,
    /// Maximum total uncompressed bytes read from one archive.
    pub max_archive_total_size: u64,
    /// Maximum uncompressed-to-compressed ratio accepted for one member.
    pub max_archive_compression_ratio: u64,
    /// Maximum archive nesting depth expanded during a scan; zero disables
    /// nested expansion. Cycles are always rejected regardless of depth.
    pub max_archive_depth: usize,
    /// Worker threads for directory scans; zero selects the available
    /// parallelism. The scanner clamps this to a safe range.
    pub worker_threads: usize,
    /// Per-file CPU-time, memory, and archive-member budgets.
    pub file_budget: FileBudget,
}

impl Default for ScanConfig {
    fn default() -> Self {
        Self {
            recursive: true,
            follow_symlinks: false,
            max_file_size: None,
            exclusions: Vec::new(),
            header_size_limit: DEFAULT_HEADER_SIZE_LIMIT,
            max_depth: DEFAULT_MAX_DEPTH,
            scan_archives: true,
            max_archive_entries: 1000,
            max_archive_entry_size: 64 * 1024 * 1024,
            max_archive_total_size: 256 * 1024 * 1024,
            max_archive_compression_ratio: 1000,
            max_archive_depth: 2,
            worker_threads: 0,
            file_budget: FileBudget::default(),
        }
    }
}

impl ScanConfig {
    /// Checks that the configuration values are usable.
    ///
    /// # Errors
    ///
    /// Returns [`OpenAvError::InvalidConfig`] when a limit is zero.
    pub fn validate(&self) -> Result<()> {
        if self.header_size_limit == 0 {
            return Err(OpenAvError::config(
                "header_size_limit must be greater than zero",
            ));
        }
        if self.max_depth == 0 {
            return Err(OpenAvError::config("max_depth must be greater than zero"));
        }
        if self.max_file_size == Some(0) {
            return Err(OpenAvError::config(
                "max_file_size must be greater than zero",
            ));
        }
        if self.max_archive_entries == 0 {
            return Err(OpenAvError::config(
                "max_archive_entries must be greater than zero",
            ));
        }
        if self.max_archive_entry_size == 0 {
            return Err(OpenAvError::config(
                "max_archive_entry_size must be greater than zero",
            ));
        }
        if self.max_archive_total_size == 0 {
            return Err(OpenAvError::config(
                "max_archive_total_size must be greater than zero",
            ));
        }
        if self.max_archive_compression_ratio == 0 {
            return Err(OpenAvError::config(
                "max_archive_compression_ratio must be greater than zero",
            ));
        }
        if self.file_budget.max_memory_bytes == 0 {
            return Err(OpenAvError::config(
                "file_budget.max_memory_bytes must be greater than zero",
            ));
        }
        if self.file_budget.max_archive_members == 0 {
            return Err(OpenAvError::config(
                "file_budget.max_archive_members must be greater than zero",
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::ScanConfig;

    #[test]
    fn defaults_are_valid() {
        let config = ScanConfig::default();
        assert!(config.validate().is_ok());
        assert!(config.recursive);
        assert!(!config.follow_symlinks);
    }

    #[test]
    fn rejects_zero_limits() {
        let config = ScanConfig {
            header_size_limit: 0,
            ..ScanConfig::default()
        };
        assert!(config.validate().is_err());

        let config = ScanConfig {
            max_depth: 0,
            ..ScanConfig::default()
        };
        assert!(config.validate().is_err());

        let config = ScanConfig {
            max_file_size: Some(0),
            ..ScanConfig::default()
        };
        assert!(config.validate().is_err());

        let config = ScanConfig {
            max_archive_entries: 0,
            ..ScanConfig::default()
        };
        assert!(config.validate().is_err());

        let config = ScanConfig {
            max_archive_entry_size: 0,
            ..ScanConfig::default()
        };
        assert!(config.validate().is_err());

        let config = ScanConfig {
            max_archive_total_size: 0,
            ..ScanConfig::default()
        };
        assert!(config.validate().is_err());

        let config = ScanConfig {
            max_archive_compression_ratio: 0,
            ..ScanConfig::default()
        };
        assert!(config.validate().is_err());
    }
}

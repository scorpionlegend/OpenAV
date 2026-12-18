//! Scan configuration.

use crate::error::{OpenAvError, Result};

/// Default number of bytes passed to detectors as a file header.
pub const DEFAULT_HEADER_SIZE_LIMIT: usize = 1024 * 1024;

/// Default maximum directory nesting when walking the filesystem.
pub const DEFAULT_MAX_DEPTH: usize = 64;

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
    }
}

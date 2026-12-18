//! Error types shared by all OpenAV crates.

use std::error::Error;
use std::fmt;
use std::io;

/// Errors produced by OpenAV engine operations.
#[derive(Debug)]
pub enum OpenAvError {
    /// An underlying I/O operation failed.
    Io(io::Error),
    /// A signature database was malformed, unsupported, or failed validation.
    InvalidSignatureDatabase {
        /// Human-readable reason for the rejection.
        reason: String,
    },
    /// A scan could not be started or completed.
    Scan {
        /// Human-readable description of the failure.
        reason: String,
    },
    /// A configuration value was invalid.
    InvalidConfig {
        /// Human-readable description of the invalid setting.
        reason: String,
    },
    /// A threat management operation (history or quarantine) failed.
    ThreatManagement {
        /// Human-readable description of the failure.
        reason: String,
    },
    /// A definition update operation failed.
    Update {
        /// Human-readable description of the failure.
        reason: String,
    },
}

impl OpenAvError {
    /// Creates an I/O error variant.
    #[must_use]
    pub fn io(source: io::Error) -> Self {
        Self::Io(source)
    }

    /// Creates an invalid signature database error.
    #[must_use]
    pub fn signature_db(reason: impl Into<String>) -> Self {
        Self::InvalidSignatureDatabase {
            reason: reason.into(),
        }
    }

    /// Creates a scan error.
    #[must_use]
    pub fn scan(reason: impl Into<String>) -> Self {
        Self::Scan {
            reason: reason.into(),
        }
    }

    /// Creates a configuration error.
    #[must_use]
    pub fn config(reason: impl Into<String>) -> Self {
        Self::InvalidConfig {
            reason: reason.into(),
        }
    }

    /// Creates a threat management error.
    #[must_use]
    pub fn threat_management(reason: impl Into<String>) -> Self {
        Self::ThreatManagement {
            reason: reason.into(),
        }
    }

    /// Creates a definition update error.
    #[must_use]
    pub fn update(reason: impl Into<String>) -> Self {
        Self::Update {
            reason: reason.into(),
        }
    }
}

impl fmt::Display for OpenAvError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(source) => write!(f, "I/O error: {source}"),
            Self::InvalidSignatureDatabase { reason } => {
                write!(f, "invalid signature database: {reason}")
            }
            Self::Scan { reason } => write!(f, "scan error: {reason}"),
            Self::InvalidConfig { reason } => write!(f, "invalid configuration: {reason}"),
            Self::ThreatManagement { reason } => write!(f, "threat management error: {reason}"),
            Self::Update { reason } => write!(f, "update error: {reason}"),
        }
    }
}

impl Error for OpenAvError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Io(source) => Some(source),
            Self::InvalidSignatureDatabase { .. }
            | Self::Scan { .. }
            | Self::InvalidConfig { .. }
            | Self::ThreatManagement { .. }
            | Self::Update { .. } => None,
        }
    }
}

impl From<io::Error> for OpenAvError {
    fn from(source: io::Error) -> Self {
        Self::Io(source)
    }
}

/// Convenience result type used across OpenAV crates.
pub type Result<T> = std::result::Result<T, OpenAvError>;

#[cfg(test)]
mod tests {
    use std::error::Error;
    use std::io;

    use super::OpenAvError;

    #[test]
    fn exposes_io_source() {
        let error = OpenAvError::from(io::Error::new(io::ErrorKind::NotFound, "missing"));
        assert!(error.source().is_some());
        assert!(error.to_string().contains("I/O error"));
    }

    #[test]
    fn formats_scan_errors() {
        let error = OpenAvError::scan("nothing to scan");
        assert_eq!(error.to_string(), "scan error: nothing to scan");
        assert!(error.source().is_none());
    }
}

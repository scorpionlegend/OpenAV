//! Errors produced by structural parsers.

use std::fmt;

/// Why a file header could not be parsed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AnalysisError {
    /// The header is shorter than the minimum structure size.
    TooShort,
    /// The magic bytes do not match the expected format.
    BadMagic,
    /// The format is recognized but a variant is not supported.
    Unsupported(&'static str),
    /// The header is internally inconsistent or out of bounds.
    Malformed(&'static str),
}

impl fmt::Display for AnalysisError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooShort => f.write_str("header is too short"),
            Self::BadMagic => f.write_str("unexpected magic bytes"),
            Self::Unsupported(reason) => write!(f, "unsupported format: {reason}"),
            Self::Malformed(reason) => write!(f, "malformed header: {reason}"),
        }
    }
}

impl std::error::Error for AnalysisError {}

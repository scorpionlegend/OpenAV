//! Shared types and interfaces for the OpenAV engine.
//!
//! This crate contains no detection logic of its own. It defines the data
//! model and the extension points implemented by detection crates, so the
//! engine can be embedded without pulling in the CLI or any particular
//! detector.

pub mod config;
pub mod detection;
pub mod error;
pub mod hex;
pub mod report;
pub mod threat;

pub use config::{FileBudget, ScanConfig};
pub use detection::{Detection, Detector, DetectorKind, FileScanInput};
pub use error::{OpenAvError, Result};
pub use report::{ScanError, ScanReport};
pub use threat::{Confidence, Severity, ThreatClassification};

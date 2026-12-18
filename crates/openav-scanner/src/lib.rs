//! File and directory scanning for OpenAV.
//!
//! The scanner owns traversal, hashing, exclusion handling, and report
//! aggregation. Detection itself lives in detector crates that implement
//! [`openav_core::Detector`].

pub mod allowlist;
pub mod exclusion;
pub mod progress;
pub mod scanner;

mod archive;

pub use allowlist::HashAllowlist;
pub use progress::{NoopReporter, ProgressReporter};
pub use scanner::Scanner;

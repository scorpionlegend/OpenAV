//! Malware signature management for OpenAV.
//!
//! The crate provides a small, strictly validated text database format,
//! SHA-256 based lookup, and a [`Detector`](openav_core::Detector)
//! implementation that plugs into the scanner.

pub mod database;
pub mod detector;
pub mod entry;

pub use database::SignatureDatabase;
pub use detector::SignatureDetector;
pub use entry::SignatureEntry;

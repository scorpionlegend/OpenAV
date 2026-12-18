//! File format analysis for OpenAV.
//!
//! Planned for Phase 4 of the roadmap: identification of PE, ELF, Mach-O,
//! script, and archive formats, with bounded and panic-free parsing of file
//! headers. The crate intentionally exposes no detection logic yet; it will
//! provide structural facts to `openav-heuristics` rather than claiming
//! malware protection on its own.

//! Real-time filesystem monitoring for OpenAV.
//!
//! This crate wraps the platform-native file watcher (ReadDirectoryChangesW
//! on Windows, inotify/fanotify on Linux, FSEvents on macOS) behind a small,
//! safe cross-platform API. It reports created, modified, and removed files;
//! duplicate events are debounced before they reach the consumer.
//!
//! Monitoring is only the event source. Scanning and detection stay in
//! `openav-scanner` and the detector crates, and process monitoring or
//! behavioral detection are not implemented here.

pub mod debounce;
pub mod watch;

pub use debounce::Debouncer;
pub use watch::{WatchConfig, WatchEvent, WatchEventKind, WatchHandle, watch};

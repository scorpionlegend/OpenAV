//! Threat history and quarantine for OpenAV.
//!
//! Quarantine moves a suspicious file into a per-user vault instead of
//! deleting it. Each entry records the original path, SHA-256 digest, size,
//! and detection details. Restoration verifies the digest before writing
//! anything back, and refuses to overwrite an existing file.
//!
//! Nothing is ever quarantined or removed automatically: the CLI requires an
//! explicit action, and heuristic findings need an additional opt-in.
//!
//! Vault layout:
//!
//! ```text
//! <data dir>/
//! ├── history.json
//! ├── allowlist.json
//! └── quarantine/
//!     ├── meta/<id>.json        detection metadata
//!     └── objects/<id>.quarantine   stored file contents
//! ```
//!
//! On Unix the vault directories are created with mode `0700` and files with
//! `0600`. On Windows the vault lives under `%LOCALAPPDATA%` and inherits the
//! user-profile ACLs. Stored objects never carry an executable extension.

pub mod allowlist;
pub mod history;
mod id;
pub mod manager;
pub mod quarantine;
mod storage;

pub use allowlist::AllowlistEntry;
pub use history::{ThreatAction, ThreatRecord};
pub use manager::ThreatManager;
pub use quarantine::QuarantineEntry;
pub use storage::default_data_dir;

/// Loads allowlisted digests without touching threat history or quarantine.
///
/// # Errors
///
/// Returns an error when the allowlist exists but is invalid.
pub fn load_allowlist_hashes(data_dir: &std::path::Path) -> openav_core::Result<Vec<String>> {
    let paths = storage::DataPaths::new(data_dir);
    if !paths.allowlist_file.exists() {
        return Ok(Vec::new());
    }
    let allowlist = allowlist::Allowlist::load(paths.allowlist_file)?;
    Ok(allowlist.hashes().map(ToString::to_string).collect())
}

#[cfg(test)]
pub(crate) mod test_support;

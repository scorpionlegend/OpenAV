//! Update transport abstraction and the directory source.

use std::fs;
use std::path::{Path, PathBuf};

use openav_core::{OpenAvError, Result};

use crate::manifest::{MAX_MANIFEST_BYTES, UpdateManifest, validate_file_name};

/// Where a manifest and database can be read from.
///
/// Implementations are responsible for transport security. The verification
/// pipeline treats their bytes as untrusted.
pub trait UpdateSource: Send + Sync {
    /// Returns the raw manifest bytes.
    ///
    /// # Errors
    ///
    /// Returns an error when the manifest cannot be read.
    fn read_manifest(&self) -> Result<Vec<u8>>;

    /// Returns the database bytes described by a manifest.
    ///
    /// # Errors
    ///
    /// Returns an error when the database cannot be read or exceeds limits.
    fn read_database(&self, manifest: &UpdateManifest) -> Result<Vec<u8>>;
}

/// Reads updates from a local directory containing `manifest.json` and the
/// database file it names.
///
/// This is useful for offline updates, mirrors, and testing the same verified
/// pipeline an HTTPS source would feed.
#[derive(Debug, Clone)]
pub struct DirectorySource {
    root: PathBuf,
}

impl DirectorySource {
    /// Creates a source rooted at `root`.
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }

    /// Directory this source reads from.
    #[must_use]
    pub fn root(&self) -> &Path {
        &self.root
    }
}

impl UpdateSource for DirectorySource {
    fn read_manifest(&self) -> Result<Vec<u8>> {
        let path = self.root.join("manifest.json");
        let metadata = fs::metadata(&path)?;
        if !metadata.is_file() {
            return Err(OpenAvError::update(format!(
                "{} is not a regular file",
                path.display()
            )));
        }
        if metadata.len() > MAX_MANIFEST_BYTES {
            return Err(OpenAvError::update(format!(
                "{} exceeds the manifest size limit",
                path.display()
            )));
        }
        Ok(fs::read(path)?)
    }

    fn read_database(&self, manifest: &UpdateManifest) -> Result<Vec<u8>> {
        validate_file_name(&manifest.file)?;
        let path = self.root.join(&manifest.file);
        let metadata = fs::metadata(&path)?;
        if !metadata.is_file() {
            return Err(OpenAvError::update(format!(
                "{} is not a regular file",
                path.display()
            )));
        }
        if metadata.len() > openav_signatures::database::MAX_DATABASE_BYTES {
            return Err(OpenAvError::update(format!(
                "{} exceeds the database size limit",
                path.display()
            )));
        }
        Ok(fs::read(path)?)
    }
}

//! Filesystem layout and platform data directories.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

/// Resolved paths for OpenAV's persistent state.
#[derive(Debug, Clone)]
pub(crate) struct DataPaths {
    pub root: PathBuf,
    pub history_file: PathBuf,
    pub allowlist_file: PathBuf,
    pub quarantine_root: PathBuf,
    pub objects: PathBuf,
    pub metadata: PathBuf,
}

impl DataPaths {
    pub fn new(root: impl Into<PathBuf>) -> Self {
        let root = root.into();
        let quarantine_root = root.join("quarantine");
        Self {
            history_file: root.join("history.json"),
            allowlist_file: root.join("allowlist.json"),
            objects: quarantine_root.join("objects"),
            metadata: quarantine_root.join("meta"),
            quarantine_root,
            root,
        }
    }

    /// Creates every directory needed by the vault with private permissions.
    pub fn ensure_layout(&self) -> io::Result<()> {
        create_private_dir(&self.root)?;
        create_private_dir(&self.quarantine_root)?;
        create_private_dir(&self.objects)?;
        create_private_dir(&self.metadata)?;
        Ok(())
    }
}

/// Returns the default per-user data directory for this platform.
///
/// `OPENAV_DATA_DIR` overrides the platform default.
#[must_use]
pub fn default_data_dir() -> Option<PathBuf> {
    if let Some(explicit) = std::env::var_os("OPENAV_DATA_DIR")
        && !explicit.is_empty()
    {
        return Some(PathBuf::from(explicit));
    }

    #[cfg(windows)]
    {
        if let Some(local) = std::env::var_os("LOCALAPPDATA")
            && !local.is_empty()
        {
            return Some(PathBuf::from(local).join("OpenAV"));
        }
    }

    #[cfg(target_os = "macos")]
    {
        if let Some(home) = std::env::var_os("HOME") {
            return Some(
                PathBuf::from(home)
                    .join("Library")
                    .join("Application Support")
                    .join("OpenAV"),
            );
        }
    }

    #[cfg(all(unix, not(target_os = "macos")))]
    {
        if let Some(xdg) = std::env::var_os("XDG_DATA_HOME")
            && !xdg.is_empty()
        {
            return Some(PathBuf::from(xdg).join("openav"));
        }
        if let Some(home) = std::env::var_os("HOME") {
            return Some(
                PathBuf::from(home)
                    .join(".local")
                    .join("share")
                    .join("openav"),
            );
        }
    }

    None
}

/// Creates a directory, restricting it to the current user on Unix.
pub(crate) fn create_private_dir(path: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;

        let mut builder = fs::DirBuilder::new();
        builder.recursive(true).mode(0o700);
        builder.create(path)
    }
    #[cfg(not(unix))]
    {
        fs::create_dir_all(path)
    }
}

/// Creates a new file (failing if it exists) with private permissions.
pub(crate) fn create_private_file(path: &Path) -> io::Result<fs::File> {
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;

        options.mode(0o600);
    }
    options.open(path)
}

/// Writes a file with private permissions, replacing its contents.
pub(crate) fn write_private_file(path: &Path, contents: &[u8]) -> io::Result<()> {
    use std::io::Write;

    let mut options = fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;

        options.mode(0o600);
    }
    let mut file = options.open(path)?;
    file.write_all(contents)?;
    file.sync_all()
}

#[cfg(test)]
mod tests {
    use super::DataPaths;

    #[test]
    fn layout_is_nested_under_root() {
        let paths = DataPaths::new("data");
        assert_eq!(
            paths.history_file,
            std::path::Path::new("data/history.json")
        );
        assert_eq!(
            paths.objects,
            std::path::Path::new("data/quarantine/objects")
        );
        assert_eq!(paths.metadata, std::path::Path::new("data/quarantine/meta"));
    }
}

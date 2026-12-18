//! Cross-platform directory watcher.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use notify::{EventKind, RecursiveMode, Watcher as _};
use openav_core::{OpenAvError, Result};

use crate::debounce::{DEFAULT_DEBOUNCE, Debouncer};

/// Kind of filesystem change reported by the watcher.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WatchEventKind {
    /// A file or directory appeared.
    Created,
    /// A file or directory changed.
    Modified,
    /// A file or directory disappeared.
    Removed,
}

/// One normalized filesystem event.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WatchEvent {
    /// Affected path.
    pub path: PathBuf,
    /// What happened.
    pub kind: WatchEventKind,
}

/// Watcher behavior.
#[derive(Debug, Clone)]
pub struct WatchConfig {
    /// Watch subdirectories as well.
    pub recursive: bool,
    /// Per-path suppression window for duplicate events.
    pub debounce: Duration,
}

impl Default for WatchConfig {
    fn default() -> Self {
        Self {
            recursive: true,
            debounce: DEFAULT_DEBOUNCE,
        }
    }
}

impl WatchConfig {
    /// Validates the configuration.
    ///
    /// # Errors
    ///
    /// Returns [`OpenAvError::InvalidConfig`] for a zero debounce window.
    pub fn validate(&self) -> Result<()> {
        if self.debounce.is_zero() {
            return Err(OpenAvError::config(
                "debounce window must be greater than zero",
            ));
        }
        Ok(())
    }
}

/// Keeps a watch alive until dropped or stopped.
pub struct WatchHandle {
    watcher: Option<notify::RecommendedWatcher>,
    stop: Arc<AtomicBool>,
}

impl WatchHandle {
    /// Stops delivering events and releases platform resources.
    pub fn stop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        self.watcher.take();
    }

    /// Returns `true` after [`WatchHandle::stop`] was called.
    #[must_use]
    pub fn is_stopped(&self) -> bool {
        self.watcher.is_none() || self.stop.load(Ordering::Relaxed)
    }
}

impl Drop for WatchHandle {
    fn drop(&mut self) {
        self.stop();
    }
}

impl std::fmt::Debug for WatchHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WatchHandle")
            .field("stopped", &self.is_stopped())
            .finish()
    }
}

/// Starts watching `path` and forwards normalized events to `on_event`.
///
/// The callback runs on the watcher's platform thread. It should return
/// quickly; heavy work belongs on another thread.
///
/// # Errors
///
/// Returns an error when the path is not a directory, the platform watcher
/// cannot be created, or the path cannot be watched.
pub fn watch<F>(path: &Path, config: &WatchConfig, on_event: F) -> Result<WatchHandle>
where
    F: FnMut(WatchEvent) + Send + 'static,
{
    config.validate()?;
    let metadata = std::fs::metadata(path)?;
    if !metadata.is_dir() {
        return Err(OpenAvError::scan(format!(
            "{} is not a directory",
            path.display()
        )));
    }

    let stop = Arc::new(AtomicBool::new(false));
    let stop_callback = Arc::clone(&stop);
    let mut debouncer = Debouncer::new(config.debounce);
    let mut on_event = on_event;

    let mut watcher = notify::recommended_watcher(move |result: notify::Result<notify::Event>| {
        if stop_callback.load(Ordering::Relaxed) {
            return;
        }
        let Ok(event) = result else {
            return;
        };
        let base_kind = match event.kind {
            EventKind::Create(_) => Some(WatchEventKind::Created),
            EventKind::Modify(_) => Some(WatchEventKind::Modified),
            EventKind::Remove(_) => Some(WatchEventKind::Removed),
            _ => None,
        };
        let Some(base_kind) = base_kind else {
            return;
        };
        for path in event.paths {
            if !debouncer.should_emit(&path) {
                continue;
            }
            // A path reported as created/modified may already be gone
            // (for example a rename or a short-lived temporary file).
            let kind = if path.exists() {
                base_kind
            } else {
                WatchEventKind::Removed
            };
            on_event(WatchEvent { path, kind });
        }
    })
    .map_err(|error| OpenAvError::scan(format!("could not create filesystem watcher: {error}")))?;

    watcher
        .watch(
            path,
            if config.recursive {
                RecursiveMode::Recursive
            } else {
                RecursiveMode::NonRecursive
            },
        )
        .map_err(|error| {
            OpenAvError::scan(format!("could not watch {}: {error}", path.display()))
        })?;

    Ok(WatchHandle {
        watcher: Some(watcher),
        stop,
    })
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::mpsc;
    use std::time::Duration;

    use super::{WatchConfig, WatchEventKind, watch};

    struct TempDir {
        path: PathBuf,
    }

    impl TempDir {
        fn new(label: &str) -> Self {
            static COUNTER: AtomicU64 = AtomicU64::new(0);
            let unique = COUNTER.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "openav-watch-{label}-{}-{unique}",
                std::process::id()
            ));
            fs::create_dir_all(&path).unwrap();
            Self { path }
        }

        fn path(&self) -> &Path {
            &self.path
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    #[test]
    fn reports_created_file() {
        let dir = TempDir::new("create");
        let (sender, receiver) = mpsc::channel();
        let handle = watch(dir.path(), &WatchConfig::default(), move |event| {
            let _ = sender.send(event);
        })
        .unwrap();

        let file = dir.path().join("new-file.txt");
        fs::write(&file, b"hello").unwrap();

        // macOS FSEvents can report the watched directory before (or
        // alongside) the file itself; wait for a file event.
        let event = loop {
            let event = receiver
                .recv_timeout(Duration::from_secs(10))
                .expect("watcher should report the new file");
            if event.path.is_file() {
                break event;
            }
        };
        assert_eq!(
            fs::canonicalize(&event.path).unwrap(),
            fs::canonicalize(&file).unwrap()
        );
        assert!(matches!(
            event.kind,
            WatchEventKind::Created | WatchEventKind::Modified
        ));
        drop(handle);
    }

    #[test]
    fn rejects_non_directory_paths() {
        let dir = TempDir::new("not-dir");
        let file = dir.path().join("file.txt");
        fs::write(&file, b"x").unwrap();
        let error = watch(&file, &WatchConfig::default(), |_| {}).unwrap_err();
        assert!(error.to_string().contains("not a directory"));
    }

    #[test]
    fn rejects_zero_debounce() {
        let dir = TempDir::new("zero-debounce");
        let config = WatchConfig {
            debounce: Duration::ZERO,
            ..WatchConfig::default()
        };
        let error = watch(dir.path(), &config, |_| {}).unwrap_err();
        assert!(error.to_string().contains("debounce"));
    }
}

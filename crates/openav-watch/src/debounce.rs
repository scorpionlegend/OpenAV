//! Per-path event debouncing.
//!
//! Filesystem watchers commonly emit several events for one logical write.
//! The debouncer suppresses repeats for the same path inside a time window
//! while keeping memory bounded.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

/// Default suppression window.
pub const DEFAULT_DEBOUNCE: Duration = Duration::from_millis(200);

/// Suppresses repeated events for the same path within a window.
#[derive(Debug)]
pub struct Debouncer {
    window: Duration,
    max_entries: usize,
    last_seen: HashMap<PathBuf, Instant>,
}

impl Debouncer {
    /// Creates a debouncer with the given suppression window.
    #[must_use]
    pub fn new(window: Duration) -> Self {
        Self {
            window,
            max_entries: 4096,
            last_seen: HashMap::new(),
        }
    }

    /// Returns `true` when the event for `path` should be forwarded.
    pub fn should_emit(&mut self, path: &Path) -> bool {
        let now = Instant::now();

        if self.last_seen.len() >= self.max_entries {
            let window = self.window;
            self.last_seen
                .retain(|_, seen| now.duration_since(*seen) < window);
            if self.last_seen.len() >= self.max_entries {
                self.last_seen.clear();
            }
        }

        match self.last_seen.get(path) {
            Some(seen) if now.duration_since(*seen) < self.window => false,
            _ => {
                self.last_seen.insert(path.to_path_buf(), now);
                true
            }
        }
    }

    /// Configured suppression window.
    #[must_use]
    pub fn window(&self) -> Duration {
        self.window
    }
}

impl Default for Debouncer {
    fn default() -> Self {
        Self::new(DEFAULT_DEBOUNCE)
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;
    use std::thread;
    use std::time::Duration;

    use super::Debouncer;

    #[test]
    fn suppresses_repeats_inside_window() {
        let mut debouncer = Debouncer::new(Duration::from_millis(100));
        assert!(debouncer.should_emit(Path::new("a.txt")));
        assert!(!debouncer.should_emit(Path::new("a.txt")));
        assert!(debouncer.should_emit(Path::new("b.txt")));
    }

    #[test]
    fn allows_repeats_after_window() {
        let mut debouncer = Debouncer::new(Duration::from_millis(20));
        assert!(debouncer.should_emit(Path::new("a.txt")));
        thread::sleep(Duration::from_millis(30));
        assert!(debouncer.should_emit(Path::new("a.txt")));
    }

    #[test]
    fn tracks_paths_independently() {
        let mut debouncer = Debouncer::new(Duration::from_millis(100));
        assert!(debouncer.should_emit(Path::new("one")));
        assert!(debouncer.should_emit(Path::new("two")));
        assert!(!debouncer.should_emit(Path::new("one")));
        assert!(!debouncer.should_emit(Path::new("two")));
    }
}

//! Path exclusion patterns.
//!
//! Patterns use a small glob dialect:
//!
//! - `*` matches any run of characters within one path segment.
//! - `?` matches exactly one character within a segment.
//! - `**` matches zero or more whole path segments.
//!
//! A pattern without a path separator is matched against the file name, so
//! `*.tmp` excludes temporary files anywhere in the tree. A pattern with a
//! separator is matched against the normalized path, either anchored at the
//! start or at any directory boundary (`target/**` and `**/target/**` are
//! therefore equivalent for a path containing `target`).

use std::path::Path;

use openav_core::{OpenAvError, Result};

/// A compiled set of exclusion patterns.
#[derive(Debug, Clone, Default)]
pub struct ExclusionSet {
    patterns: Vec<GlobPattern>,
}

impl ExclusionSet {
    /// Compiles exclusion patterns.
    ///
    /// # Errors
    ///
    /// Returns [`OpenAvError::InvalidConfig`] when a pattern is empty.
    pub fn new(patterns: &[String]) -> Result<Self> {
        let patterns = patterns
            .iter()
            .map(|pattern| GlobPattern::parse(pattern))
            .collect::<Result<Vec<_>>>()?;
        Ok(Self { patterns })
    }

    /// Returns `true` when there are no patterns.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.patterns.is_empty()
    }

    /// Returns `true` when `path` matches any exclusion pattern.
    #[must_use]
    pub fn is_excluded(&self, path: &Path) -> bool {
        self.patterns.iter().any(|pattern| pattern.matches(path))
    }
}

#[derive(Debug, Clone)]
struct GlobPattern {
    pattern: String,
    has_separator: bool,
}

impl GlobPattern {
    fn parse(pattern: &str) -> Result<Self> {
        let normalized = pattern.trim().replace('\\', "/");
        if normalized.is_empty() {
            return Err(OpenAvError::config("exclusion pattern must not be empty"));
        }
        Ok(Self {
            has_separator: normalized.contains('/'),
            pattern: normalized,
        })
    }

    fn matches(&self, path: &Path) -> bool {
        if self.has_separator {
            let normalized = normalize_path(path);
            glob_match(&self.pattern, &normalized)
                || glob_match(&format!("**/{}", self.pattern), &normalized)
        } else {
            let file_name = path
                .file_name()
                .map(|name| name.to_string_lossy().replace('\\', "/"))
                .unwrap_or_default();
            glob_match(&self.pattern, &file_name)
        }
    }
}

fn normalize_path(path: &Path) -> String {
    path.to_string_lossy().replace('\\', "/")
}

/// Matches a `/`-separated glob pattern against `/`-separated text.
fn glob_match(pattern: &str, text: &str) -> bool {
    let pattern_segments: Vec<&str> = pattern.split('/').collect();
    let text_segments: Vec<&str> = text.split('/').collect();

    // dp[j] is true when the pattern processed so far matches the first j
    // text segments. Segment count is small, so the O(pattern * text) table
    // is bounded and avoids exponential backtracking.
    let mut dp = vec![false; text_segments.len() + 1];
    dp[0] = true;

    for pattern_segment in &pattern_segments {
        let mut next = vec![false; text_segments.len() + 1];
        if *pattern_segment == "**" {
            let mut reachable = false;
            for index in 0..=text_segments.len() {
                reachable = reachable || dp[index];
                next[index] = reachable;
            }
        } else {
            for index in 1..=text_segments.len() {
                if dp[index - 1] && segment_match(pattern_segment, text_segments[index - 1]) {
                    next[index] = true;
                }
            }
        }
        dp = next;
    }

    dp[text_segments.len()]
}

/// Matches `*` and `?` within a single path segment.
fn segment_match(pattern: &str, text: &str) -> bool {
    let pattern: Vec<char> = pattern.chars().collect();
    let text: Vec<char> = text.chars().collect();

    let (mut pattern_index, mut text_index) = (0, 0);
    let mut star: Option<usize> = None;
    let mut star_text_index = 0;

    while text_index < text.len() {
        if pattern_index < pattern.len()
            && (pattern[pattern_index] == '?' || pattern[pattern_index] == text[text_index])
        {
            pattern_index += 1;
            text_index += 1;
        } else if pattern_index < pattern.len() && pattern[pattern_index] == '*' {
            star = Some(pattern_index);
            star_text_index = text_index;
            pattern_index += 1;
        } else if let Some(star_index) = star {
            pattern_index = star_index + 1;
            star_text_index += 1;
            text_index = star_text_index;
        } else {
            return false;
        }
    }

    while pattern_index < pattern.len() && pattern[pattern_index] == '*' {
        pattern_index += 1;
    }
    pattern_index == pattern.len()
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::ExclusionSet;

    fn set(patterns: &[&str]) -> ExclusionSet {
        let patterns: Vec<String> = patterns.iter().map(|p| (*p).to_string()).collect();
        ExclusionSet::new(&patterns).unwrap()
    }

    #[test]
    fn empty_set_excludes_nothing() {
        let set = set(&[]);
        assert!(!set.is_excluded(Path::new("anything")));
        assert!(set.is_empty());
    }

    #[test]
    fn matches_file_name_patterns() {
        let set = set(&["*.tmp"]);
        assert!(set.is_excluded(Path::new("a/b/c.tmp")));
        assert!(!set.is_excluded(Path::new("a/b/c.txt")));
    }

    #[test]
    fn matches_directory_patterns() {
        let set = set(&["target/**"]);
        assert!(set.is_excluded(Path::new("target/debug/openav.exe")));
        assert!(set.is_excluded(Path::new("target")));
        // Separator patterns match at any directory boundary.
        assert!(set.is_excluded(Path::new("src/target/file")));
        assert!(!set.is_excluded(Path::new("src/other/file")));
    }

    #[test]
    fn unanchored_separator_patterns_match_at_any_boundary() {
        let set = set(&["**/node_modules/**"]);
        assert!(set.is_excluded(Path::new("a/node_modules/x/index.js")));
    }

    #[test]
    fn normalizes_windows_separators() {
        let set = set(&["secret/*.txt"]);
        assert!(set.is_excluded(Path::new(r"C:\data\secret\note.txt")));
    }

    #[test]
    fn question_mark_matches_one_character() {
        let set = set(&["file?.log"]);
        assert!(set.is_excluded(Path::new("file1.log")));
        assert!(!set.is_excluded(Path::new("file12.log")));
    }

    #[test]
    fn empty_pattern_is_rejected() {
        let patterns = vec!["  ".to_string()];
        assert!(ExclusionSet::new(&patterns).is_err());
    }
}

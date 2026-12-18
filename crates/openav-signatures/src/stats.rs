//! Aggregate statistics over a signature database.

use std::collections::BTreeMap;

use crate::database::SignatureDatabase;

/// Counts grouped by entry metadata.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DatabaseStats {
    /// Total number of entries.
    pub entries: usize,
    /// Entries per severity identifier.
    pub by_severity: BTreeMap<String, usize>,
    /// Entries per classification identifier.
    pub by_classification: BTreeMap<String, usize>,
    /// Entries per known source.
    pub by_source: BTreeMap<String, usize>,
    /// Entries per known license.
    pub by_license: BTreeMap<String, usize>,
    /// Entries without a recorded source.
    pub without_source: usize,
    /// Entries without a recorded license.
    pub without_license: usize,
}

impl SignatureDatabase {
    /// Computes metadata statistics.
    #[must_use]
    pub fn stats(&self) -> DatabaseStats {
        let mut stats = DatabaseStats::default();
        for entry in self.entries() {
            stats.entries += 1;
            *stats
                .by_severity
                .entry(entry.severity.as_str().to_string())
                .or_default() += 1;
            *stats
                .by_classification
                .entry(entry.classification.as_str().to_string())
                .or_default() += 1;
            match &entry.source {
                Some(source) => *stats.by_source.entry(source.clone()).or_default() += 1,
                None => stats.without_source += 1,
            }
            match &entry.license {
                Some(license) => *stats.by_license.entry(license.clone()).or_default() += 1,
                None => stats.without_license += 1,
            }
        }
        stats
    }
}

#[cfg(test)]
mod tests {
    use crate::SignatureDatabase;

    #[test]
    fn counts_entries_by_metadata() {
        let text = "\
openav-sigdb 2
sha256 aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa high malware src-a mit First
sha256 bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb low suspicious src-b apache Second
sha256 cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc high malware src-a mit Third
";
        let stats = SignatureDatabase::parse(text).unwrap().stats();
        assert_eq!(stats.entries, 3);
        assert_eq!(stats.by_severity.get("high"), Some(&2));
        assert_eq!(stats.by_severity.get("low"), Some(&1));
        assert_eq!(stats.by_classification.get("malware"), Some(&2));
        assert_eq!(stats.by_source.get("src-a"), Some(&2));
        assert_eq!(stats.by_license.get("mit"), Some(&2));
        assert_eq!(stats.without_source, 0);
        assert_eq!(stats.without_license, 0);
    }

    #[test]
    fn counts_missing_provenance() {
        let text = "\
openav-sigdb 1
sha256 aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa high malware First
";
        let stats = SignatureDatabase::parse(text).unwrap().stats();
        assert_eq!(stats.entries, 1);
        assert_eq!(stats.without_source, 1);
        assert_eq!(stats.without_license, 1);
        assert!(stats.by_source.is_empty());
    }
}

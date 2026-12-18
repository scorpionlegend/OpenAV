//! Curating and merging signature databases.

use std::collections::BTreeMap;

use openav_core::{OpenAvError, Result};

use crate::database::SignatureDatabase;
use crate::entry::SignatureEntry;

/// How duplicate digests with different metadata are resolved.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MergePolicy {
    /// Fail the merge.
    Error,
    /// Keep the entry from the first database.
    KeepFirst,
    /// Replace with the entry from the last database.
    KeepLast,
}

/// Counters produced by merging.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct MergeSummary {
    /// Entries added.
    pub added: usize,
    /// Entries skipped because identical metadata was already present.
    pub duplicates: usize,
    /// Entries whose digest already existed with different metadata.
    pub conflicts: usize,
}

/// Accumulates entries from one or more databases with deterministic output.
#[derive(Debug)]
pub struct DatabaseBuilder {
    name: Option<String>,
    updated: Option<String>,
    entries: BTreeMap<[u8; 32], SignatureEntry>,
    summary: MergeSummary,
}

impl DatabaseBuilder {
    /// Creates an empty builder.
    #[must_use]
    pub fn new(name: Option<String>, updated: Option<String>) -> Self {
        Self {
            name,
            updated,
            entries: BTreeMap::new(),
            summary: MergeSummary::default(),
        }
    }

    /// Seeds a builder with the metadata and entries of an existing database.
    #[must_use]
    pub fn from_database(database: &SignatureDatabase) -> Self {
        Self {
            name: Some(database.name().to_string()),
            updated: database.updated().map(ToString::to_string),
            entries: database
                .entries()
                .map(|entry| (entry.sha256, entry.clone()))
                .collect(),
            summary: MergeSummary::default(),
        }
    }

    /// Returns the entries accumulated so far.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns `true` when no entries were accumulated.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Returns cumulative merge counters.
    #[must_use]
    pub fn summary(&self) -> MergeSummary {
        self.summary
    }

    /// Overrides the database name.
    pub fn set_name(&mut self, name: Option<String>) {
        self.name = name;
    }

    /// Overrides the updated value.
    pub fn set_updated(&mut self, updated: Option<String>) {
        self.updated = updated;
    }

    /// Adds one entry, applying `policy` to conflicting digests.
    ///
    /// # Errors
    ///
    /// Returns [`OpenAvError::InvalidSignatureDatabase`] when the digest
    /// exists with different metadata and the policy is
    /// [`MergePolicy::Error`].
    pub fn insert(&mut self, entry: SignatureEntry, policy: MergePolicy) -> Result<()> {
        match self.entries.get(&entry.sha256) {
            None => {
                self.entries.insert(entry.sha256, entry);
                self.summary.added += 1;
                Ok(())
            }
            Some(existing) if existing == &entry => {
                self.summary.duplicates += 1;
                Ok(())
            }
            Some(existing) => {
                self.summary.conflicts += 1;
                match policy {
                    MergePolicy::Error => Err(OpenAvError::signature_db(format!(
                        "conflicting entries for {}: '{}' vs '{}'",
                        openav_core::hex::encode(&entry.sha256),
                        existing.threat_name,
                        entry.threat_name
                    ))),
                    MergePolicy::KeepFirst => Ok(()),
                    MergePolicy::KeepLast => {
                        self.entries.insert(entry.sha256, entry);
                        Ok(())
                    }
                }
            }
        }
    }

    /// Merges every entry of `database`.
    ///
    /// # Errors
    ///
    /// Propagates [`DatabaseBuilder::insert`] errors.
    pub fn merge(
        &mut self,
        database: &SignatureDatabase,
        policy: MergePolicy,
    ) -> Result<MergeSummary> {
        let before = self.summary;
        for entry in database.entries() {
            self.insert(entry.clone(), policy)?;
        }
        Ok(MergeSummary {
            added: self.summary.added - before.added,
            duplicates: self.summary.duplicates - before.duplicates,
            conflicts: self.summary.conflicts - before.conflicts,
        })
    }

    /// Produces the merged database.
    #[must_use]
    pub fn build(self) -> SignatureDatabase {
        SignatureDatabase::from_entries(self.name, self.updated, self.entries.into_iter().collect())
    }
}

#[cfg(test)]
mod tests {
    use openav_core::{Severity, ThreatClassification};

    use super::{DatabaseBuilder, MergePolicy};
    use crate::entry::SignatureEntry;

    fn entry(name: &str, source: &str) -> SignatureEntry {
        SignatureEntry::new(
            [0xaa; 32],
            name,
            Severity::High,
            ThreatClassification::Malware,
        )
        .with_provenance(Some(source.to_string()), Some("mit".to_string()))
    }

    #[test]
    fn adds_entries_and_counts_duplicates() {
        let mut builder = DatabaseBuilder::new(Some("test".to_string()), None);
        builder
            .insert(entry("One", "a"), MergePolicy::Error)
            .unwrap();
        builder
            .insert(entry("One", "a"), MergePolicy::Error)
            .unwrap();
        let summary = builder.summary();
        assert_eq!(summary.added, 1);
        assert_eq!(summary.duplicates, 1);
        assert_eq!(builder.len(), 1);
    }

    #[test]
    fn conflicts_follow_policy() {
        let mut builder = DatabaseBuilder::new(None, None);
        builder
            .insert(entry("First", "a"), MergePolicy::Error)
            .unwrap();

        let error = builder
            .insert(entry("Second", "b"), MergePolicy::Error)
            .unwrap_err();
        assert!(error.to_string().contains("conflicting"));

        builder
            .insert(entry("Second", "b"), MergePolicy::KeepFirst)
            .unwrap();
        let database = builder.build();
        assert_eq!(database.entries().next().unwrap().threat_name, "First");
    }

    #[test]
    fn keep_last_replaces_conflicting_entry() {
        let mut builder = DatabaseBuilder::new(None, None);
        builder
            .insert(entry("First", "a"), MergePolicy::Error)
            .unwrap();
        builder
            .insert(entry("Second", "b"), MergePolicy::KeepLast)
            .unwrap();
        let database = builder.build();
        let stored = database.entries().next().unwrap();
        assert_eq!(stored.threat_name, "Second");
        assert_eq!(stored.source.as_deref(), Some("b"));
    }
}

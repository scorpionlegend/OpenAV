//! Loading, validation, and lookup of signature databases.
//!
//! # Database format
//!
//! The format is line-oriented. Blank lines and lines starting with `#` are
//! ignored. The first directive must declare the format version:
//!
//! ```text
//! openav-sigdb 2
//! name OpenAV Builtin Signatures
//! updated 2026-12-18
//! sha256 <64 hex chars> <severity> <classification> <source> <license> <threat name>
//! ```
//!
//! Version 1 databases omit the `<source>` and `<license>` fields and remain
//! readable; newly written databases always use version 2 so provenance is
//! recorded for every entry.
//!
//! `severity` is one of `informational`, `low`, `medium`, `high`, `critical`.
//! `classification` is one of `malware`, `suspicious`,
//! `potentially-unwanted`, `test-file`. `source` and `license` are printable
//! ASCII tokens of at most 64 bytes. The threat name is the remainder of the
//! line.
//!
//! Databases are untrusted input: parsing enforces size, line length, entry
//! count, digest format, and duplicate limits before an entry is accepted.

use std::collections::HashMap;
use std::fs;
use std::path::Path;

use openav_core::{OpenAvError, Result, Severity, ThreatClassification};

use crate::entry::SignatureEntry;

/// Latest version of the text format understood by this crate.
pub const FORMAT_VERSION: u32 = 2;

/// Oldest format version still accepted when loading.
pub const MIN_FORMAT_VERSION: u32 = 1;

/// Largest database file accepted from disk.
pub const MAX_DATABASE_BYTES: u64 = 64 * 1024 * 1024;

/// Largest number of signatures accepted in one database.
pub const MAX_SIGNATURES: usize = 1_000_000;

const MAX_LINE_LENGTH: usize = 4096;
const MAX_THREAT_NAME_LENGTH: usize = 256;
const MAX_METADATA_LENGTH: usize = 256;
const MAX_PROVENANCE_LENGTH: usize = 64;

const BUILTIN_DB: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../rules/signatures/openav.sigdb"
));

/// Label describing where the built-in database comes from.
pub const BUILTIN_DB_LABEL: &str = "built-in (rules/signatures/openav.sigdb)";

/// A validated, versioned set of SHA-256 signatures.
#[derive(Debug, Clone)]
pub struct SignatureDatabase {
    format_version: u32,
    name: String,
    updated: Option<String>,
    entries: HashMap<[u8; 32], SignatureEntry>,
}

impl SignatureDatabase {
    /// Loads the database compiled into the binary.
    ///
    /// # Errors
    ///
    /// Returns an error if the embedded database fails validation, which
    /// would indicate a build problem.
    pub fn builtin() -> Result<Self> {
        Self::parse(BUILTIN_DB)
    }

    /// Loads and validates a database from disk.
    ///
    /// # Errors
    ///
    /// Returns [`OpenAvError::Io`] when the file cannot be read and
    /// [`OpenAvError::InvalidSignatureDatabase`] when it fails validation.
    pub fn load(path: &Path) -> Result<Self> {
        let metadata = fs::metadata(path)?;
        if !metadata.is_file() {
            return Err(OpenAvError::signature_db(format!(
                "{} is not a regular file",
                path.display()
            )));
        }
        if metadata.len() > MAX_DATABASE_BYTES {
            return Err(OpenAvError::signature_db(format!(
                "{} is {} bytes, larger than the {} byte limit",
                path.display(),
                metadata.len(),
                MAX_DATABASE_BYTES
            )));
        }
        let text = fs::read_to_string(path)?;
        Self::parse(&text)
    }

    /// Parses and validates a database from text.
    ///
    /// # Errors
    ///
    /// Returns [`OpenAvError::InvalidSignatureDatabase`] describing the first
    /// problem found, including its line number.
    pub fn parse(text: &str) -> Result<Self> {
        let mut format_version = None;
        let mut name = None;
        let mut updated = None;
        let mut entries: HashMap<[u8; 32], SignatureEntry> = HashMap::new();

        for (index, raw_line) in text.lines().enumerate() {
            let line_number = index + 1;
            if raw_line.len() > MAX_LINE_LENGTH {
                return Err(line_error(
                    line_number,
                    format!("line exceeds {MAX_LINE_LENGTH} bytes"),
                ));
            }
            let line = raw_line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }

            let mut tokens = line.split_whitespace();
            let directive = tokens.next().unwrap_or_default();
            match directive {
                "openav-sigdb" => {
                    if format_version.is_some() {
                        return Err(line_error(line_number, "duplicate database header"));
                    }
                    let version = tokens
                        .next()
                        .ok_or_else(|| line_error(line_number, "missing format version"))?
                        .parse::<u32>()
                        .map_err(|_| line_error(line_number, "format version is not a number"))?;
                    if tokens.next().is_some() {
                        return Err(line_error(line_number, "unexpected trailing tokens"));
                    }
                    if !(MIN_FORMAT_VERSION..=FORMAT_VERSION).contains(&version) {
                        return Err(line_error(
                            line_number,
                            format!(
                                "unsupported format version {version} \
                                 (supported: {MIN_FORMAT_VERSION}..={FORMAT_VERSION})"
                            ),
                        ));
                    }
                    format_version = Some(version);
                }
                "name" => {
                    require_header(format_version, line_number)?;
                    if name.is_some() {
                        return Err(line_error(line_number, "duplicate name directive"));
                    }
                    let value = line[directive.len()..].trim();
                    validate_metadata(value, "database name", line_number)?;
                    name = Some(value.to_string());
                }
                "updated" => {
                    require_header(format_version, line_number)?;
                    if updated.is_some() {
                        return Err(line_error(line_number, "duplicate updated directive"));
                    }
                    let value = line[directive.len()..].trim();
                    validate_metadata(value, "updated value", line_number)?;
                    updated = Some(value.to_string());
                }
                "sha256" => {
                    require_header(format_version, line_number)?;
                    let digest = tokens
                        .next()
                        .ok_or_else(|| line_error(line_number, "missing SHA-256 digest"))?;
                    let sha256 = openav_core::hex::decode_exact::<32>(digest).ok_or_else(|| {
                        line_error(line_number, "SHA-256 digest must be 64 hex characters")
                    })?;
                    let severity_token = tokens
                        .next()
                        .ok_or_else(|| line_error(line_number, "missing severity"))?;
                    let severity = Severity::parse(severity_token).ok_or_else(|| {
                        line_error(line_number, format!("unknown severity '{severity_token}'"))
                    })?;
                    let classification_token = tokens
                        .next()
                        .ok_or_else(|| line_error(line_number, "missing classification"))?;
                    let classification = ThreatClassification::parse(classification_token)
                        .ok_or_else(|| {
                            line_error(
                                line_number,
                                format!("unknown classification '{classification_token}'"),
                            )
                        })?;

                    let version = format_version.unwrap_or(MIN_FORMAT_VERSION);
                    let (source, license) = if version >= 2 {
                        let source = tokens
                            .next()
                            .ok_or_else(|| line_error(line_number, "missing provenance source"))?;
                        validate_provenance(source, "source", line_number)?;
                        let license = tokens
                            .next()
                            .ok_or_else(|| line_error(line_number, "missing provenance license"))?;
                        validate_provenance(license, "license", line_number)?;
                        (Some(source.to_string()), Some(license.to_string()))
                    } else {
                        (None, None)
                    };

                    let threat_name = tokens.collect::<Vec<_>>().join(" ");
                    if threat_name.is_empty() {
                        return Err(line_error(line_number, "missing threat name"));
                    }
                    if threat_name.len() > MAX_THREAT_NAME_LENGTH {
                        return Err(line_error(
                            line_number,
                            format!("threat name exceeds {MAX_THREAT_NAME_LENGTH} bytes"),
                        ));
                    }
                    if threat_name.chars().any(char::is_control) {
                        return Err(line_error(
                            line_number,
                            "threat name contains control characters",
                        ));
                    }
                    if entries.len() >= MAX_SIGNATURES {
                        return Err(line_error(
                            line_number,
                            format!("database exceeds {MAX_SIGNATURES} signatures"),
                        ));
                    }
                    let entry = SignatureEntry {
                        sha256,
                        threat_name,
                        severity,
                        classification,
                        source,
                        license,
                    };
                    if entries.insert(sha256, entry).is_some() {
                        return Err(line_error(
                            line_number,
                            "duplicate SHA-256 digest in database",
                        ));
                    }
                }
                other => {
                    return Err(line_error(
                        line_number,
                        format!("unknown directive '{other}'"),
                    ));
                }
            }
        }

        let format_version = format_version
            .ok_or_else(|| OpenAvError::signature_db("missing 'openav-sigdb' header"))?;

        Ok(Self {
            format_version,
            name: name.unwrap_or_else(|| "unnamed signature database".to_string()),
            updated,
            entries,
        })
    }

    /// Looks up a file digest.
    #[must_use]
    pub fn lookup(&self, sha256: &[u8; 32]) -> Option<&SignatureEntry> {
        self.entries.get(sha256)
    }

    /// Number of signatures in the database.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns `true` when the database contains no signatures.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Database display name.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Optional date or version string supplied by the database author.
    #[must_use]
    pub fn updated(&self) -> Option<&str> {
        self.updated.as_deref()
    }

    /// Format version declared by the database header.
    #[must_use]
    pub fn format_version(&self) -> u32 {
        self.format_version
    }

    /// Iterates over entries in unspecified order.
    pub fn entries(&self) -> impl Iterator<Item = &SignatureEntry> {
        self.entries.values()
    }

    /// Serializes the database using the latest text format (version 2).
    #[must_use]
    pub fn to_sigdb(&self) -> String {
        let mut out = String::new();
        out.push_str(&format!("openav-sigdb {FORMAT_VERSION}\n\n"));
        out.push_str("name ");
        out.push_str(&self.name);
        out.push('\n');
        if let Some(updated) = &self.updated {
            out.push_str("updated ");
            out.push_str(updated);
            out.push('\n');
        }
        out.push('\n');

        let mut entries: Vec<&SignatureEntry> = self.entries.values().collect();
        entries.sort_by_key(|entry| entry.sha256);
        for entry in entries {
            out.push_str("sha256 ");
            out.push_str(&openav_core::hex::encode(&entry.sha256));
            out.push(' ');
            out.push_str(entry.severity.as_str());
            out.push(' ');
            out.push_str(entry.classification.as_str());
            out.push(' ');
            out.push_str(entry.source.as_deref().unwrap_or("unknown"));
            out.push(' ');
            out.push_str(entry.license.as_deref().unwrap_or("unknown"));
            out.push(' ');
            out.push_str(&entry.threat_name);
            out.push('\n');
        }
        out
    }

    /// Saves the database atomically, replacing `path` when it exists.
    ///
    /// The generated text is re-parsed before writing, so an invalid database
    /// can never be persisted.
    ///
    /// # Errors
    ///
    /// Returns an error when the database exceeds limits, fails validation,
    /// or cannot be written.
    pub fn save(&self, path: &Path) -> Result<()> {
        if self.entries.len() > MAX_SIGNATURES {
            return Err(OpenAvError::signature_db(format!(
                "database exceeds {MAX_SIGNATURES} signatures"
            )));
        }
        let text = self.to_sigdb();
        if text.len() as u64 > MAX_DATABASE_BYTES {
            return Err(OpenAvError::signature_db(format!(
                "database exceeds {MAX_DATABASE_BYTES} bytes"
            )));
        }
        // Fail closed: never write something we could not read back.
        Self::parse(&text)?;

        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
        }
        let temp = path.with_extension("sigdb.tmp");
        fs::write(&temp, text)?;
        if let Err(error) = fs::rename(&temp, path) {
            if path.exists() {
                fs::remove_file(path)?;
                fs::rename(&temp, path)?;
            } else {
                return Err(error.into());
            }
        }
        Ok(())
    }

    /// Builds a database from already-validated parts.
    pub(crate) fn from_entries(
        name: Option<String>,
        updated: Option<String>,
        entries: HashMap<[u8; 32], SignatureEntry>,
    ) -> Self {
        Self {
            format_version: FORMAT_VERSION,
            name: name.unwrap_or_else(|| "unnamed signature database".to_string()),
            updated,
            entries,
        }
    }
}

fn require_header(format_version: Option<u32>, line_number: usize) -> Result<()> {
    if format_version.is_none() {
        return Err(line_error(
            line_number,
            "directive appears before the 'openav-sigdb' header",
        ));
    }
    Ok(())
}

fn validate_metadata(value: &str, label: &str, line_number: usize) -> Result<()> {
    if value.is_empty() {
        return Err(line_error(line_number, format!("empty {label}")));
    }
    if value.len() > MAX_METADATA_LENGTH {
        return Err(line_error(
            line_number,
            format!("{label} exceeds {MAX_METADATA_LENGTH} bytes"),
        ));
    }
    if value.chars().any(char::is_control) {
        return Err(line_error(
            line_number,
            format!("{label} contains control characters"),
        ));
    }
    Ok(())
}

fn validate_provenance(value: &str, label: &str, line_number: usize) -> Result<()> {
    if value.is_empty() || value.len() > MAX_PROVENANCE_LENGTH {
        return Err(line_error(
            line_number,
            format!("{label} must be 1..={MAX_PROVENANCE_LENGTH} bytes"),
        ));
    }
    if !value.chars().all(|character| character.is_ascii_graphic()) {
        return Err(line_error(
            line_number,
            format!("{label} must be printable ASCII without whitespace"),
        ));
    }
    Ok(())
}

fn line_error(line_number: usize, reason: impl Into<String>) -> OpenAvError {
    OpenAvError::signature_db(format!("line {line_number}: {}", reason.into()))
}

#[cfg(test)]
mod tests {
    use super::SignatureDatabase;
    use openav_core::{Severity, ThreatClassification};

    const EICAR_SHA256: &str = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f";

    const VALID: &str = "\
# comment
openav-sigdb 1
name Test Database
updated 2026-01-02

sha256 275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f medium test-file EICAR-Test-File
sha256 aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa high malware Test.Malware
";

    #[test]
    fn parses_valid_database() {
        let database = SignatureDatabase::parse(VALID).unwrap();
        assert_eq!(database.len(), 2);
        assert_eq!(database.format_version(), 1);
        assert_eq!(database.name(), "Test Database");
        assert_eq!(database.updated(), Some("2026-01-02"));
        let digest = openav_core::hex::decode_exact::<32>(EICAR_SHA256).unwrap();
        let entry = database.lookup(&digest).unwrap();
        assert_eq!(entry.threat_name, "EICAR-Test-File");
        assert_eq!(entry.severity, Severity::Medium);
        assert_eq!(entry.classification, ThreatClassification::TestFile);
    }

    #[test]
    fn builtin_database_is_valid_and_contains_eicar() {
        let database = SignatureDatabase::builtin().unwrap();
        assert!(!database.is_empty());
        let digest = openav_core::hex::decode_exact::<32>(EICAR_SHA256).unwrap();
        let entry = database.lookup(&digest).unwrap();
        assert_eq!(entry.classification, ThreatClassification::TestFile);
    }

    #[test]
    fn missing_header_is_rejected() {
        let error = SignatureDatabase::parse("sha256 aaaa").unwrap_err();
        assert!(error.to_string().contains("header"));
    }

    #[test]
    fn duplicate_digest_is_rejected() {
        let duplicate = format!(
            "openav-sigdb 1\nsha256 {0} low suspicious One\nsha256 {0} high malware Two\n",
            "ab".repeat(32)
        );
        let error = SignatureDatabase::parse(&duplicate).unwrap_err();
        assert!(error.to_string().contains("duplicate"));
    }

    #[test]
    fn invalid_digest_is_rejected() {
        let error = SignatureDatabase::parse("openav-sigdb 1\nsha256 xyz low suspicious Name\n")
            .unwrap_err();
        assert!(error.to_string().contains("64 hex"));
    }

    #[test]
    fn unknown_directive_is_rejected_with_line_number() {
        let error = SignatureDatabase::parse("openav-sigdb 1\nbogus value\n").unwrap_err();
        let message = error.to_string();
        assert!(message.contains("line 2"));
        assert!(message.contains("unknown directive"));
    }

    #[test]
    fn unsupported_version_is_rejected() {
        let error = SignatureDatabase::parse("openav-sigdb 99\n").unwrap_err();
        assert!(error.to_string().contains("unsupported format version"));
    }

    #[test]
    fn empty_threat_name_is_rejected() {
        let text = format!(
            "openav-sigdb 1\nsha256 {} low suspicious\n",
            "ab".repeat(32)
        );
        let error = SignatureDatabase::parse(&text).unwrap_err();
        assert!(error.to_string().contains("threat name"));
    }

    #[test]
    fn parses_v2_with_provenance() {
        let text = format!(
            "openav-sigdb 2\nname V2\nsha256 {0} high malware unit-test mit Test.Threat\n",
            "ab".repeat(32)
        );
        let database = SignatureDatabase::parse(&text).unwrap();
        assert_eq!(database.format_version(), 2);
        let entry = database.entries().next().unwrap();
        assert_eq!(entry.source.as_deref(), Some("unit-test"));
        assert_eq!(entry.license.as_deref(), Some("mit"));
    }

    #[test]
    fn v1_databases_remain_readable_without_provenance() {
        let database = SignatureDatabase::parse(VALID).unwrap();
        assert_eq!(database.format_version(), 1);
        assert!(
            database
                .entries()
                .all(|entry| entry.source.is_none() && entry.license.is_none())
        );
    }

    #[test]
    fn v2_requires_provenance_fields() {
        let text = format!(
            "openav-sigdb 2\nsha256 {} high malware Name\n",
            "ab".repeat(32)
        );
        let error = SignatureDatabase::parse(&text).unwrap_err();
        assert!(error.to_string().contains("provenance"));
    }

    #[test]
    fn rejects_oversized_provenance() {
        let source = "a".repeat(65);
        let text = format!(
            "openav-sigdb 2\nsha256 {} high malware {source} mit Name\n",
            "ab".repeat(32)
        );
        assert!(SignatureDatabase::parse(&text).is_err());
    }

    #[test]
    fn round_trips_through_writer() {
        let database = SignatureDatabase::parse(VALID).unwrap();
        let written = database.to_sigdb();
        assert!(written.starts_with("openav-sigdb 2\n"));
        let reparsed = SignatureDatabase::parse(&written).unwrap();
        assert_eq!(reparsed.len(), database.len());
        for entry in database.entries() {
            let reparsed_entry = reparsed.lookup(&entry.sha256).unwrap();
            assert_eq!(reparsed_entry.threat_name, entry.threat_name);
            assert_eq!(reparsed_entry.severity, entry.severity);
            assert_eq!(reparsed_entry.classification, entry.classification);
        }
    }

    #[test]
    fn saves_and_loads_atomically() {
        let path = temp_path("save");
        let database = SignatureDatabase::parse(VALID).unwrap();
        database.save(&path).unwrap();
        let loaded = SignatureDatabase::load(&path).unwrap();
        assert_eq!(loaded.len(), database.len());
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn save_refuses_to_write_an_invalid_database() {
        use std::collections::HashMap;

        let path = temp_path("invalid-save");
        let database =
            SignatureDatabase::from_entries(Some("bad\nname".to_string()), None, HashMap::new());
        assert!(database.save(&path).is_err());
        assert!(!path.exists());
    }

    #[test]
    fn parser_survives_random_text() {
        // Deterministic xorshift feed: the parser must reject or accept
        // arbitrary lines without panicking.
        let mut state = 0x1234_5678_9abc_def0u64;
        for _ in 0..256 {
            let mut text = String::from("openav-sigdb 2\n");
            for _ in 0..24 {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                text.push_str(&format!(
                    "{:016x} {:08x} severity=high\n",
                    state,
                    state.rotate_left(17)
                ));
            }
            let _ = SignatureDatabase::parse(&text);
        }
    }

    fn temp_path(label: &str) -> std::path::PathBuf {
        use std::sync::atomic::{AtomicU64, Ordering};

        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let unique = COUNTER.fetch_add(1, Ordering::Relaxed);
        std::env::temp_dir().join(format!(
            "openav-sigdb-{label}-{}-{unique}.sigdb",
            std::process::id()
        ))
    }
}

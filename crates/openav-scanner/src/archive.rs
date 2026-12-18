//! Bounded archive member scanning.
//!
//! Archive expansion is a classic denial-of-service vector: a tiny file can
//! declare gigabytes of output. Every limit here is enforced while reading:
//! member count, per-member size, total uncompressed size, and compression
//! ratio. Members are streamed through the normal detector pipeline; nothing
//! is ever written to disk.

use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};

use openav_core::{Detection, Detector, FileScanInput, ScanConfig, ScanError};
use sha2::{Digest, Sha256};
use zip::ZipArchive;

use crate::progress::ProgressReporter;

const READ_BUFFER_SIZE: usize = 64 * 1024;
const MAX_ENTRY_NAME_LENGTH: usize = 200;
const RATIO_CHECK_MIN_SIZE: u64 = 1024 * 1024;

/// Counters and findings produced while expanding one archive.
pub(crate) struct ArchiveScanOutcome {
    pub entries_scanned: u64,
    pub entries_skipped: u64,
    pub bytes_scanned: u64,
    pub detections: Vec<Detection>,
    pub errors: Vec<ScanError>,
    pub cancelled: bool,
}

impl ArchiveScanOutcome {
    fn new() -> Self {
        Self {
            entries_scanned: 0,
            entries_skipped: 0,
            bytes_scanned: 0,
            detections: Vec::new(),
            errors: Vec::new(),
            cancelled: false,
        }
    }
}

/// Returns `true` when the header starts like a ZIP archive.
pub(crate) fn is_zip(header: &[u8]) -> bool {
    header.starts_with(b"PK\x03\x04")
        || header.starts_with(b"PK\x05\x06")
        || header.starts_with(b"PK\x07\x08")
}

/// Scans the members of a ZIP archive with all configured limits.
pub(crate) fn scan_zip(
    path: &Path,
    config: &ScanConfig,
    detectors: &[&dyn Detector],
    reporter: &mut dyn ProgressReporter,
) -> ArchiveScanOutcome {
    let mut outcome = ArchiveScanOutcome::new();

    let file = match File::open(path) {
        Ok(file) => file,
        Err(error) => {
            record_error(path, error.to_string(), &mut outcome, reporter);
            return outcome;
        }
    };
    let mut archive = match ZipArchive::new(file) {
        Ok(archive) => archive,
        Err(error) => {
            record_error(
                path,
                format!("invalid ZIP archive: {error}"),
                &mut outcome,
                reporter,
            );
            return outcome;
        }
    };

    let declared = archive.len();
    let limit = config.max_archive_entries;
    if declared > limit {
        outcome.entries_skipped += (declared - limit) as u64;
        reporter.on_file_skipped(path, "archive member limit reached");
    }

    let mut total_uncompressed = 0u64;
    for index in 0..declared.min(limit) {
        if reporter.is_cancelled() {
            outcome.cancelled = true;
            break;
        }

        let mut entry = match archive.by_index(index) {
            Ok(entry) => entry,
            Err(error) => {
                record_error(
                    path,
                    format!("could not read archive member: {error}"),
                    &mut outcome,
                    reporter,
                );
                continue;
            }
        };
        if entry.is_dir() {
            continue;
        }

        let Some(enclosed_name) = entry.enclosed_name() else {
            outcome.entries_skipped += 1;
            reporter.on_file_skipped(path, "archive member has an unsafe name");
            continue;
        };
        let member_path = virtual_path(path, &enclosed_name);
        let declared_size = entry.size();

        if declared_size > config.max_archive_entry_size {
            outcome.entries_skipped += 1;
            reporter.on_file_skipped(&member_path, "archive member exceeds the size limit");
            continue;
        }

        let compressed_size = entry.compressed_size();
        if declared_size >= RATIO_CHECK_MIN_SIZE
            && compressed_size > 0
            && declared_size / compressed_size > config.max_archive_compression_ratio
        {
            outcome.entries_skipped += 1;
            reporter.on_file_skipped(
                &member_path,
                "archive member exceeds the compression ratio limit",
            );
            continue;
        }

        if total_uncompressed.saturating_add(declared_size) > config.max_archive_total_size {
            let remaining = declared.min(limit) - index;
            outcome.entries_skipped += remaining as u64;
            reporter.on_file_skipped(path, "archive total size limit reached");
            break;
        }

        let mut hasher = Sha256::new();
        let mut header = Vec::with_capacity(config.header_size_limit.min(READ_BUFFER_SIZE));
        let mut buffer = vec![0u8; READ_BUFFER_SIZE];
        let mut actual_size = 0u64;
        let mut read_error = None;

        loop {
            match entry.read(&mut buffer) {
                Ok(0) => break,
                Ok(read) => {
                    actual_size += read as u64;
                    if actual_size > config.max_archive_entry_size {
                        read_error = Some("archive member grew past the size limit".to_string());
                        break;
                    }
                    hasher.update(&buffer[..read]);
                    if header.len() < config.header_size_limit {
                        let available = config.header_size_limit - header.len();
                        let take = available.min(read);
                        header.extend_from_slice(&buffer[..take]);
                    }
                }
                Err(error) => {
                    read_error = Some(format!("archive member read failed: {error}"));
                    break;
                }
            }
        }

        if let Some(message) = read_error {
            outcome.entries_skipped += 1;
            record_error(&member_path, message, &mut outcome, reporter);
            continue;
        }

        total_uncompressed = total_uncompressed.saturating_add(actual_size);

        let digest = hasher.finalize();
        let mut sha256 = [0u8; 32];
        sha256.copy_from_slice(&digest);
        let input = FileScanInput {
            path: &member_path,
            size: actual_size,
            sha256,
            header: &header,
        };

        for detector in detectors {
            for mut detection in detector.inspect(&input) {
                if detection.location.is_none() {
                    detection.location = Some(member_path.display().to_string());
                }
                reporter.on_detection(&detection);
                outcome.detections.push(detection);
            }
        }

        outcome.entries_scanned += 1;
        outcome.bytes_scanned += actual_size;
        reporter.on_file_scanned(&member_path, actual_size);
    }

    outcome
}

fn virtual_path(archive: &Path, member: &Path) -> PathBuf {
    let name = member.to_string_lossy();
    let sanitized: String = name
        .chars()
        .take(MAX_ENTRY_NAME_LENGTH)
        .map(|character| {
            if character.is_control() {
                '?'
            } else {
                character
            }
        })
        .collect();
    PathBuf::from(format!("{}!{sanitized}", archive.display()))
}

fn record_error(
    path: &Path,
    message: impl Into<String>,
    outcome: &mut ArchiveScanOutcome,
    reporter: &mut dyn ProgressReporter,
) {
    let message = message.into();
    reporter.on_error(path, &message);
    outcome
        .errors
        .push(ScanError::new(path.display().to_string(), message));
}

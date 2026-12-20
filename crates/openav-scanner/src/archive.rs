//! Bounded archive member scanning.
//!
//! Archive expansion is a classic denial-of-service vector: a tiny file can
//! declare gigabytes of output. Every limit here is enforced while reading:
//! member count, per-member size, total uncompressed size, and compression
//! ratio. Members are streamed through the normal detector pipeline; nothing
//! is ever written to disk.
//!
//! Supported containers: ZIP, TAR, GZIP, and TAR.GZ (detected by extension for
//! the gzip stream).

use std::fs::File;
use std::io::{Cursor, Read, Seek};
use std::path::{Path, PathBuf};
use std::time::Instant;

use flate2::read::GzDecoder;
use openav_core::{Detection, Detector, FileScanInput, ScanConfig, ScanError};
use sha2::{Digest, Sha256};
use tar::Archive as TarArchive;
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

    /// Folds a nested archive's outcome into this one.
    fn merge(&mut self, other: Self) {
        self.entries_scanned += other.entries_scanned;
        self.entries_skipped += other.entries_skipped;
        self.bytes_scanned += other.bytes_scanned;
        self.detections.extend(other.detections);
        self.errors.extend(other.errors);
        self.cancelled |= other.cancelled;
    }
}

/// Scans a supported archive, or returns `None` when the header is not one.
///
/// `deadline` is the per-file time budget; work stops once it passes.
pub(crate) fn scan(
    path: &Path,
    header: &[u8],
    config: &ScanConfig,
    detectors: &[&dyn Detector],
    reporter: &mut dyn ProgressReporter,
    deadline: Option<Instant>,
) -> Option<ArchiveScanOutcome> {
    // Digests of the archives currently being expanded, outermost first.
    // Nested expansion refuses a digest already on this chain.
    let mut chain: Vec<[u8; 32]> = Vec::new();
    if is_zip(header) {
        Some(scan_zip(
            path, config, detectors, reporter, deadline, &mut chain,
        ))
    } else if is_tar(header) {
        Some(scan_tar(
            path, config, detectors, reporter, deadline, &mut chain,
        ))
    } else if is_gzip(header) {
        Some(scan_gzip(
            path, config, detectors, reporter, deadline, &mut chain,
        ))
    } else {
        None
    }
}

/// Returns `true` when the per-file deadline has passed.
fn budget_expired(deadline: Option<Instant>) -> bool {
    deadline.is_some_and(|deadline| Instant::now() >= deadline)
}

/// Effective header limit: the configured header size capped by the per-file
/// memory budget.
fn header_limit(config: &ScanConfig) -> usize {
    config
        .header_size_limit
        .min(config.file_budget.max_memory_bytes.min(usize::MAX as u64) as usize)
}

/// Effective member cap for one file: the archive limit capped by the
/// per-file member budget.
fn member_cap(config: &ScanConfig) -> usize {
    config
        .max_archive_entries
        .min(config.file_budget.max_archive_members)
}

/// Returns `true` when the header starts like a ZIP archive.
fn is_zip(header: &[u8]) -> bool {
    header.starts_with(b"PK\x03\x04")
        || header.starts_with(b"PK\x05\x06")
        || header.starts_with(b"PK\x07\x08")
}

/// Returns `true` for a POSIX tar header.
fn is_tar(header: &[u8]) -> bool {
    header.len() > 262 && &header[257..262] == b"ustar"
}

/// Returns `true` for a gzip stream.
fn is_gzip(header: &[u8]) -> bool {
    header.starts_with(&[0x1f, 0x8b])
}

fn scan_zip(
    path: &Path,
    config: &ScanConfig,
    detectors: &[&dyn Detector],
    reporter: &mut dyn ProgressReporter,
    deadline: Option<Instant>,
    chain: &mut Vec<[u8; 32]>,
) -> ArchiveScanOutcome {
    let file = match File::open(path) {
        Ok(file) => file,
        Err(error) => {
            let mut outcome = ArchiveScanOutcome::new();
            record_error(path, error.to_string(), &mut outcome, reporter);
            return outcome;
        }
    };
    scan_zip_reader(file, path, config, detectors, reporter, deadline, 0, chain)
}

#[allow(clippy::too_many_arguments)]
fn scan_zip_reader<R: Read + Seek>(
    reader: R,
    path: &Path,
    config: &ScanConfig,
    detectors: &[&dyn Detector],
    reporter: &mut dyn ProgressReporter,
    deadline: Option<Instant>,
    depth: usize,
    chain: &mut Vec<[u8; 32]>,
) -> ArchiveScanOutcome {
    let mut outcome = ArchiveScanOutcome::new();
    let mut archive = match ZipArchive::new(reader) {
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
    let limit = member_cap(config);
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
        if budget_expired(deadline) {
            record_error(
                path,
                "per-file time budget exceeded",
                &mut outcome,
                reporter,
            );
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

        if let Some(scanned) = scan_member(
            &mut entry,
            &member_path,
            config.max_archive_entry_size,
            header_limit(config),
            config,
            depth,
            chain,
            detectors,
            &mut outcome,
            reporter,
            deadline,
        ) {
            total_uncompressed = total_uncompressed.saturating_add(scanned);
        }
    }

    outcome
}

fn scan_tar(
    path: &Path,
    config: &ScanConfig,
    detectors: &[&dyn Detector],
    reporter: &mut dyn ProgressReporter,
    deadline: Option<Instant>,
    chain: &mut Vec<[u8; 32]>,
) -> ArchiveScanOutcome {
    let mut outcome = ArchiveScanOutcome::new();
    let file = match File::open(path) {
        Ok(file) => file,
        Err(error) => {
            record_error(path, error.to_string(), &mut outcome, reporter);
            return outcome;
        }
    };
    scan_tar_reader(
        file,
        path,
        config,
        config.max_archive_total_size,
        detectors,
        &mut outcome,
        reporter,
        deadline,
        0,
        chain,
    );
    outcome
}

fn scan_gzip(
    path: &Path,
    config: &ScanConfig,
    detectors: &[&dyn Detector],
    reporter: &mut dyn ProgressReporter,
    deadline: Option<Instant>,
    chain: &mut Vec<[u8; 32]>,
) -> ArchiveScanOutcome {
    let file = match File::open(path) {
        Ok(file) => file,
        Err(error) => {
            let mut outcome = ArchiveScanOutcome::new();
            record_error(path, error.to_string(), &mut outcome, reporter);
            return outcome;
        }
    };
    let compressed_size = file.metadata().map(|metadata| metadata.len()).unwrap_or(0);
    scan_gzip_reader(
        file,
        compressed_size,
        path,
        config,
        detectors,
        reporter,
        deadline,
        0,
        chain,
    )
}

#[allow(clippy::too_many_arguments)]
fn scan_gzip_reader<R: Read>(
    reader: R,
    compressed_size: u64,
    path: &Path,
    config: &ScanConfig,
    detectors: &[&dyn Detector],
    reporter: &mut dyn ProgressReporter,
    deadline: Option<Instant>,
    depth: usize,
    chain: &mut Vec<[u8; 32]>,
) -> ArchiveScanOutcome {
    let mut outcome = ArchiveScanOutcome::new();
    let ratio_limit = config
        .max_archive_compression_ratio
        .saturating_mul(compressed_size.max(1));

    if looks_like_tar_gz(path) {
        let total_limit = config.max_archive_total_size.min(ratio_limit);
        scan_tar_reader(
            GzDecoder::new(reader),
            path,
            config,
            total_limit,
            detectors,
            &mut outcome,
            reporter,
            deadline,
            depth,
            chain,
        );
    } else {
        let member_path = virtual_path(path, Path::new("decompressed"));
        let max_bytes = config.max_archive_entry_size.min(ratio_limit);
        let mut decoder = GzDecoder::new(reader);
        scan_member(
            &mut decoder,
            &member_path,
            max_bytes,
            header_limit(config),
            config,
            depth,
            chain,
            detectors,
            &mut outcome,
            reporter,
            deadline,
        );
    }

    outcome
}

// Every parameter is distinct streaming state; bundling them would obscure
// the data flow of the parser.
#[allow(clippy::too_many_arguments)]
fn scan_tar_reader<R: Read>(
    reader: R,
    archive_path: &Path,
    config: &ScanConfig,
    total_limit: u64,
    detectors: &[&dyn Detector],
    outcome: &mut ArchiveScanOutcome,
    reporter: &mut dyn ProgressReporter,
    deadline: Option<Instant>,
    depth: usize,
    chain: &mut Vec<[u8; 32]>,
) {
    let mut archive = TarArchive::new(reader);
    let entries = match archive.entries() {
        Ok(entries) => entries,
        Err(error) => {
            record_error(
                archive_path,
                format!("invalid TAR stream: {error}"),
                outcome,
                reporter,
            );
            return;
        }
    };

    let mut total_uncompressed = 0u64;
    for (index, entry) in entries.enumerate() {
        if reporter.is_cancelled() {
            outcome.cancelled = true;
            break;
        }
        if budget_expired(deadline) {
            record_error(
                archive_path,
                "per-file time budget exceeded",
                outcome,
                reporter,
            );
            break;
        }
        if index >= member_cap(config) {
            outcome.entries_skipped += 1;
            reporter.on_file_skipped(archive_path, "archive member limit reached");
            break;
        }

        let mut entry = match entry {
            Ok(entry) => entry,
            Err(error) => {
                record_error(
                    archive_path,
                    format!("could not read TAR member: {error}"),
                    outcome,
                    reporter,
                );
                continue;
            }
        };
        if !entry.header().entry_type().is_file() {
            continue;
        }

        let member_path = entry
            .path()
            .map(|member| virtual_path(archive_path, &member))
            .unwrap_or_else(|_| virtual_path(archive_path, Path::new("unnamed")));
        let declared_size = entry.header().size().unwrap_or(0);

        if declared_size > config.max_archive_entry_size {
            outcome.entries_skipped += 1;
            reporter.on_file_skipped(&member_path, "archive member exceeds the size limit");
            continue;
        }
        let remaining = total_limit.saturating_sub(total_uncompressed);
        if declared_size > remaining {
            outcome.entries_skipped += 1;
            reporter.on_file_skipped(archive_path, "archive total size limit reached");
            break;
        }

        if let Some(scanned) = scan_member(
            &mut entry,
            &member_path,
            remaining,
            header_limit(config),
            config,
            depth,
            chain,
            detectors,
            outcome,
            reporter,
            deadline,
        ) {
            total_uncompressed = total_uncompressed.saturating_add(scanned);
        }
    }
}

/// Streams one member through hashing and the detector pipeline.
///
/// Returns the number of bytes scanned, or `None` when the member was skipped
/// or failed.
#[allow(clippy::too_many_arguments)]
fn scan_member<R: Read>(
    reader: &mut R,
    member_path: &Path,
    max_bytes: u64,
    header_limit: usize,
    config: &ScanConfig,
    depth: usize,
    chain: &mut Vec<[u8; 32]>,
    detectors: &[&dyn Detector],
    outcome: &mut ArchiveScanOutcome,
    reporter: &mut dyn ProgressReporter,
    deadline: Option<Instant>,
) -> Option<u64> {
    let mut hasher = Sha256::new();
    let mut header = Vec::with_capacity(header_limit.min(READ_BUFFER_SIZE));
    let mut buffer = vec![0u8; READ_BUFFER_SIZE];
    let mut total = 0u64;

    // Keep the member bytes only when nested expansion is allowed and the
    // member fits the per-file memory budget. Anything larger is dropped.
    let collect_cap = if depth < config.max_archive_depth {
        Some(config.file_budget.max_memory_bytes.min(max_bytes))
    } else {
        None
    };
    let mut collected: Option<Vec<u8>> = collect_cap.map(|_| Vec::new());

    loop {
        match reader.read(&mut buffer) {
            Ok(0) => break,
            Ok(read) => {
                total += read as u64;
                if total > max_bytes {
                    outcome.entries_skipped += 1;
                    record_error(
                        member_path,
                        "archive member exceeds the expansion limit",
                        outcome,
                        reporter,
                    );
                    return None;
                }
                hasher.update(&buffer[..read]);
                if header.len() < header_limit {
                    let available = header_limit - header.len();
                    let take = available.min(read);
                    header.extend_from_slice(&buffer[..take]);
                }
                if let Some(data) = collected.as_mut() {
                    let cap = collect_cap.unwrap_or(0);
                    if data.len() as u64 + read as u64 > cap {
                        collected = None;
                    } else {
                        data.extend_from_slice(&buffer[..read]);
                    }
                }
            }
            Err(error) => {
                outcome.entries_skipped += 1;
                record_error(
                    member_path,
                    format!("archive member read failed: {error}"),
                    outcome,
                    reporter,
                );
                return None;
            }
        }
    }

    let digest = hasher.finalize();
    let mut sha256 = [0u8; 32];
    sha256.copy_from_slice(&digest);
    let input = FileScanInput {
        path: member_path,
        size: total,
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
    outcome.bytes_scanned += total;
    reporter.on_file_scanned(member_path, total);

    if let Some(data) = collected {
        expand_nested(
            data,
            member_path,
            config,
            depth,
            chain,
            detectors,
            outcome,
            reporter,
            deadline,
        );
    }

    Some(total)
}

/// Expands a nested archive member in memory, within the depth limit and
/// refusing any archive already on the current expansion chain (cycle
/// protection).
#[allow(clippy::too_many_arguments)]
fn expand_nested(
    data: Vec<u8>,
    member_path: &Path,
    config: &ScanConfig,
    depth: usize,
    chain: &mut Vec<[u8; 32]>,
    detectors: &[&dyn Detector],
    outcome: &mut ArchiveScanOutcome,
    reporter: &mut dyn ProgressReporter,
    deadline: Option<Instant>,
) {
    if budget_expired(deadline) {
        record_error(
            member_path,
            "per-file time budget exceeded",
            outcome,
            reporter,
        );
        return;
    }

    let kind = if is_zip(&data) {
        "zip"
    } else if is_tar(&data) {
        "tar"
    } else if is_gzip(&data) {
        "gzip"
    } else {
        return;
    };

    let digest: [u8; 32] = Sha256::digest(&data).into();
    if chain.contains(&digest) {
        outcome.entries_skipped += 1;
        reporter.on_file_skipped(member_path, "nested archive cycle detected");
        return;
    }

    chain.push(digest);
    let inner = match kind {
        "zip" => scan_zip_reader(
            Cursor::new(data),
            member_path,
            config,
            detectors,
            reporter,
            deadline,
            depth + 1,
            chain,
        ),
        "tar" => {
            let mut inner = ArchiveScanOutcome::new();
            scan_tar_reader(
                Cursor::new(data),
                member_path,
                config,
                config.max_archive_total_size,
                detectors,
                &mut inner,
                reporter,
                deadline,
                depth + 1,
                chain,
            );
            inner
        }
        _ => {
            let compressed_size = data.len() as u64;
            scan_gzip_reader(
                Cursor::new(data),
                compressed_size,
                member_path,
                config,
                detectors,
                reporter,
                deadline,
                depth + 1,
                chain,
            )
        }
    };
    chain.pop();
    outcome.merge(inner);
}

fn looks_like_tar_gz(path: &Path) -> bool {
    let name = path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or_default()
        .to_ascii_lowercase();
    name.ends_with(".tar.gz") || name.ends_with(".tgz")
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

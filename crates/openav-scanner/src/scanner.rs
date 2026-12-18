//! Scan coordination: traversal, hashing, exclusions, and reporting.

use std::collections::HashSet;
use std::fs::{self, File};
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::time::Instant;

use openav_core::{
    Detector, FileScanInput, OpenAvError, Result, ScanConfig, ScanError, ScanReport,
};
use sha2::{Digest, Sha256};

use crate::archive;
use crate::exclusion::ExclusionSet;
use crate::progress::ProgressReporter;

/// Size of the buffer used to stream file contents while hashing.
pub const READ_BUFFER_SIZE: usize = 64 * 1024;

/// Coordinates scanning of files and directories.
///
/// A scanner borrows its detectors; detection crates stay independent of the
/// traversal logic.
pub struct Scanner<'a> {
    config: ScanConfig,
    exclusions: ExclusionSet,
    detectors: Vec<&'a dyn Detector>,
}

impl<'a> Scanner<'a> {
    /// Creates a scanner with the given configuration.
    ///
    /// # Errors
    ///
    /// Returns an error when the configuration or an exclusion pattern is
    /// invalid.
    pub fn new(config: ScanConfig) -> Result<Self> {
        config.validate()?;
        let exclusions = ExclusionSet::new(&config.exclusions)?;
        Ok(Self {
            config,
            exclusions,
            detectors: Vec::new(),
        })
    }

    /// Registers a detector. Detectors run in registration order.
    pub fn add_detector(&mut self, detector: &'a dyn Detector) {
        self.detectors.push(detector);
    }

    /// Returns the active configuration.
    #[must_use]
    pub fn config(&self) -> &ScanConfig {
        &self.config
    }

    /// Scans a single regular file.
    ///
    /// # Errors
    ///
    /// Returns an error when the path cannot be read or is not a regular file.
    pub fn scan_file(
        &self,
        path: &Path,
        reporter: &mut dyn ProgressReporter,
    ) -> Result<ScanReport> {
        let metadata = fs::metadata(path).map_err(|source| path_error(path, source))?;
        if !metadata.is_file() {
            return Err(OpenAvError::scan(format!(
                "{} is not a regular file",
                path.display()
            )));
        }

        let started = Instant::now();
        let mut report = ScanReport::new(path);
        reporter.on_scan_start(path);
        if reporter.is_cancelled() {
            report.cancelled = true;
        } else {
            self.scan_one_file(path, &metadata, &mut report, reporter);
        }
        report.duration_ms = elapsed_ms(started);
        reporter.on_scan_complete(&report);
        Ok(report)
    }

    /// Scans a directory, descending according to the configured recursion
    /// and symbolic-link settings.
    ///
    /// # Errors
    ///
    /// Returns an error when the root path is missing or is not a directory.
    pub fn scan_directory(
        &self,
        path: &Path,
        reporter: &mut dyn ProgressReporter,
    ) -> Result<ScanReport> {
        let metadata = fs::metadata(path).map_err(|source| path_error(path, source))?;
        if !metadata.is_dir() {
            return Err(OpenAvError::scan(format!(
                "{} is not a directory",
                path.display()
            )));
        }

        let started = Instant::now();
        let mut report = ScanReport::new(path);
        reporter.on_scan_start(path);
        let mut visited = HashSet::new();
        self.walk_directory(path, 0, &mut visited, &mut report, reporter);
        report.duration_ms = elapsed_ms(started);
        reporter.on_scan_complete(&report);
        Ok(report)
    }

    /// Scans `path`, dispatching on whether it is a file or directory.
    ///
    /// # Errors
    ///
    /// Returns an error when the path cannot be read.
    pub fn scan_path(
        &self,
        path: &Path,
        reporter: &mut dyn ProgressReporter,
    ) -> Result<ScanReport> {
        let metadata = fs::metadata(path).map_err(|source| path_error(path, source))?;
        if metadata.is_dir() {
            self.scan_directory(path, reporter)
        } else {
            self.scan_file(path, reporter)
        }
    }

    fn walk_directory(
        &self,
        dir: &Path,
        depth: usize,
        visited: &mut HashSet<PathBuf>,
        report: &mut ScanReport,
        reporter: &mut dyn ProgressReporter,
    ) {
        if reporter.is_cancelled() {
            report.cancelled = true;
            return;
        }
        if depth > self.config.max_depth {
            report.files_skipped += 1;
            reporter.on_file_skipped(dir, "maximum directory depth reached");
            return;
        }

        // Canonical paths make symbolic-link cycles harmless: a directory is
        // descended at most once even when links point back up the tree.
        match fs::canonicalize(dir) {
            Ok(canonical) => {
                if !visited.insert(canonical) {
                    report.files_skipped += 1;
                    reporter.on_file_skipped(dir, "already visited (symbolic link cycle)");
                    return;
                }
            }
            Err(error) => {
                self.record_error(dir, &error.to_string(), report, reporter);
                return;
            }
        }

        let entries = match fs::read_dir(dir) {
            Ok(entries) => entries,
            Err(error) => {
                self.record_error(dir, &error.to_string(), report, reporter);
                return;
            }
        };

        for entry in entries {
            if reporter.is_cancelled() {
                report.cancelled = true;
                return;
            }
            let entry = match entry {
                Ok(entry) => entry,
                Err(error) => {
                    self.record_error(dir, &error.to_string(), report, reporter);
                    continue;
                }
            };
            let path = entry.path();

            if self.exclusions.is_excluded(&path) {
                report.files_skipped += 1;
                reporter.on_file_skipped(&path, "excluded by pattern");
                continue;
            }

            let file_type = match entry.file_type() {
                Ok(file_type) => file_type,
                Err(error) => {
                    self.record_error(&path, &error.to_string(), report, reporter);
                    continue;
                }
            };

            if file_type.is_symlink() {
                if !self.config.follow_symlinks {
                    report.files_skipped += 1;
                    reporter.on_file_skipped(&path, "symbolic link (following disabled)");
                    continue;
                }
                match fs::metadata(&path) {
                    Ok(target) if target.is_dir() => {
                        if self.config.recursive {
                            self.walk_directory(&path, depth + 1, visited, report, reporter);
                        } else {
                            report.files_skipped += 1;
                            reporter.on_file_skipped(
                                &path,
                                "directory not descended (recursive scan disabled)",
                            );
                        }
                    }
                    Ok(target) if target.is_file() => {
                        if self.claim_file(&path, visited, report, reporter) {
                            self.scan_one_file(&path, &target, report, reporter);
                        }
                    }
                    Ok(_) => {
                        report.files_skipped += 1;
                        reporter.on_file_skipped(&path, "not a regular file");
                    }
                    Err(error) => {
                        self.record_error(&path, &error.to_string(), report, reporter);
                    }
                }
            } else if file_type.is_dir() {
                if self.config.recursive {
                    self.walk_directory(&path, depth + 1, visited, report, reporter);
                } else {
                    report.files_skipped += 1;
                    reporter.on_file_skipped(
                        &path,
                        "directory not descended (recursive scan disabled)",
                    );
                }
            } else if file_type.is_file() {
                match entry.metadata() {
                    Ok(metadata) => {
                        if self.claim_file(&path, visited, report, reporter) {
                            self.scan_one_file(&path, &metadata, report, reporter);
                        }
                    }
                    Err(error) => {
                        self.record_error(&path, &error.to_string(), report, reporter);
                    }
                }
            } else {
                report.files_skipped += 1;
                reporter.on_file_skipped(&path, "not a regular file");
            }
        }
    }

    /// Tracks canonical file paths while following links so the same target
    /// is not scanned repeatedly. Without link following the check is a
    /// no-op and costs nothing.
    fn claim_file(
        &self,
        path: &Path,
        visited: &mut HashSet<PathBuf>,
        report: &mut ScanReport,
        reporter: &mut dyn ProgressReporter,
    ) -> bool {
        if !self.config.follow_symlinks {
            return true;
        }
        match fs::canonicalize(path) {
            Ok(canonical) => {
                if visited.insert(canonical) {
                    true
                } else {
                    report.files_skipped += 1;
                    reporter.on_file_skipped(path, "already visited (duplicate link target)");
                    false
                }
            }
            Err(error) => {
                self.record_error(path, &error.to_string(), report, reporter);
                false
            }
        }
    }

    fn scan_one_file(
        &self,
        path: &Path,
        metadata: &fs::Metadata,
        report: &mut ScanReport,
        reporter: &mut dyn ProgressReporter,
    ) {
        let size = metadata.len();
        if let Some(limit) = self.config.max_file_size
            && size > limit
        {
            report.files_skipped += 1;
            reporter.on_file_skipped(path, "larger than configured maximum file size");
            return;
        }

        match hash_file(path, self.config.header_size_limit, &*reporter) {
            Ok((bytes_read, sha256, header)) => {
                report.files_scanned += 1;
                report.bytes_scanned += bytes_read;

                let input = FileScanInput {
                    path,
                    size,
                    sha256,
                    header: &header,
                };

                for detector in &self.detectors {
                    for mut detection in detector.inspect(&input) {
                        if detection.location.is_none() {
                            detection.location = Some(path.display().to_string());
                        }
                        reporter.on_detection(&detection);
                        report.detections.push(detection);
                    }
                }

                if self.config.scan_archives
                    && let Some(outcome) =
                        archive::scan(path, &header, &self.config, &self.detectors, reporter)
                {
                    report.archive_entries_scanned += outcome.entries_scanned;
                    report.archive_entries_skipped += outcome.entries_skipped;
                    report.bytes_scanned += outcome.bytes_scanned;
                    report.detections.extend(outcome.detections);
                    report.errors.extend(outcome.errors);
                    report.cancelled |= outcome.cancelled;
                }

                reporter.on_file_scanned(path, size);
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {
                report.cancelled = true;
            }
            Err(error) => {
                self.record_error(path, &error.to_string(), report, reporter);
            }
        }
    }

    fn record_error(
        &self,
        path: &Path,
        message: &str,
        report: &mut ScanReport,
        reporter: &mut dyn ProgressReporter,
    ) {
        report
            .errors
            .push(ScanError::new(path.display().to_string(), message));
        reporter.on_error(path, message);
    }
}

/// Streams a file once, producing its SHA-256 digest and a bounded header
/// prefix without loading the whole file into memory.
///
/// Cancellation is checked between chunks, so even a single huge file stops
/// promptly when the reporter requests it.
fn hash_file(
    path: &Path,
    header_limit: usize,
    reporter: &dyn ProgressReporter,
) -> io::Result<(u64, [u8; 32], Vec<u8>)> {
    let mut file = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut header = Vec::with_capacity(header_limit.min(READ_BUFFER_SIZE));
    let mut buffer = vec![0u8; READ_BUFFER_SIZE];
    let mut total = 0u64;

    loop {
        if reporter.is_cancelled() {
            return Err(io::Error::new(io::ErrorKind::Interrupted, "scan cancelled"));
        }
        let read = file.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
        total += read as u64;
        if header.len() < header_limit {
            let remaining = header_limit - header.len();
            let take = remaining.min(read);
            header.extend_from_slice(&buffer[..take]);
        }
    }

    let digest = hasher.finalize();
    let mut sha256 = [0u8; 32];
    sha256.copy_from_slice(&digest);
    Ok((total, sha256, header))
}

fn elapsed_ms(started: Instant) -> u64 {
    u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX)
}

fn path_error(path: &Path, source: io::Error) -> OpenAvError {
    OpenAvError::Io(io::Error::new(
        source.kind(),
        format!("{}: {source}", path.display()),
    ))
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::{Path, PathBuf};
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicU64, Ordering};

    use openav_core::{
        Confidence, Detection, Detector, DetectorKind, FileScanInput, ScanConfig, Severity,
        ThreatClassification,
    };

    use super::Scanner;
    use crate::NoopReporter;

    struct TempDir {
        path: PathBuf,
    }

    impl TempDir {
        fn new(label: &str) -> Self {
            static COUNTER: AtomicU64 = AtomicU64::new(0);
            let unique = COUNTER.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "openav-scanner-{label}-{}-{unique}",
                std::process::id()
            ));
            fs::create_dir_all(&path).unwrap();
            Self { path }
        }

        fn path(&self) -> &Path {
            &self.path
        }

        fn write(&self, relative: &str, contents: &[u8]) -> PathBuf {
            let path = self.path.join(relative);
            if let Some(parent) = path.parent() {
                fs::create_dir_all(parent).unwrap();
            }
            fs::write(&path, contents).unwrap();
            path
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    #[derive(Default)]
    struct MarkerDetector {
        observed: Mutex<Vec<(usize, [u8; 32])>>,
    }

    impl MarkerDetector {
        fn observed(&self) -> Vec<(usize, [u8; 32])> {
            self.observed.lock().unwrap().clone()
        }
    }

    impl Detector for MarkerDetector {
        fn name(&self) -> &str {
            "marker"
        }

        fn inspect(&self, input: &FileScanInput<'_>) -> Vec<Detection> {
            self.observed
                .lock()
                .unwrap()
                .push((input.header.len(), input.sha256));
            if input.header.starts_with(b"MALWARE") {
                vec![Detection::new(
                    "Test.Marker",
                    ThreatClassification::Malware,
                    Severity::High,
                    Confidence::CERTAIN,
                    DetectorKind::Signature,
                    "test marker matched",
                )]
            } else {
                Vec::new()
            }
        }
    }

    fn scan_dir(dir: &TempDir, config: ScanConfig) -> openav_core::ScanReport {
        let detector = MarkerDetector::default();
        let mut scanner = Scanner::new(config).unwrap();
        scanner.add_detector(&detector);
        scanner
            .scan_directory(dir.path(), &mut NoopReporter)
            .unwrap()
    }

    #[test]
    fn scans_files_recursively() {
        let dir = TempDir::new("recursive");
        dir.write("clean.txt", b"hello");
        dir.write("sub/malware.bin", b"MALWARE payload");
        dir.write("sub/deep/note.tmp", b"tmp");

        let report = scan_dir(&dir, ScanConfig::default());
        assert_eq!(report.files_scanned, 3);
        assert_eq!(report.detections.len(), 1);
        assert!(report.errors.is_empty());
        assert_eq!(report.detections[0].threat_name, "Test.Marker");
        assert!(report.detections[0].location.is_some());
        assert_eq!(report.bytes_scanned, 5 + 15 + 3);
    }

    #[test]
    fn non_recursive_scan_only_reads_top_level_files() {
        let dir = TempDir::new("non-recursive");
        dir.write("top.txt", b"hello");
        dir.write("sub/malware.bin", b"MALWARE payload");

        let config = ScanConfig {
            recursive: false,
            ..ScanConfig::default()
        };
        let report = scan_dir(&dir, config);
        assert_eq!(report.files_scanned, 1);
        assert!(report.detections.is_empty());
        assert_eq!(report.files_skipped, 1);
    }

    #[test]
    fn honors_exclusion_patterns() {
        let dir = TempDir::new("exclusions");
        dir.write("keep.txt", b"hello");
        dir.write("drop.tmp", b"MALWARE in temp");
        dir.write("sub/also.tmp", b"MALWARE in nested temp");

        let config = ScanConfig {
            exclusions: vec!["*.tmp".to_string()],
            ..ScanConfig::default()
        };
        let report = scan_dir(&dir, config);
        assert_eq!(report.files_scanned, 1);
        assert!(report.detections.is_empty());
        assert_eq!(report.files_skipped, 2);
    }

    #[test]
    fn skips_files_above_size_limit() {
        let dir = TempDir::new("max-size");
        dir.write("small.txt", b"abc");
        dir.write("large.bin", &[0u8; 1024]);

        let config = ScanConfig {
            max_file_size: Some(100),
            ..ScanConfig::default()
        };
        let report = scan_dir(&dir, config);
        assert_eq!(report.files_scanned, 1);
        assert_eq!(report.files_skipped, 1);
    }

    #[test]
    fn header_is_bounded_but_hash_covers_full_file() {
        let dir = TempDir::new("header-limit");
        let path = dir.write("data.bin", b"abcdefghij");

        let detector = MarkerDetector::default();
        let mut scanner = Scanner::new(ScanConfig {
            header_size_limit: 4,
            ..ScanConfig::default()
        })
        .unwrap();
        scanner.add_detector(&detector);
        scanner.scan_file(&path, &mut NoopReporter).unwrap();

        let observed = detector.observed();
        assert_eq!(observed.len(), 1);
        assert_eq!(observed[0].0, 4);
        assert_eq!(
            openav_core::hex::encode(&observed[0].1),
            "72399361da6a7754fec986dca5b7cbaf1c810a28ded4abaf56b2106d06cb78b0"
        );
    }

    #[test]
    fn hashes_known_vector() {
        let dir = TempDir::new("hash-vector");
        let path = dir.write("abc.txt", b"abc");
        let detector = MarkerDetector::default();
        let mut scanner = Scanner::new(ScanConfig::default()).unwrap();
        scanner.add_detector(&detector);
        scanner.scan_file(&path, &mut NoopReporter).unwrap();
        let observed = detector.observed();
        assert_eq!(
            openav_core::hex::encode(&observed[0].1),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn clean_files_produce_no_detections() {
        let dir = TempDir::new("clean");
        dir.write("a.txt", b"ordinary text");
        dir.write("b.bin", b"\x00\x01\x02\x03");
        let report = scan_dir(&dir, ScanConfig::default());
        assert!(report.is_clean());
        assert_eq!(report.files_scanned, 2);
    }

    #[test]
    fn missing_root_is_an_error() {
        let scanner = Scanner::new(ScanConfig::default()).unwrap();
        let missing = std::env::temp_dir().join("openav-definitely-missing-path");
        let error = scanner
            .scan_directory(&missing, &mut NoopReporter)
            .unwrap_err();
        assert!(error.to_string().contains("I/O error"));
    }

    #[test]
    fn file_command_rejects_directories() {
        let dir = TempDir::new("file-command");
        let scanner = Scanner::new(ScanConfig::default()).unwrap();
        let error = scanner
            .scan_file(dir.path(), &mut NoopReporter)
            .unwrap_err();
        assert!(error.to_string().contains("not a regular file"));
    }

    #[cfg(unix)]
    #[test]
    fn symlink_cycles_terminate() {
        use std::os::unix::fs::symlink;

        let dir = TempDir::new("symlink-cycle");
        dir.write("data.txt", b"hello");
        symlink(dir.path(), dir.path().join("loop")).unwrap();

        let config = ScanConfig {
            follow_symlinks: true,
            ..ScanConfig::default()
        };
        let report = scan_dir(&dir, config);
        assert_eq!(report.files_scanned, 1);
        assert!(report.files_skipped >= 1);
    }

    #[cfg(unix)]
    #[test]
    fn symlinks_are_not_followed_by_default() {
        use std::os::unix::fs::symlink;

        let dir = TempDir::new("symlink-default");
        dir.write("data.txt", b"hello");
        symlink(dir.path().join("data.txt"), dir.path().join("link.txt")).unwrap();

        let report = scan_dir(&dir, ScanConfig::default());
        assert_eq!(report.files_scanned, 1);
        assert_eq!(report.files_skipped, 1);
    }

    struct CancelAfter {
        checks: std::cell::Cell<usize>,
    }

    impl crate::ProgressReporter for CancelAfter {
        fn is_cancelled(&self) -> bool {
            let remaining = self.checks.get();
            if remaining == 0 {
                true
            } else {
                self.checks.set(remaining - 1);
                false
            }
        }
    }

    #[test]
    fn cancels_mid_file_without_counting_it() {
        let dir = TempDir::new("cancel");
        let path = dir.write("large.bin", &vec![0u8; 256 * 1024]);
        let detector = MarkerDetector::default();
        let mut scanner = Scanner::new(ScanConfig::default()).unwrap();
        scanner.add_detector(&detector);

        let mut reporter = CancelAfter {
            checks: std::cell::Cell::new(3),
        };
        let report = scanner.scan_file(&path, &mut reporter).unwrap();
        assert!(report.cancelled);
        assert_eq!(report.files_scanned, 0);
        assert!(report.errors.is_empty());
    }

    fn write_zip(path: &Path, entries: &[(&str, &[u8])]) {
        use std::io::Write as _;

        let file = fs::File::create(path).unwrap();
        let mut writer = zip::ZipWriter::new(file);
        let options = zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Deflated);
        for (name, contents) in entries {
            writer.start_file(*name, options).unwrap();
            writer.write_all(contents).unwrap();
        }
        writer.finish().unwrap();
    }

    fn write_tar(path: &Path, entries: &[(&str, &[u8])]) {
        let file = fs::File::create(path).unwrap();
        let mut builder = tar::Builder::new(file);
        for (name, contents) in entries {
            let mut header = tar::Header::new_gnu();
            header.set_size(contents.len() as u64);
            header.set_mode(0o644);
            header.set_cksum();
            builder.append_data(&mut header, *name, *contents).unwrap();
        }
        builder.finish().unwrap();
    }

    fn write_gzip(path: &Path, contents: &[u8]) {
        use std::io::Write as _;

        let file = fs::File::create(path).unwrap();
        let mut encoder = flate2::write::GzEncoder::new(file, flate2::Compression::default());
        encoder.write_all(contents).unwrap();
        encoder.finish().unwrap();
    }

    #[test]
    fn scans_tar_members() {
        let dir = TempDir::new("tar");
        let archive = dir.path().join("sample.tar");
        write_tar(
            &archive,
            &[("clean.txt", b"hello"), ("malware.bin", b"MALWARE in tar")],
        );

        let detector = MarkerDetector::default();
        let mut scanner = Scanner::new(ScanConfig::default()).unwrap();
        scanner.add_detector(&detector);
        let report = scanner.scan_file(&archive, &mut NoopReporter).unwrap();

        assert_eq!(report.archive_entries_scanned, 2);
        assert_eq!(report.detections.len(), 1);
        assert!(
            report.detections[0]
                .location
                .as_deref()
                .unwrap()
                .contains("malware.bin")
        );
    }

    #[test]
    fn scans_gzip_stream() {
        let dir = TempDir::new("gzip");
        let archive = dir.path().join("sample.gz");
        write_gzip(&archive, b"MALWARE compressed");

        let detector = MarkerDetector::default();
        let mut scanner = Scanner::new(ScanConfig::default()).unwrap();
        scanner.add_detector(&detector);
        let report = scanner.scan_file(&archive, &mut NoopReporter).unwrap();

        assert_eq!(report.archive_entries_scanned, 1);
        assert_eq!(report.detections.len(), 1);
    }

    #[test]
    fn scans_tar_gz_by_extension() {
        let dir = TempDir::new("tar-gz");
        let inner = dir.path().join("inner.tar");
        write_tar(&inner, &[("malware.bin", b"MALWARE in tar.gz")]);
        let archive = dir.path().join("sample.tar.gz");
        write_gzip(&archive, &fs::read(&inner).unwrap());

        let detector = MarkerDetector::default();
        let mut scanner = Scanner::new(ScanConfig::default()).unwrap();
        scanner.add_detector(&detector);
        let report = scanner.scan_file(&archive, &mut NoopReporter).unwrap();

        assert_eq!(report.archive_entries_scanned, 1);
        assert_eq!(report.detections.len(), 1);
    }

    #[test]
    fn tar_member_size_limit_is_enforced() {
        let dir = TempDir::new("tar-size");
        let archive = dir.path().join("sample.tar");
        write_tar(&archive, &[("big.bin", b"MALWARE")]);

        let scanner = Scanner::new(ScanConfig {
            max_archive_entry_size: 4,
            ..ScanConfig::default()
        })
        .unwrap();
        let report = scanner.scan_file(&archive, &mut NoopReporter).unwrap();

        assert_eq!(report.archive_entries_scanned, 0);
        assert_eq!(report.archive_entries_skipped, 1);
    }

    #[test]
    fn corrupt_gzip_is_reported_without_aborting_scan() {
        let dir = TempDir::new("gzip-corrupt");
        let archive = dir.path().join("broken.gz");
        fs::write(&archive, b"\x1f\x8b definitely not gzip").unwrap();

        let scanner = Scanner::new(ScanConfig::default()).unwrap();
        let report = scanner.scan_file(&archive, &mut NoopReporter).unwrap();

        assert_eq!(report.files_scanned, 1);
        assert!(!report.errors.is_empty());
    }

    #[test]
    fn scans_archive_members() {
        let dir = TempDir::new("archive");
        let archive = dir.path().join("sample.zip");
        write_zip(
            &archive,
            &[("clean.txt", b"hello"), ("malware.bin", b"MALWARE inside")],
        );

        let detector = MarkerDetector::default();
        let mut scanner = Scanner::new(ScanConfig::default()).unwrap();
        scanner.add_detector(&detector);
        let report = scanner.scan_file(&archive, &mut NoopReporter).unwrap();

        assert_eq!(report.files_scanned, 1);
        assert_eq!(report.archive_entries_scanned, 2);
        assert_eq!(report.archive_entries_skipped, 0);
        assert_eq!(report.detections.len(), 1);
        assert!(
            report.detections[0]
                .location
                .as_deref()
                .unwrap()
                .contains("malware.bin")
        );
    }

    #[test]
    fn archive_entry_size_limit_is_enforced() {
        let dir = TempDir::new("archive-size");
        let archive = dir.path().join("sample.zip");
        write_zip(&archive, &[("big.bin", b"MALWARE inside")]);

        let detector = MarkerDetector::default();
        let mut scanner = Scanner::new(ScanConfig {
            max_archive_entry_size: 4,
            ..ScanConfig::default()
        })
        .unwrap();
        scanner.add_detector(&detector);
        let report = scanner.scan_file(&archive, &mut NoopReporter).unwrap();

        assert_eq!(report.archive_entries_scanned, 0);
        assert_eq!(report.archive_entries_skipped, 1);
        assert!(report.detections.is_empty());
    }

    #[test]
    fn archive_total_size_limit_stops_expansion() {
        let dir = TempDir::new("archive-total");
        let archive = dir.path().join("sample.zip");
        write_zip(
            &archive,
            &[("a.bin", b"aaaa"), ("b.bin", b"bbbb"), ("c.bin", b"cccc")],
        );

        let scanner = Scanner::new(ScanConfig {
            max_archive_total_size: 5,
            ..ScanConfig::default()
        })
        .unwrap();
        let report = scanner.scan_file(&archive, &mut NoopReporter).unwrap();

        assert_eq!(report.archive_entries_scanned, 1);
        assert_eq!(report.archive_entries_skipped, 2);
    }

    #[test]
    fn archive_compression_ratio_limit_is_enforced() {
        let dir = TempDir::new("archive-ratio");
        let archive = dir.path().join("sample.zip");
        let zeros = vec![0u8; 2 * 1024 * 1024];
        write_zip(&archive, &[("zeros.bin", &zeros)]);

        let scanner = Scanner::new(ScanConfig {
            max_archive_compression_ratio: 2,
            ..ScanConfig::default()
        })
        .unwrap();
        let report = scanner.scan_file(&archive, &mut NoopReporter).unwrap();

        assert_eq!(report.archive_entries_scanned, 0);
        assert_eq!(report.archive_entries_skipped, 1);
    }

    #[test]
    fn archive_scanning_can_be_disabled() {
        let dir = TempDir::new("archive-off");
        let archive = dir.path().join("sample.zip");
        write_zip(&archive, &[("malware.bin", b"MALWARE")]);

        let detector = MarkerDetector::default();
        let mut scanner = Scanner::new(ScanConfig {
            scan_archives: false,
            ..ScanConfig::default()
        })
        .unwrap();
        scanner.add_detector(&detector);
        let report = scanner.scan_file(&archive, &mut NoopReporter).unwrap();

        assert_eq!(report.archive_entries_scanned, 0);
        assert!(report.detections.is_empty());
    }

    #[test]
    fn corrupt_archive_is_reported_without_aborting_scan() {
        let dir = TempDir::new("archive-corrupt");
        let archive = dir.path().join("broken.zip");
        fs::write(&archive, b"PK\x03\x04 definitely not a zip").unwrap();

        let scanner = Scanner::new(ScanConfig::default()).unwrap();
        let report = scanner.scan_file(&archive, &mut NoopReporter).unwrap();

        assert_eq!(report.files_scanned, 1);
        assert_eq!(report.errors.len(), 1);
        assert!(report.errors[0].message.contains("invalid ZIP"));
    }

    #[test]
    fn archive_traversal_names_are_skipped() {
        let dir = TempDir::new("archive-traversal");
        let archive = dir.path().join("sample.zip");
        write_zip(&archive, &[("../escape.bin", b"MALWARE")]);

        let detector = MarkerDetector::default();
        let mut scanner = Scanner::new(ScanConfig::default()).unwrap();
        scanner.add_detector(&detector);
        let report = scanner.scan_file(&archive, &mut NoopReporter).unwrap();

        assert_eq!(report.archive_entries_scanned, 0);
        assert_eq!(report.archive_entries_skipped, 1);
        assert!(report.detections.is_empty());
    }
}

//! `openav` command-line interface.
//!
//! The CLI is a thin consumer of the engine crates: argument parsing, output
//! formatting, and exit codes live here, while scanning and detection live in
//! `openav-scanner` and `openav-signatures`.

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Args, Parser, Subcommand};
use openav_core::{Detection, OpenAvError, Result, ScanConfig, ScanReport};
use openav_scanner::{ProgressReporter, Scanner};
use openav_signatures::database::BUILTIN_DB_LABEL;
use openav_signatures::{SignatureDatabase, SignatureDetector};
use serde_json::json;

#[derive(Debug, Parser)]
#[command(
    name = "openav",
    version,
    about = "OpenAV - open-source antivirus engine",
    long_about = "OpenAV is a modular, cross-platform antivirus engine written in Rust.\n\n\
                  This is an early development build: it performs SHA-256 signature \
                  scanning and is not a substitute for a production antivirus.",
    after_help = "Exit codes:\n  \
                  0  scan completed with no detections\n  \
                  1  one or more detections\n  \
                  2  error, invalid usage, or cancelled scan"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Scan a file or directory for threats
    Scan {
        #[command(subcommand)]
        target: ScanTarget,
    },
    /// Inspect malware signature databases
    Signatures {
        #[command(subcommand)]
        command: SignaturesCommand,
    },
    /// Show engine and signature database status
    Status {
        /// Emit machine-readable JSON
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Subcommand)]
enum ScanTarget {
    /// Scan a single file
    File(FileScanArgs),
    /// Scan a directory
    Directory(DirectoryScanArgs),
}

#[derive(Debug, Args)]
struct FileScanArgs {
    /// File to scan
    path: PathBuf,
    #[command(flatten)]
    options: CommonScanOptions,
}

#[derive(Debug, Args)]
struct DirectoryScanArgs {
    /// Directory to scan
    path: PathBuf,
    #[command(flatten)]
    options: CommonScanOptions,
    /// Recurse into subdirectories
    #[arg(long, short)]
    recursive: bool,
    /// Follow symbolic links (cycles are detected)
    #[arg(long)]
    follow_symlinks: bool,
    /// Skip files larger than this many bytes
    #[arg(long, value_name = "BYTES")]
    max_file_size: Option<u64>,
}

#[derive(Debug, Args)]
struct CommonScanOptions {
    /// Use this signature database instead of the built-in one
    #[arg(long, value_name = "PATH")]
    signatures: Option<PathBuf>,
    /// Emit a machine-readable JSON report
    #[arg(long)]
    json: bool,
    /// Print each scanned file and detection as it happens
    #[arg(long, short)]
    verbose: bool,
    /// Exclude paths matching this glob (repeatable)
    #[arg(long, value_name = "GLOB")]
    exclude: Vec<String>,
}

#[derive(Debug, Subcommand)]
enum SignaturesCommand {
    /// Show information about a signature database
    Info {
        /// Database file to inspect (defaults to the built-in database)
        #[arg(long, value_name = "PATH")]
        db: Option<PathBuf>,
        /// Emit machine-readable JSON
        #[arg(long)]
        json: bool,
    },
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(cli) {
        Ok(code) => code,
        Err(error) => {
            eprintln!("error: {error}");
            ExitCode::from(2)
        }
    }
}

fn run(cli: Cli) -> Result<ExitCode> {
    match cli.command {
        Command::Scan { target } => match target {
            ScanTarget::File(args) => scan_file(args),
            ScanTarget::Directory(args) => scan_directory(args),
        },
        Command::Signatures { command } => signatures_command(command),
        Command::Status { json } => status(json),
    }
}

fn scan_file(args: FileScanArgs) -> Result<ExitCode> {
    let config = ScanConfig {
        recursive: false,
        exclusions: args.options.exclude.clone(),
        ..ScanConfig::default()
    };
    execute_scan(&args.path, config, &args.options, false)
}

fn scan_directory(args: DirectoryScanArgs) -> Result<ExitCode> {
    let config = ScanConfig {
        recursive: args.recursive,
        follow_symlinks: args.follow_symlinks,
        max_file_size: args.max_file_size,
        exclusions: args.options.exclude.clone(),
        ..ScanConfig::default()
    };
    execute_scan(&args.path, config, &args.options, true)
}

fn execute_scan(
    path: &Path,
    config: ScanConfig,
    options: &CommonScanOptions,
    directory: bool,
) -> Result<ExitCode> {
    let database = load_signatures(options.signatures.as_deref())?;
    let detector = SignatureDetector::new(database);
    let mut scanner = Scanner::new(config)?;
    scanner.add_detector(&detector);

    let mut reporter = CliReporter::new(options.verbose);
    let report = if directory {
        scanner.scan_directory(path, &mut reporter)?
    } else {
        scanner.scan_file(path, &mut reporter)?
    };

    if options.json {
        print_json_report(&report)?;
    } else {
        print_human_report(&report);
    }

    Ok(exit_code_for(&report))
}

fn load_signatures(path: Option<&Path>) -> Result<SignatureDatabase> {
    match path {
        Some(path) => SignatureDatabase::load(path),
        None => SignatureDatabase::builtin(),
    }
}

fn signatures_command(command: SignaturesCommand) -> Result<ExitCode> {
    match command {
        SignaturesCommand::Info {
            db,
            json: json_output,
        } => {
            let (database, source) = match db.as_deref() {
                Some(path) => (SignatureDatabase::load(path)?, path.display().to_string()),
                None => (SignatureDatabase::builtin()?, BUILTIN_DB_LABEL.to_string()),
            };

            if json_output {
                print_json(&json!({
                    "source": source,
                    "format_version": database.format_version(),
                    "name": database.name(),
                    "updated": database.updated(),
                    "signatures": database.len(),
                    "algorithm": "sha256",
                }))?;
            } else {
                println!("OpenAV signature database");
                println!("Source: {source}");
                println!("Format version: {}", database.format_version());
                println!("Name: {}", database.name());
                println!(
                    "Updated: {}",
                    database.updated().unwrap_or("(not specified)")
                );
                println!("Signatures: {}", database.len());
                println!("Algorithm: SHA-256");
            }
            Ok(ExitCode::SUCCESS)
        }
    }
}

fn status(json_output: bool) -> Result<ExitCode> {
    let database = SignatureDatabase::builtin()?;
    let platform = format!("{} {}", std::env::consts::OS, std::env::consts::ARCH);

    if json_output {
        print_json(&json!({
            "tool": "openav",
            "version": env!("CARGO_PKG_VERSION"),
            "status": "development-preview",
            "platform": platform,
            "signature_database": {
                "source": BUILTIN_DB_LABEL,
                "format_version": database.format_version(),
                "name": database.name(),
                "updated": database.updated(),
                "signatures": database.len(),
            },
            "detectors": ["signatures"],
            "heuristics": false,
            "real_time_protection": false,
        }))?;
    } else {
        println!("OpenAV {} (development preview)", env!("CARGO_PKG_VERSION"));
        println!("Platform: {platform}");
        println!(
            "Signature database: {BUILTIN_DB_LABEL} ({} signatures)",
            database.len()
        );
        println!("Detectors enabled: signatures (SHA-256)");
        println!("Heuristics: not implemented yet");
        println!("Real-time protection: not available");
        println!();
        println!(
            "This is an early development build. It is not a substitute for a \
             production antivirus."
        );
    }

    Ok(ExitCode::SUCCESS)
}

fn print_human_report(report: &ScanReport) {
    println!("OpenAV {} scan report", env!("CARGO_PKG_VERSION"));
    println!("Root: {}", report.root.display());
    println!(
        "Files scanned: {} ({} bytes)",
        report.files_scanned, report.bytes_scanned
    );
    println!("Files skipped: {}", report.files_skipped);

    if report.detections.is_empty() {
        println!("Detections: none");
    } else {
        println!("Detections ({}):", report.detections.len());
        for detection in &report.detections {
            println!(
                "  [{}] {} ({}, confidence {}, {})",
                detection.severity.as_str().to_uppercase(),
                detection.threat_name,
                detection.classification,
                detection.confidence,
                detection.detector.as_str()
            );
            if let Some(location) = &detection.location {
                println!("    path: {location}");
            }
            println!("    reason: {}", detection.explanation);
        }
    }

    if !report.errors.is_empty() {
        println!("Errors ({}):", report.errors.len());
        for error in &report.errors {
            println!("  {}: {}", error.path, error.message);
        }
    }

    println!("Duration: {} ms", report.duration_ms);
    if report.cancelled {
        println!("Result: cancelled");
    } else if report.is_clean() {
        println!("Result: no detections");
    } else {
        println!("Result: {} detection(s) found", report.detections.len());
    }
}

fn print_json_report(report: &ScanReport) -> Result<()> {
    print_json(&json!({
        "tool": "openav",
        "version": env!("CARGO_PKG_VERSION"),
        "report": report,
    }))
}

fn print_json(value: &serde_json::Value) -> Result<()> {
    let encoded = serde_json::to_string_pretty(value)
        .map_err(|error| OpenAvError::scan(format!("could not encode JSON output: {error}")))?;
    println!("{encoded}");
    Ok(())
}

fn exit_code_for(report: &ScanReport) -> ExitCode {
    if !report.detections.is_empty() {
        ExitCode::from(1)
    } else if report.has_errors() || report.cancelled {
        ExitCode::from(2)
    } else {
        ExitCode::SUCCESS
    }
}

struct CliReporter {
    verbose: bool,
}

impl CliReporter {
    fn new(verbose: bool) -> Self {
        Self { verbose }
    }
}

impl ProgressReporter for CliReporter {
    fn on_file_scanned(&mut self, path: &Path, size: u64) {
        if self.verbose {
            println!("  scanned {} ({size} bytes)", path.display());
        }
    }

    fn on_file_skipped(&mut self, path: &Path, reason: &str) {
        if self.verbose {
            println!("  skipped {} ({reason})", path.display());
        }
    }

    fn on_detection(&mut self, detection: &Detection) {
        if self.verbose {
            println!(
                "  detected {} in {}",
                detection.threat_name,
                detection.location.as_deref().unwrap_or("<unknown>")
            );
        }
    }

    fn on_error(&mut self, path: &Path, message: &str) {
        eprintln!("warning: {}: {message}", path.display());
    }
}

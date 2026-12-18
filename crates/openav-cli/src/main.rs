//! `openav` command-line interface.
//!
//! The CLI is a thin consumer of the engine crates: argument parsing, output
//! formatting, and exit codes live here, while scanning and detection live in
//! `openav-scanner` and `openav-signatures`.

mod settings;

use std::collections::{BTreeMap, HashSet};
use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use clap::{Args, Parser, Subcommand};
use openav_analyzer::{FileAnalysis, analyze_with_path};
use openav_behavior::{BehaviorEngine, ProcessMonitor};
use openav_core::{
    Detection, OpenAvError, Result, ScanConfig, ScanReport, Severity, ThreatClassification,
};
use openav_heuristics::{HeuristicDetector, HeuristicEngine, HeuristicResult, MAX_SCORE};
use openav_patterns::{PatternDetector, PatternRuleSet};
use openav_scanner::{HashAllowlist, ProgressReporter, Scanner};
use openav_signatures::database::BUILTIN_DB_LABEL;
use openav_signatures::{
    DatabaseBuilder, MergePolicy, SignatureDatabase, SignatureDetector, SignatureEntry,
};
use openav_threats::{QuarantineEntry, ThreatManager, ThreatRecord, default_data_dir};
use openav_updates::{
    DirectorySource, HttpSource, TrustStore, UpdateSource, apply_update, check_update,
    generate_keypair, installed_state, parse_public_keys, parse_signing_key, rollback,
    sign_manifest_with_next,
};
use openav_watch::{WatchConfig, WatchEventKind, watch};
use serde_json::json;
use sha2::{Digest, Sha256};

/// Signature update channel operated by the OpenAV project.
const DEFAULT_UPDATE_CHANNEL: &str = "https://scorpionlegend.github.io/OpenAV/updates";

/// Trusted public key for the default channel.
///
/// Rotating this anchor requires shipping a new release; user-supplied trust
/// files can carry additional keys in the meantime.
const DEFAULT_UPDATE_PUBLIC_KEY: &str =
    "6bc52ddb96dbac1d4c1e5c24c28a1663868e708803ffb6e993f25571cc1cb30c";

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
    /// Store threat history and quarantine data here instead of the platform default
    #[arg(long, global = true, value_name = "PATH")]
    data_dir: Option<PathBuf>,
    /// Load defaults from a TOML configuration file
    #[arg(long, global = true, value_name = "PATH")]
    config: Option<PathBuf>,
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
    /// Inspect a file's structure without executing it
    Analyze {
        #[command(subcommand)]
        target: AnalyzeTarget,
    },
    /// Manage quarantined files
    Quarantine {
        #[command(subcommand)]
        command: QuarantineCommand,
    },
    /// Show recorded threat history
    History {
        #[command(subcommand)]
        command: HistoryCommand,
    },
    /// Manage trusted file digests
    Allowlist {
        #[command(subcommand)]
        command: AllowlistCommand,
    },
    /// Watch a directory and scan files as they change
    Watch(WatchArgs),
    /// Monitor new processes and score their behavior
    Monitor(MonitorArgs),
    /// Check, install, or roll back signature database updates
    Update {
        #[command(subcommand)]
        command: UpdateCommand,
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

#[derive(Debug, Subcommand)]
enum AnalyzeTarget {
    /// Analyze a single file
    File(AnalyzeFileArgs),
}

#[derive(Debug, Args)]
struct AnalyzeFileArgs {
    /// File to analyze
    path: PathBuf,
    /// Emit machine-readable JSON
    #[arg(long)]
    json: bool,
    /// Maximum number of leading bytes to inspect
    #[arg(
        long,
        value_name = "BYTES",
        default_value_t = openav_core::config::DEFAULT_HEADER_SIZE_LIMIT
    )]
    header_size: usize,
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
    /// Worker threads for the scan (0 selects available parallelism)
    #[arg(long, value_name = "N")]
    threads: Option<usize>,
}

#[derive(Debug, Args)]
struct CommonScanOptions {
    /// Use this signature database instead of the built-in one
    #[arg(long, value_name = "PATH")]
    signatures: Option<PathBuf>,
    /// Use this pattern rule file instead of the built-in rules
    #[arg(long, value_name = "PATH")]
    rules: Option<PathBuf>,
    /// Emit a machine-readable JSON report
    #[arg(long)]
    json: bool,
    /// Print each scanned file and detection as it happens
    #[arg(long, short)]
    verbose: bool,
    /// Exclude paths matching this glob (repeatable)
    #[arg(long, value_name = "GLOB")]
    exclude: Vec<String>,
    /// Disable heuristic scoring during the scan
    #[arg(long)]
    no_heuristics: bool,
    /// Do not inspect archive members
    #[arg(long)]
    no_archives: bool,
    /// Record detections in threat history
    #[arg(long)]
    history: bool,
    /// Quarantine detected files (implies recording them in history)
    #[arg(long)]
    quarantine: bool,
    /// Also quarantine heuristic/suspicious findings
    #[arg(long, requires = "quarantine")]
    quarantine_suspicious: bool,
}

#[derive(Debug, Args)]
struct WatchArgs {
    /// Directory to watch
    path: PathBuf,
    /// Recurse into subdirectories
    #[arg(long, short)]
    recursive: bool,
    /// Use this signature database instead of the built-in one
    #[arg(long, value_name = "PATH")]
    signatures: Option<PathBuf>,
    /// Use this pattern rule file instead of the built-in rules
    #[arg(long, value_name = "PATH")]
    rules: Option<PathBuf>,
    /// Disable heuristic scoring
    #[arg(long)]
    no_heuristics: bool,
    /// Exclude paths matching this glob (repeatable)
    #[arg(long, value_name = "GLOB")]
    exclude: Vec<String>,
    /// Print clean files as well as detections
    #[arg(long, short)]
    verbose: bool,
}

#[derive(Debug, Args)]
struct MonitorArgs {
    /// Stop after this many seconds (default: run until interrupted)
    #[arg(long, value_name = "SECONDS")]
    duration: Option<u64>,
    /// Polling interval in milliseconds
    #[arg(long, default_value_t = 500, value_name = "MS")]
    interval_ms: u64,
    /// Emit one JSON object per finding
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Subcommand)]
enum UpdateCommand {
    /// Verify a signed manifest and compare it with the installed version
    Check {
        /// Directory or HTTP(S) URL containing manifest.json and the database
        #[arg(long, value_name = "PATH|URL")]
        source: Option<String>,
        /// Trusted Ed25519 public key file (defaults to the built-in channel key)
        #[arg(long, value_name = "PATH")]
        public_key: Option<PathBuf>,
        /// Emit machine-readable JSON
        #[arg(long)]
        json: bool,
    },
    /// Verify and install a signed update
    Apply {
        /// Directory or HTTP(S) URL containing manifest.json and the database
        #[arg(long, value_name = "PATH|URL")]
        source: Option<String>,
        /// Trusted Ed25519 public key file (defaults to the built-in channel key)
        #[arg(long, value_name = "PATH")]
        public_key: Option<PathBuf>,
        /// Emit machine-readable JSON
        #[arg(long)]
        json: bool,
    },
    /// Show the installed update state
    Status {
        /// Emit machine-readable JSON
        #[arg(long)]
        json: bool,
    },
    /// Restore the previously installed database
    Rollback {
        /// Emit machine-readable JSON
        #[arg(long)]
        json: bool,
    },
    /// Generate a new Ed25519 update signing key pair
    Keygen {
        /// Directory to write openav-update.key and openav-update.pub into
        #[arg(long, value_name = "PATH")]
        output: PathBuf,
        /// Emit machine-readable JSON
        #[arg(long)]
        json: bool,
    },
    /// Sign the database in a source directory, writing manifest.json
    Sign {
        /// Directory containing the database; manifest.json is written there
        #[arg(long, value_name = "PATH")]
        source: PathBuf,
        /// Private signing key (hex, generated by `update keygen`)
        #[arg(long, value_name = "PATH")]
        private_key: PathBuf,
        /// Database version string (an ISO date is recommended)
        #[arg(long, value_name = "VERSION")]
        version: String,
        /// Database file name inside the source directory
        #[arg(long, default_value = "openav.sigdb")]
        file: String,
        /// Successor public key (64 hex characters) authorized by this manifest
        #[arg(long, value_name = "HEX")]
        next_key: Option<String>,
        /// Emit machine-readable JSON
        #[arg(long)]
        json: bool,
    },
    /// Manage trusted update signing keys
    Trust {
        #[command(subcommand)]
        command: TrustCommand,
    },
}

#[derive(Debug, Subcommand)]
enum TrustCommand {
    /// List stored trust keys
    List {
        /// Emit machine-readable JSON
        #[arg(long)]
        json: bool,
    },
    /// Trust a key manually (recovery or initial setup)
    Add {
        /// Ed25519 public key as 64 hex characters
        key: String,
        /// Note explaining the trust decision
        #[arg(long, value_name = "NOTE")]
        note: Option<String>,
        /// Emit machine-readable JSON
        #[arg(long)]
        json: bool,
    },
    /// Revoke a stored trust key
    Remove {
        /// Ed25519 public key as 64 hex characters
        key: String,
        /// Emit machine-readable JSON
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Subcommand)]
enum QuarantineCommand {
    /// List quarantined files
    List {
        /// Emit machine-readable JSON
        #[arg(long)]
        json: bool,
    },
    /// Show details for one quarantined file
    Info {
        /// Quarantine entry ID
        id: String,
        /// Emit machine-readable JSON
        #[arg(long)]
        json: bool,
    },
    /// Restore a quarantined file after integrity verification
    Restore {
        /// Quarantine entry ID
        id: String,
        /// Restore here instead of the original location
        #[arg(long, value_name = "PATH")]
        output: Option<PathBuf>,
        /// Emit machine-readable JSON
        #[arg(long)]
        json: bool,
    },
    /// Permanently delete a quarantined file
    Remove {
        /// Quarantine entry ID
        id: String,
    },
}

#[derive(Debug, Subcommand)]
enum HistoryCommand {
    /// List recorded threats
    List {
        /// Emit machine-readable JSON
        #[arg(long)]
        json: bool,
    },
    /// Mark a recorded threat as a false positive
    FalsePositive {
        /// Threat record ID
        id: String,
        /// Note explaining the decision
        #[arg(long, value_name = "NOTE")]
        note: Option<String>,
    },
}

#[derive(Debug, Subcommand)]
enum AllowlistCommand {
    /// List trusted digests
    List {
        /// Emit machine-readable JSON
        #[arg(long)]
        json: bool,
    },
    /// Trust a file or digest
    Add {
        /// File path or 64-hex SHA-256 digest
        target: String,
        /// Note explaining the trust decision
        #[arg(long, value_name = "NOTE")]
        note: Option<String>,
        /// Emit machine-readable JSON
        #[arg(long)]
        json: bool,
    },
    /// Remove a trusted digest
    Remove {
        /// 64-hex SHA-256 digest
        sha256: String,
        /// Emit machine-readable JSON
        #[arg(long)]
        json: bool,
    },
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
    /// Add a file hash to a signature database
    Add(AddSignatureArgs),
    /// Merge signature databases into one
    Merge(MergeSignatureArgs),
    /// Validate a signature database
    Verify {
        /// Database to validate (defaults to the built-in database)
        #[arg(long, value_name = "PATH")]
        db: Option<PathBuf>,
        /// Emit machine-readable JSON
        #[arg(long)]
        json: bool,
    },
    /// Show entry counts grouped by metadata
    Stats {
        /// Database to inspect (defaults to the built-in database)
        #[arg(long, value_name = "PATH")]
        db: Option<PathBuf>,
        /// Emit machine-readable JSON
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Args)]
struct AddSignatureArgs {
    /// File whose SHA-256 digest should be added
    file: PathBuf,
    /// Database to modify (created when missing)
    #[arg(long, value_name = "PATH")]
    db: PathBuf,
    /// Threat name for the entry
    #[arg(long, value_name = "NAME")]
    name: String,
    /// Severity: informational, low, medium, high, critical
    #[arg(long, default_value = "medium")]
    severity: String,
    /// Classification: malware, suspicious, potentially-unwanted, test-file
    #[arg(long, default_value = "malware")]
    classification: String,
    /// Where the indicator came from
    #[arg(long, default_value = "unknown")]
    source: String,
    /// License the indicator is contributed under
    #[arg(long, default_value = "unknown")]
    license: String,
    /// Emit machine-readable JSON
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct MergeSignatureArgs {
    /// Input databases
    #[arg(required = true, num_args = 1..)]
    inputs: Vec<PathBuf>,
    /// Output database
    #[arg(long, value_name = "PATH")]
    output: PathBuf,
    /// Name for the merged database
    #[arg(long)]
    name: Option<String>,
    /// Updated value for the merged database
    #[arg(long)]
    updated: Option<String>,
    /// Policy for digests that exist with different metadata
    #[arg(long, value_enum, default_value_t = ConflictPolicy::Error)]
    on_conflict: ConflictPolicy,
    /// Emit machine-readable JSON
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
enum ConflictPolicy {
    Error,
    First,
    Last,
}

impl ConflictPolicy {
    fn merge_policy(self) -> MergePolicy {
        match self {
            Self::Error => MergePolicy::Error,
            Self::First => MergePolicy::KeepFirst,
            Self::Last => MergePolicy::KeepLast,
        }
    }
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
    let Cli {
        data_dir,
        config: config_path,
        command,
    } = cli;
    let file_config = match config_path.as_deref() {
        Some(path) => settings::load(path)?,
        None => settings::FileConfig::default(),
    };
    let data_dir = data_dir.or_else(|| file_config.storage.data_dir.clone());

    match command {
        Command::Scan { target } => match target {
            ScanTarget::File(args) => scan_file(args, &file_config, data_dir.as_deref()),
            ScanTarget::Directory(args) => scan_directory(args, &file_config, data_dir.as_deref()),
        },
        Command::Analyze { target } => match target {
            AnalyzeTarget::File(args) => analyze_file(args),
        },
        Command::Quarantine { command } => quarantine_command(command, data_dir.as_deref()),
        Command::History { command } => history_command(command, data_dir.as_deref()),
        Command::Allowlist { command } => allowlist_command(command, data_dir.as_deref()),
        Command::Watch(args) => watch_command(args, &file_config, data_dir.as_deref()),
        Command::Monitor(args) => monitor_command(args),
        Command::Update { command } => update_command(command, data_dir.as_deref()),
        Command::Signatures { command } => signatures_command(command),
        Command::Status { json } => status(json),
    }
}

fn scan_file(
    args: FileScanArgs,
    file_config: &settings::FileConfig,
    data_dir: Option<&Path>,
) -> Result<ExitCode> {
    let mut options = args.options;
    let base = ScanConfig {
        recursive: false,
        exclusions: options.exclude.clone(),
        ..ScanConfig::default()
    };
    let mut config = file_config.scan_config(base);
    config.scan_archives = file_config.archives_enabled(options.no_archives);
    options.no_heuristics = !file_config.heuristics_enabled(options.no_heuristics);
    options.signatures = file_config.signatures_path(options.signatures.as_deref());
    options.rules = options
        .rules
        .take()
        .or_else(|| file_config.signatures.rules.clone());
    execute_scan(&args.path, config, &options, false, data_dir)
}

fn scan_directory(
    args: DirectoryScanArgs,
    file_config: &settings::FileConfig,
    data_dir: Option<&Path>,
) -> Result<ExitCode> {
    let mut options = args.options;
    let base = ScanConfig {
        recursive: args.recursive,
        follow_symlinks: args.follow_symlinks,
        max_file_size: args.max_file_size,
        exclusions: options.exclude.clone(),
        ..ScanConfig::default()
    };
    let mut config = file_config.scan_config(base);
    if let Some(threads) = args.threads.or(file_config.scan.worker_threads) {
        config.worker_threads = threads;
    }
    config.scan_archives = file_config.archives_enabled(options.no_archives);
    options.no_heuristics = !file_config.heuristics_enabled(options.no_heuristics);
    options.signatures = file_config.signatures_path(options.signatures.as_deref());
    options.rules = options
        .rules
        .take()
        .or_else(|| file_config.signatures.rules.clone());
    execute_scan(&args.path, config, &options, true, data_dir)
}

fn analyze_file(args: AnalyzeFileArgs) -> Result<ExitCode> {
    if args.header_size == 0 {
        return Err(OpenAvError::config("header size must be greater than zero"));
    }
    let metadata = std::fs::metadata(&args.path)?;
    if !metadata.is_file() {
        return Err(OpenAvError::scan(format!(
            "{} is not a regular file",
            args.path.display()
        )));
    }
    let header = read_header(&args.path, args.header_size)?;
    let analysis = analyze_with_path(&header, metadata.len(), &args.path);
    let heuristics = HeuristicEngine::default().evaluate(&analysis);

    if args.json {
        let matched_rules = heuristics
            .matched_rules
            .iter()
            .map(|rule| {
                json!({
                    "id": rule.id,
                    "description": rule.description,
                    "weight": rule.weight,
                })
            })
            .collect::<Vec<_>>();
        print_json(&json!({
            "tool": "openav",
            "version": env!("CARGO_PKG_VERSION"),
            "path": args.path.display().to_string(),
            "analysis": analysis,
            "heuristics": {
                "score": heuristics.score,
                "threshold": heuristics.threshold,
                "triggered": heuristics.triggered(),
                "matched_rules": matched_rules,
            },
        }))?;
    } else {
        print_analysis(&args.path, &analysis, &heuristics);
    }

    Ok(ExitCode::SUCCESS)
}

fn read_header(path: &Path, limit: usize) -> Result<Vec<u8>> {
    let file = File::open(path)?;
    let mut reader = file.take(u64::try_from(limit).unwrap_or(u64::MAX));
    let mut header = Vec::with_capacity(limit.min(1024 * 1024));
    reader.read_to_end(&mut header)?;
    Ok(header)
}

fn print_analysis(path: &Path, analysis: &FileAnalysis, heuristics: &HeuristicResult) {
    println!("OpenAV {} file analysis", env!("CARGO_PKG_VERSION"));
    println!("Path: {}", path.display());
    println!(
        "Size: {} bytes ({} analyzed)",
        analysis.file_size, analysis.header_len
    );
    println!("Format: {}", analysis.format);
    println!("Entropy: {:.2} bits/byte", analysis.entropy);

    if let Some(pe) = &analysis.pe {
        println!("Machine: {} ({:#06x})", pe.machine_name(), pe.machine);
        println!("Subsystem: {}", pe.subsystem_name());
        println!("Entry point: {:#x}", pe.entry_point);
        println!("Image base: {:#x}", pe.image_base);
        println!("Sections ({}):", pe.section_count());
        for section in &pe.sections {
            let entropy = section
                .entropy
                .map_or_else(|| "-".to_string(), |value| format!("{value:.2}"));
            println!(
                "  {:<8} raw {:<8} entropy {:<5} [{}]",
                section.name,
                section.raw_size,
                entropy,
                section.permissions()
            );
        }
    }

    if let Some(elf) = &analysis.elf {
        println!("Class: {}", if elf.is_64_bit() { "ELF64" } else { "ELF32" });
        println!("Machine: {}", elf.machine_name());
        println!("Type: {}", elf.file_type_name());
        println!("Entry point: {:#x}", elf.entry_point);
        println!("Program headers: {}", elf.program_header_count);
        println!("Sections: {}", elf.section_header_count);
    }

    if let Some(macho) = &analysis.macho {
        println!("Architecture: {}", macho.cpu_name());
        if let Some(count) = macho.architecture_count {
            println!("Architectures: {count}");
        } else {
            println!("File type: {}", macho.file_type_name());
            if let Some(commands) = macho.n_commands {
                println!("Load commands: {commands}");
            }
        }
    }

    if let Some(script) = &analysis.script {
        println!(
            "Script: {} (detected by {})",
            script.language,
            script.detected_by.as_str()
        );
        if let Some(interpreter) = &script.interpreter {
            println!("Interpreter: {interpreter}");
        }
    }

    if analysis.indicators.is_empty() {
        println!("Indicators: none");
    } else {
        println!("Indicators ({}):", analysis.indicators.len());
        for indicator in &analysis.indicators {
            println!("  [{}] {}", indicator.kind, indicator.description);
        }
    }

    let verdict = if heuristics.triggered() {
        "would be reported as suspicious"
    } else {
        "below detection threshold"
    };
    println!(
        "Heuristic score: {}/{MAX_SCORE} (threshold {}) - {verdict}",
        heuristics.score, heuristics.threshold
    );
    if !heuristics.matched_rules.is_empty() {
        println!("Matched rules:");
        for rule in &heuristics.matched_rules {
            println!("  +{:<3} {:<30} {}", rule.weight, rule.id, rule.description);
        }
    }
}

fn execute_scan(
    path: &Path,
    config: ScanConfig,
    options: &CommonScanOptions,
    directory: bool,
    data_dir: Option<&Path>,
) -> Result<ExitCode> {
    let database = load_signatures(options.signatures.as_deref(), data_dir)?;
    let signature_detector = SignatureDetector::new(database);
    let pattern_detector = PatternDetector::new(load_pattern_rules(options.rules.as_deref())?);
    let heuristic_detector = HeuristicDetector::with_default_rules();
    let mut scanner = Scanner::new(config)?;
    if let Some(data_dir) = data_dir {
        let hashes = openav_threats::load_allowlist_hashes(data_dir)?;
        scanner.set_allowlist(HashAllowlist::from_hex(hashes)?);
    }
    scanner.add_detector(&signature_detector);
    scanner.add_detector(&pattern_detector);
    if !options.no_heuristics {
        scanner.add_detector(&heuristic_detector);
    }

    let mut reporter = CliReporter::with_cancellation(options.verbose, install_cancel_handler()?);
    let report = if directory {
        scanner.scan_directory(path, &mut reporter)?
    } else {
        scanner.scan_file(path, &mut reporter)?
    };

    let threat_actions = apply_threat_actions(&report, options, data_dir)?;

    if options.json {
        print_json_report(&report, &threat_actions)?;
    } else {
        print_human_report(&report);
        print_threat_actions(&threat_actions);
    }

    Ok(exit_code_for(&report))
}

/// Applies optional history/quarantine requests to the detections of a scan.
fn apply_threat_actions(
    report: &ScanReport,
    options: &CommonScanOptions,
    data_dir: Option<&Path>,
) -> Result<Vec<ThreatRecord>> {
    if !options.history && !options.quarantine {
        return Ok(Vec::new());
    }
    let mut manager = open_threat_manager(data_dir)?;
    let mut seen = HashSet::new();
    let mut records = Vec::new();

    for detection in &report.detections {
        let Some(location) = detection.location.as_deref() else {
            continue;
        };
        if !seen.insert(location.to_string()) {
            continue;
        }
        let path = Path::new(location);

        if options.quarantine {
            if detection.classification == ThreatClassification::Suspicious
                && !options.quarantine_suspicious
            {
                eprintln!(
                    "warning: not quarantining suspicious finding for {} \
                     (pass --quarantine-suspicious to include it)",
                    path.display()
                );
                if options.history {
                    records.push(manager.record_detection(detection, path)?);
                }
                continue;
            }
            records.push(manager.quarantine_file(detection, path)?);
        } else {
            records.push(manager.record_detection(detection, path)?);
        }
    }

    Ok(records)
}

fn install_cancel_handler() -> Result<Arc<AtomicBool>> {
    let cancelled = Arc::new(AtomicBool::new(false));
    let handler_flag = Arc::clone(&cancelled);
    ctrlc::set_handler(move || {
        if handler_flag.swap(true, Ordering::SeqCst) {
            eprintln!("interrupt already requested; waiting for the scan to stop");
        } else {
            eprintln!("interrupt received; stopping at the next chunk");
        }
    })
    .map_err(|error| OpenAvError::scan(format!("could not install interrupt handler: {error}")))?;
    Ok(cancelled)
}

fn open_threat_manager(data_dir: Option<&Path>) -> Result<ThreatManager> {
    match data_dir {
        Some(directory) => ThreatManager::open(directory),
        None => ThreatManager::open_default(),
    }
}

fn print_threat_actions(records: &[ThreatRecord]) {
    if records.is_empty() {
        return;
    }
    println!("Threat actions ({}):", records.len());
    for record in records {
        println!(
            "  {} [{}] {}",
            record.id,
            record.action.as_str(),
            record.original_path
        );
    }
}

fn quarantine_command(command: QuarantineCommand, data_dir: Option<&Path>) -> Result<ExitCode> {
    let mut manager = open_threat_manager(data_dir)?;
    match command {
        QuarantineCommand::List { json } => {
            let entries = manager.quarantine_entries()?;
            if json {
                print_json(&json!({
                    "data_dir": manager.data_dir().display().to_string(),
                    "quarantine": entries,
                }))?;
            } else if entries.is_empty() {
                println!("Quarantine is empty.");
            } else {
                println!("Quarantined files ({}):", entries.len());
                for entry in &entries {
                    println!(
                        "  {}  {}  {} bytes  {}",
                        entry.id, entry.threat_name, entry.file_size, entry.original_path
                    );
                }
            }
        }
        QuarantineCommand::Info { id, json } => {
            let entry = manager.quarantine_entry(&id)?;
            if json {
                print_json(&json!({ "entry": entry }))?;
            } else {
                print_quarantine_entry(&entry);
            }
        }
        QuarantineCommand::Restore { id, output, json } => {
            let restored = manager.restore(&id, output.as_deref())?;
            if json {
                print_json(&json!({
                    "id": id,
                    "restored": restored.display().to_string(),
                }))?;
            } else {
                println!("Restored {id} to {}", restored.display());
            }
        }
        QuarantineCommand::Remove { id } => {
            manager.remove(&id)?;
            println!("Removed quarantined file {id}.");
        }
    }
    Ok(ExitCode::SUCCESS)
}

fn print_quarantine_entry(entry: &QuarantineEntry) {
    println!("Quarantine entry {}", entry.id);
    println!(
        "Threat: {} ({}, {} severity)",
        entry.threat_name, entry.classification, entry.severity
    );
    println!(
        "Confidence: {} ({})",
        entry.confidence,
        entry.detector.as_str()
    );
    println!("Original path: {}", entry.original_path);
    println!("Size: {} bytes", entry.file_size);
    println!("SHA-256: {}", entry.sha256);
    println!("Quarantined at: {}", entry.quarantined_at);
    println!("Reason: {}", entry.explanation);
}

fn history_command(command: HistoryCommand, data_dir: Option<&Path>) -> Result<ExitCode> {
    let mut manager = open_threat_manager(data_dir)?;
    match command {
        HistoryCommand::List { json } => {
            let records = manager.history();
            if json {
                print_json(&json!({
                    "data_dir": manager.data_dir().display().to_string(),
                    "history": records,
                }))?;
            } else if records.is_empty() {
                println!("Threat history is empty.");
            } else {
                println!("Threat history ({}):", records.len());
                for record in records {
                    println!(
                        "  {}  {}  {}  {}",
                        record.id,
                        record.action.as_str(),
                        record.threat_name,
                        record.original_path
                    );
                }
            }
        }
        HistoryCommand::FalsePositive { id, note } => {
            manager.mark_false_positive(&id, note.as_deref())?;
            println!("Marked {id} as a false positive.");
        }
    }
    Ok(ExitCode::SUCCESS)
}

fn allowlist_command(command: AllowlistCommand, data_dir: Option<&Path>) -> Result<ExitCode> {
    let mut manager = open_threat_manager(data_dir)?;
    match command {
        AllowlistCommand::List { json } => {
            let entries = manager.allowlist_entries();
            if json {
                print_json(&json!({
                    "data_dir": manager.data_dir().display().to_string(),
                    "allowlist": entries,
                }))?;
            } else if entries.is_empty() {
                println!("Allowlist is empty.");
            } else {
                println!("Trusted digests ({}):", entries.len());
                for entry in entries {
                    println!(
                        "  {}  {}",
                        entry.sha256,
                        entry.note.as_deref().unwrap_or("")
                    );
                }
            }
        }
        AllowlistCommand::Add { target, note, json } => {
            let path = Path::new(&target);
            let (digest, file_size) = if path.is_file() {
                let (size, digest) = sha256_file(path)?;
                (openav_core::hex::encode(&digest), Some(size))
            } else if openav_core::hex::decode_exact::<32>(&target).is_some() {
                (target.to_ascii_lowercase(), None)
            } else {
                return Err(OpenAvError::config(
                    "allowlist target must be an existing file or a 64-character SHA-256 digest",
                ));
            };
            let added = manager.add_allowlist_entry(&digest, note.as_deref())?;
            if json {
                print_json(&json!({
                    "sha256": digest,
                    "file_size": file_size,
                    "added": added,
                }))?;
            } else if added {
                println!("Trusted {digest}");
            } else {
                println!("{digest} is already trusted");
            }
        }
        AllowlistCommand::Remove { sha256, json } => {
            let removed = manager.remove_allowlist_entry(&sha256)?;
            if json {
                print_json(&json!({
                    "sha256": sha256,
                    "removed": removed,
                }))?;
            } else if removed {
                println!("Removed {sha256} from the allowlist.");
            } else {
                println!("{sha256} was not in the allowlist.");
            }
        }
    }
    Ok(ExitCode::SUCCESS)
}

fn watch_command(
    args: WatchArgs,
    file_config: &settings::FileConfig,
    data_dir: Option<&Path>,
) -> Result<ExitCode> {
    let database = load_signatures(
        file_config
            .signatures_path(args.signatures.as_deref())
            .as_deref(),
        data_dir,
    )?;
    let signature_detector = SignatureDetector::new(database);
    let pattern_detector = PatternDetector::new(load_pattern_rules(
        args.rules
            .as_deref()
            .or(file_config.signatures.rules.as_deref()),
    )?);
    let heuristic_detector = if file_config.heuristics_enabled(args.no_heuristics) {
        Some(HeuristicDetector::with_default_rules())
    } else {
        None
    };
    let config = file_config.scan_config(ScanConfig {
        recursive: args.recursive,
        exclusions: args.exclude.clone(),
        ..ScanConfig::default()
    });
    let mut config = config;
    config.scan_archives = file_config.archives_enabled(false);
    let exclusions = openav_scanner::exclusion::ExclusionSet::new(&config.exclusions)?;
    let allowlist = match data_dir {
        Some(directory) => {
            HashAllowlist::from_hex(openav_threats::load_allowlist_hashes(directory)?)?
        }
        None => HashAllowlist::new(),
    };
    let verbose = args.verbose;

    println!("Watching {} (press Ctrl+C to stop)", args.path.display());

    let _handle = watch(
        &args.path,
        &WatchConfig {
            recursive: args.recursive,
            ..WatchConfig::default()
        },
        move |event| {
            if exclusions.is_excluded(&event.path) {
                return;
            }
            if event.kind == WatchEventKind::Removed {
                if verbose {
                    println!("removed {}", event.path.display());
                }
                return;
            }
            if !event.path.is_file() {
                return;
            }

            let mut scanner = match Scanner::new(config.clone()) {
                Ok(scanner) => scanner,
                Err(error) => {
                    eprintln!("warning: could not initialize scan: {error}");
                    return;
                }
            };
            scanner.set_allowlist(allowlist.clone());
            scanner.add_detector(&signature_detector);
            scanner.add_detector(&pattern_detector);
            if let Some(heuristics) = &heuristic_detector {
                scanner.add_detector(heuristics);
            }

            let mut reporter = CliReporter::new(verbose);
            match scanner.scan_file(&event.path, &mut reporter) {
                Ok(report) if !report.is_clean() => print_human_report(&report),
                Ok(_) => {
                    if verbose {
                        println!("clean {}", event.path.display());
                    }
                }
                Err(error) => {
                    eprintln!("warning: could not scan {}: {error}", event.path.display());
                }
            }
        },
    )?;

    // The watcher runs on its own thread. Park until the process is
    // interrupted (Ctrl+C), which releases the handle.
    loop {
        std::thread::sleep(std::time::Duration::from_secs(3600));
    }
}

fn monitor_command(args: MonitorArgs) -> Result<ExitCode> {
    let engine = BehaviorEngine::default();
    let mut monitor = ProcessMonitor::new()?;
    // Pre-existing processes are not "new behavior".
    monitor.prime();

    if !args.json {
        println!(
            "Monitoring new processes ({} ms interval). Press Ctrl+C to stop.",
            args.interval_ms
        );
    }

    let interval = Duration::from_millis(args.interval_ms.max(50));
    let deadline = args
        .duration
        .map(|seconds| Instant::now() + Duration::from_secs(seconds));
    let mut checked = 0u64;
    let mut findings = 0u64;

    loop {
        if deadline.is_some_and(|deadline| Instant::now() >= deadline) {
            break;
        }
        std::thread::sleep(interval);
        for process in monitor.poll() {
            checked += 1;
            let Some(detection) = engine.detection(&process) else {
                continue;
            };
            findings += 1;
            if args.json {
                let line = serde_json::to_string(&json!({
                    "process": process,
                    "detection": detection,
                }))
                .map_err(|error| {
                    OpenAvError::scan(format!("could not encode JSON output: {error}"))
                })?;
                println!("{line}");
            } else {
                println!(
                    "[{}] {} (pid {})",
                    detection.severity.as_str().to_uppercase(),
                    detection.threat_name,
                    process.pid
                );
                if let Some(executable) = &process.executable {
                    println!("  path: {}", executable.display());
                }
                println!("  reason: {}", detection.explanation);
            }
        }
    }

    if !args.json {
        println!("Checked {checked} new process(es); {findings} finding(s).");
    }
    Ok(if findings > 0 {
        ExitCode::from(1)
    } else {
        ExitCode::SUCCESS
    })
}

fn update_command(command: UpdateCommand, data_dir: Option<&Path>) -> Result<ExitCode> {
    let data_dir = resolve_data_dir(data_dir)?;
    let signatures_dir = data_dir.join("signatures");

    match command {
        UpdateCommand::Check {
            source,
            public_key,
            json: json_output,
        } => {
            let trust = TrustStore::load(update_trust_path(&data_dir))?;
            let keys = match public_key.as_deref() {
                Some(path) => parse_public_keys(&std::fs::read_to_string(path)?)?,
                None => {
                    let builtin = parse_public_keys(DEFAULT_UPDATE_PUBLIC_KEY)?;
                    trust.combined_keys(&builtin)?
                }
            };
            let source = update_source(source.as_deref().unwrap_or(DEFAULT_UPDATE_CHANNEL))?;
            let check = check_update(source.as_ref(), &keys, &signatures_dir)?;
            if json_output {
                print_json(&json!({
                    "version": check.manifest.database_version,
                    "size": check.manifest.size,
                    "sha256": check.manifest.sha256,
                    "next_public_key": check.manifest.next_public_key,
                    "installed_version": check.installed_version,
                    "update_available": check.is_newer,
                }))?;
            } else {
                println!("Available version: {}", check.manifest.database_version);
                println!("Size: {} bytes", check.manifest.size);
                println!(
                    "Installed version: {}",
                    check.installed_version.as_deref().unwrap_or("(none)")
                );
                if let Some(next) = &check.manifest.next_public_key {
                    println!("Authorizes next key: {next}");
                }
                println!(
                    "Update available: {}",
                    if check.is_newer { "yes" } else { "no" }
                );
            }
        }
        UpdateCommand::Apply {
            source,
            public_key,
            json: json_output,
        } => {
            let mut trust = TrustStore::load(update_trust_path(&data_dir))?;
            let keys = match public_key.as_deref() {
                Some(path) => parse_public_keys(&std::fs::read_to_string(path)?)?,
                None => {
                    let builtin = parse_public_keys(DEFAULT_UPDATE_PUBLIC_KEY)?;
                    trust.combined_keys(&builtin)?
                }
            };
            let source = update_source(source.as_deref().unwrap_or(DEFAULT_UPDATE_CHANNEL))?;
            let applied = apply_update(source.as_ref(), &keys, &signatures_dir)?;
            let next_key = applied
                .next_public_key
                .as_ref()
                .map(|key| openav_core::hex::encode(key.as_bytes()));
            if let Some(next) = applied.next_public_key.as_ref() {
                trust.add(next, Some("authorized by signed update"))?;
            }
            let state = applied.state;
            let database_path = signatures_dir.join(openav_updates::CURRENT_DATABASE);
            if json_output {
                print_json(&json!({
                    "version": state.version,
                    "installed_at": state.installed_at,
                    "sha256": state.sha256,
                    "size": state.size,
                    "database_name": state.database_name,
                    "database_path": database_path.display().to_string(),
                    "next_public_key": next_key,
                }))?;
            } else {
                println!(
                    "Installed signature database version {} at {}",
                    state.version,
                    database_path.display()
                );
                if let Some(next) = next_key {
                    println!("Authorized next update key: {next}");
                }
            }
        }
        UpdateCommand::Status { json: json_output } => {
            let state = installed_state(&signatures_dir)?;
            if json_output {
                print_json(&json!({
                    "signatures_dir": signatures_dir.display().to_string(),
                    "installed": state.is_some(),
                    "state": state,
                }))?;
            } else if let Some(state) = state {
                println!("Installed version: {}", state.version);
                println!("Database: {}", state.database_name);
                println!("Size: {} bytes", state.size);
                println!("SHA-256: {}", state.sha256);
                println!("Installed at: {}", state.installed_at);
                println!(
                    "Path: {}",
                    signatures_dir
                        .join(openav_updates::CURRENT_DATABASE)
                        .display()
                );
            } else {
                println!("No installed updates; scans use the built-in signature database.");
            }
        }
        UpdateCommand::Rollback { json: json_output } => {
            let state = rollback(&signatures_dir)?;
            if json_output {
                print_json(&json!({
                    "version": state.version,
                    "sha256": state.sha256,
                }))?;
            } else {
                println!(
                    "Rolled back to signature database version {}.",
                    state.version
                );
            }
        }
        UpdateCommand::Keygen {
            output,
            json: json_output,
        } => {
            let generated = generate_keypair(&output)?;
            if json_output {
                print_json(&json!({
                    "private_key": generated.private_key.display().to_string(),
                    "public_key": generated.public_key.display().to_string(),
                    "public_key_hex": generated.public_key_hex,
                }))?;
            } else {
                println!("Generated update key pair:");
                println!(
                    "  private key: {} (keep this secret)",
                    generated.private_key.display()
                );
                println!("  public key:  {}", generated.public_key.display());
                println!("  public key (hex): {}", generated.public_key_hex);
            }
        }
        UpdateCommand::Sign {
            source,
            private_key,
            version,
            file,
            next_key,
            json: json_output,
        } => {
            openav_updates::manifest::validate_file_name(&file)?;
            let signing_key = parse_signing_key(&std::fs::read_to_string(&private_key)?)?;
            let next_key = match next_key.as_deref() {
                Some(hex) => parse_public_keys(hex)?.into_iter().next(),
                None => None,
            };
            let database_path = source.join(&file);
            let database_bytes = std::fs::read(&database_path)?;
            let manifest = sign_manifest_with_next(
                &signing_key,
                &version,
                &file,
                &database_bytes,
                next_key.as_ref(),
            )?;
            let manifest_path = source.join("manifest.json");
            manifest.save(&manifest_path)?;

            if json_output {
                print_json(&json!({
                    "manifest": manifest_path.display().to_string(),
                    "version": version,
                    "size": manifest.size,
                    "sha256": manifest.sha256,
                    "next_public_key": manifest.next_public_key,
                }))?;
            } else {
                println!("Signed {} as version {version}", database_path.display());
                println!("Manifest: {}", manifest_path.display());
                println!("SHA-256: {}", manifest.sha256);
                if let Some(next) = &manifest.next_public_key {
                    println!("Authorizes next key: {next}");
                }
            }
        }
        UpdateCommand::Trust { command } => {
            let mut trust = TrustStore::load(update_trust_path(&data_dir))?;
            match command {
                TrustCommand::List { json: json_output } => {
                    if json_output {
                        print_json(&json!({
                            "path": trust.path().display().to_string(),
                            "keys": trust.entries(),
                        }))?;
                    } else if trust.entries().is_empty() {
                        println!(
                            "No stored trust keys (the built-in channel key is always trusted)."
                        );
                    } else {
                        println!("Stored trust keys ({}):", trust.entries().len());
                        for entry in trust.entries() {
                            println!("  {}  {}", entry.key, entry.note.as_deref().unwrap_or(""));
                        }
                    }
                }
                TrustCommand::Add {
                    key,
                    note,
                    json: json_output,
                } => {
                    let parsed = parse_public_keys(&key)?;
                    let added = if let Some(parsed_key) = parsed.first() {
                        trust.add(parsed_key, note.as_deref())?
                    } else {
                        false
                    };
                    if json_output {
                        print_json(&json!({
                            "key": key.to_ascii_lowercase(),
                            "added": added,
                        }))?;
                    } else if added {
                        println!("Trusted key {}.", key.to_ascii_lowercase());
                    } else {
                        println!("Key is already trusted.");
                    }
                }
                TrustCommand::Remove {
                    key,
                    json: json_output,
                } => {
                    let parsed = parse_public_keys(&key)?;
                    let removed = if let Some(parsed_key) = parsed.first() {
                        trust.remove(parsed_key)?
                    } else {
                        false
                    };
                    if json_output {
                        print_json(&json!({
                            "key": key.to_ascii_lowercase(),
                            "removed": removed,
                        }))?;
                    } else if removed {
                        println!("Revoked key {}.", key.to_ascii_lowercase());
                    } else {
                        println!("Key was not stored.");
                    }
                }
            }
        }
    }

    Ok(ExitCode::SUCCESS)
}

fn update_trust_path(data_dir: &Path) -> PathBuf {
    data_dir.join("updates").join("trusted-keys.json")
}

fn resolve_data_dir(explicit: Option<&Path>) -> Result<PathBuf> {
    match explicit {
        Some(path) => Ok(path.to_path_buf()),
        None => default_data_dir().ok_or_else(|| {
            OpenAvError::config(
                "could not determine a data directory; pass --data-dir or set OPENAV_DATA_DIR",
            )
        }),
    }
}

/// Builds an update source from a directory path or an HTTP(S) URL.
fn update_source(location: &str) -> Result<Box<dyn UpdateSource>> {
    if location.starts_with("http://") || location.starts_with("https://") {
        Ok(Box::new(HttpSource::new(location)?))
    } else {
        Ok(Box::new(DirectorySource::new(location)))
    }
}

fn load_pattern_rules(path: Option<&Path>) -> Result<PatternRuleSet> {
    match path {
        Some(path) => PatternRuleSet::load(path),
        None => PatternRuleSet::builtin(),
    }
}

fn load_signatures(path: Option<&Path>, data_dir: Option<&Path>) -> Result<SignatureDatabase> {
    if let Some(path) = path {
        return SignatureDatabase::load(path);
    }
    if let Some(data_dir) = data_dir {
        let installed = data_dir
            .join("signatures")
            .join(openav_updates::CURRENT_DATABASE);
        if installed.is_file() {
            return SignatureDatabase::load(&installed);
        }
    }
    SignatureDatabase::builtin()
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
        SignaturesCommand::Add(args) => signatures_add(args),
        SignaturesCommand::Merge(args) => signatures_merge(args),
        SignaturesCommand::Verify {
            db,
            json: json_output,
        } => signatures_verify(db.as_deref(), json_output),
        SignaturesCommand::Stats {
            db,
            json: json_output,
        } => signatures_stats(db.as_deref(), json_output),
    }
}

fn signatures_add(args: AddSignatureArgs) -> Result<ExitCode> {
    let (file_size, digest) = sha256_file(&args.file)?;
    let severity = Severity::parse(&args.severity)
        .ok_or_else(|| OpenAvError::config(format!("unknown severity '{}'", args.severity)))?;
    let classification = ThreatClassification::parse(&args.classification).ok_or_else(|| {
        OpenAvError::config(format!("unknown classification '{}'", args.classification))
    })?;

    let entry = SignatureEntry::new(digest, args.name.clone(), severity, classification)
        .with_provenance(Some(args.source), Some(args.license));

    let mut builder = if args.db.exists() {
        DatabaseBuilder::from_database(&SignatureDatabase::load(&args.db)?)
    } else {
        DatabaseBuilder::new(Some("OpenAV Local Database".to_string()), None)
    };
    builder.insert(entry, MergePolicy::Error)?;
    let added = builder.summary().added > 0;
    if added {
        builder.build().save(&args.db)?;
    }

    let digest = openav_core::hex::encode(&digest);
    if args.json {
        print_json(&json!({
            "database": args.db.display().to_string(),
            "sha256": digest,
            "file_size": file_size,
            "threat_name": args.name,
            "added": added,
        }))?;
    } else if added {
        println!("Added {digest} ({}) to {}", args.name, args.db.display());
    } else {
        println!("{digest} is already present in {}", args.db.display());
    }
    Ok(ExitCode::SUCCESS)
}

fn signatures_merge(args: MergeSignatureArgs) -> Result<ExitCode> {
    let policy = args.on_conflict.merge_policy();
    let mut builder = DatabaseBuilder::new(
        args.name
            .or_else(|| Some("OpenAV Merged Database".to_string())),
        args.updated,
    );

    let mut inputs = Vec::new();
    for input in &args.inputs {
        let database = SignatureDatabase::load(input)?;
        let summary = builder.merge(&database, policy)?;
        inputs.push(json!({
            "path": input.display().to_string(),
            "entries": database.len(),
            "added": summary.added,
            "duplicates": summary.duplicates,
            "conflicts": summary.conflicts,
        }));
    }

    let summary = builder.summary();
    let merged = builder.build();
    merged.save(&args.output)?;

    if args.json {
        print_json(&json!({
            "output": args.output.display().to_string(),
            "entries": merged.len(),
            "added": summary.added,
            "duplicates": summary.duplicates,
            "conflicts": summary.conflicts,
            "inputs": inputs,
        }))?;
    } else {
        println!(
            "Merged {} database(s) into {}",
            args.inputs.len(),
            args.output.display()
        );
        println!("Entries: {}", merged.len());
        println!(
            "Added: {}  duplicates: {}  conflicts: {}",
            summary.added, summary.duplicates, summary.conflicts
        );
    }
    Ok(ExitCode::SUCCESS)
}

fn signatures_verify(db: Option<&Path>, json_output: bool) -> Result<ExitCode> {
    let source = db.map_or_else(
        || BUILTIN_DB_LABEL.to_string(),
        |path| path.display().to_string(),
    );
    let result = match db {
        Some(path) => SignatureDatabase::load(path),
        None => SignatureDatabase::builtin(),
    };

    match result {
        Ok(database) => {
            if json_output {
                print_json(&json!({
                    "valid": true,
                    "source": source,
                    "format_version": database.format_version(),
                    "signatures": database.len(),
                }))?;
            } else {
                println!(
                    "valid: {source} ({} signatures, format {})",
                    database.len(),
                    database.format_version()
                );
            }
            Ok(ExitCode::SUCCESS)
        }
        Err(error) => {
            if json_output {
                print_json(&json!({
                    "valid": false,
                    "source": source,
                    "error": error.to_string(),
                }))?;
            } else {
                eprintln!("invalid: {source}: {error}");
            }
            Ok(ExitCode::from(2))
        }
    }
}

fn signatures_stats(db: Option<&Path>, json_output: bool) -> Result<ExitCode> {
    let (database, source) = match db {
        Some(path) => (SignatureDatabase::load(path)?, path.display().to_string()),
        None => (SignatureDatabase::builtin()?, BUILTIN_DB_LABEL.to_string()),
    };
    let stats = database.stats();

    if json_output {
        print_json(&json!({
            "source": source,
            "format_version": database.format_version(),
            "entries": stats.entries,
            "by_severity": stats.by_severity,
            "by_classification": stats.by_classification,
            "by_source": stats.by_source,
            "by_license": stats.by_license,
            "without_source": stats.without_source,
            "without_license": stats.without_license,
        }))?;
    } else {
        println!("Signature database statistics");
        println!("Source: {source}");
        println!("Format version: {}", database.format_version());
        println!("Entries: {}", stats.entries);
        print_group("By severity", &stats.by_severity);
        print_group("By classification", &stats.by_classification);
        print_group("By source", &stats.by_source);
        print_group("By license", &stats.by_license);
        if stats.without_source > 0 || stats.without_license > 0 {
            println!(
                "Missing provenance: source {} entries, license {} entries",
                stats.without_source, stats.without_license
            );
        }
    }
    Ok(ExitCode::SUCCESS)
}

fn print_group(title: &str, counts: &BTreeMap<String, usize>) {
    if counts.is_empty() {
        return;
    }
    println!("{title}:");
    for (key, count) in counts {
        println!("  {key} {count}");
    }
}

fn sha256_file(path: &Path) -> Result<(u64, [u8; 32])> {
    let mut file = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buffer = vec![0u8; 64 * 1024];
    let mut total = 0u64;
    loop {
        let read = file.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
        total += read as u64;
    }
    let mut digest = [0u8; 32];
    digest.copy_from_slice(&hasher.finalize());
    Ok((total, digest))
}

fn status(json_output: bool) -> Result<ExitCode> {
    let database = SignatureDatabase::builtin()?;
    let platform = format!("{} {}", std::env::consts::OS, std::env::consts::ARCH);
    let data_directory = default_data_dir().map(|path| path.display().to_string());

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
            "detectors": ["signatures", "patterns", "heuristics"],
            "file_analysis": true,
            "heuristics": true,
            "threat_management": true,
            "data_directory": data_directory,
            "real_time_monitoring": true,
            "behavioral_detection": true,
            "process_monitoring": true,
            "definition_updates": true,
            "real_time_protection": false,
        }))?;
    } else {
        println!("OpenAV {} (development preview)", env!("CARGO_PKG_VERSION"));
        println!("Platform: {platform}");
        println!(
            "Signature database: {BUILTIN_DB_LABEL} ({} signatures)",
            database.len()
        );
        println!(
            "Detectors enabled: signatures (SHA-256), patterns (byte rules), heuristics (weighted rules)"
        );
        println!("File analysis: available (openav analyze file <path>)");
        println!("Heuristics: enabled (explainable, advisory)");
        println!("Threat management: quarantine + history available");
        println!(
            "Data directory: {}",
            data_directory
                .as_deref()
                .unwrap_or("not determined (set OPENAV_DATA_DIR)")
        );
        println!("Real-time monitoring: available (openav watch <path>)");
        println!("Process monitoring: available (openav monitor)");
        println!("Behavioral detection: enabled (rule-based, advisory)");
        println!("Definition updates: signed manifests (openav update)");
        println!("On-access protection: not available");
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
    if report.files_allowed > 0 {
        println!("Files allowed: {}", report.files_allowed);
    }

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

fn print_json_report(report: &ScanReport, threat_actions: &[ThreatRecord]) -> Result<()> {
    print_json(&json!({
        "tool": "openav",
        "version": env!("CARGO_PKG_VERSION"),
        "report": report,
        "threat_actions": threat_actions,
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
    cancelled: Arc<AtomicBool>,
}

impl CliReporter {
    fn new(verbose: bool) -> Self {
        Self {
            verbose,
            cancelled: Arc::new(AtomicBool::new(false)),
        }
    }

    fn with_cancellation(verbose: bool, cancelled: Arc<AtomicBool>) -> Self {
        Self { verbose, cancelled }
    }
}

impl ProgressReporter for CliReporter {
    fn is_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::Relaxed)
    }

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

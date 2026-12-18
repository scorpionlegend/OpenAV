# OpenAV

OpenAV is a modular, cross-platform antivirus engine written in Rust. It is
designed as a reusable engine that applications can embed, with a CLI
(`openav`) for testing and day-to-day use.

**Status: development preview (Phases 1-6).** OpenAV performs SHA-256
signature scanning plus explainable heuristic scoring, with safe on-demand
file analysis and a verified quarantine. Heuristic findings are advisory and
never trigger automatic deletion. It is **not** a substitute for a production
antivirus and does not yet provide behavioral or real-time protection.

## Features

| Capability | Status |
| --- | --- |
| Core engine types, errors, detection model, reports | Implemented |
| Single-file and recursive directory scanning | Implemented |
| Streaming SHA-256 hashing with bounded header reads | Implemented |
| Exclusion patterns, symlink cycle protection, per-file error recovery | Implemented |
| Versioned, strictly validated signature databases | Implemented |
| Signature-based detection with explainable findings | Implemented |
| CLI: `scan`, `analyze`, `signatures`, `status`, JSON output, exit codes | Implemented |
| PE / ELF / Mach-O structural analysis | Implemented (`openav analyze file`) |
| Heuristic scoring and confidence | Implemented (advisory, explainable) |
| Quarantine, threat history, restoration | Implemented (verified, explicit actions) |
| Real-time / behavioral detection, secure updates | Planned (Phase 7) |

## Quick start

```sh
cargo build --release
cargo test --workspace

# Inspect the CLI
./target/release/openav --help

# Scan one file
openav scan file some-file.exe

# Scan a directory recursively, skipping temporary files
openav scan directory ./downloads --recursive --exclude "*.tmp"

# Machine-readable output
openav scan directory ./downloads --recursive --json

# Inspect file structure without executing it
openav analyze file some-file.exe
openav analyze file suspicious.ps1 --json

# Heuristic scoring is advisory and can be disabled
openav scan file some-file.exe --no-heuristics

# Quarantine detections and manage them
openav scan file some-file.exe --quarantine
openav quarantine list
openav quarantine restore <id> --output ./restored-file
openav history list

# Database and engine status
openav signatures info
openav status
```

On Windows the binary is `target\release\openav.exe`.

### Exit codes

| Code | Meaning |
| --- | --- |
| `0` | Scan completed with no detections |
| `1` | One or more detections |
| `2` | Error, invalid usage, or cancelled scan |

### Testing detection with EICAR

The EICAR test file is a harmless, industry-standard string used to verify
antivirus scanning. OpenAV's built-in database contains its SHA-256 digest.
Create it manually and scan it:

```sh
# See docs/testing.md for the exact string and platform notes.
openav scan file eicar.com
```

Your host antivirus may quarantine the file as soon as it is written; that is
expected and is why the automated tests use synthetic fixtures instead.

## Workspace layout

```text
OpenAV/
├── Cargo.toml            # workspace manifest
├── crates/
│   ├── openav-core/      # shared types, errors, Detector trait
│   ├── openav-scanner/   # traversal, hashing, exclusions, reports
│   ├── openav-signatures/# signature database + signature detector
│   ├── openav-analyzer/  # PE/ELF/Mach-O and script analysis
│   ├── openav-heuristics/# weighted heuristic scoring
│   ├── openav-threats/   # quarantine vault + threat history
│   └── openav-cli/       # the `openav` binary
├── rules/signatures/     # built-in signature database
├── tests/                # cross-crate assets (workspace-level)
└── docs/                 # landing page + architecture, security, formats, testing
```

## Engine usage

The CLI is only a consumer of the engine. A library consumer can assemble a
scanner directly:

```rust
use openav_core::ScanConfig;
use openav_scanner::{NoopReporter, Scanner};
use openav_signatures::{SignatureDatabase, SignatureDetector};

let database = SignatureDatabase::builtin()?;
let detector = SignatureDetector::new(database);

let mut scanner = Scanner::new(ScanConfig::default())?;
scanner.add_detector(&detector);

let report = scanner.scan_directory(std::path::Path::new("."), &mut NoopReporter)?;
for detection in &report.detections {
    println!("{}: {}", detection.threat_name, detection.explanation);
}
```

## Security and limitations

- Scanned files are never executed.
- Files are streamed; only a bounded header prefix is held in memory.
- Symbolic-link cycles are detected by canonical directory tracking.
- Signature databases are treated as untrusted input and validated.
- Heuristics are advisory and can produce false positives or negatives.
- Quarantine relies on per-user filesystem permissions rather than
  encryption at rest; it is not a substitute for full-disk encryption.
- Behavioral detection and definition updates are not implemented yet.
- No real-time protection is provided.

See [docs/security.md](docs/security.md) for the full threat model.

## Documentation

- [Architecture](docs/architecture.md)
- [Security model](docs/security.md)
- [Signature database format](docs/signatures.md)
- [Testing](docs/testing.md)
- [Contributing](CONTRIBUTING.md)

## License

MIT. See [LICENSE](LICENSE).

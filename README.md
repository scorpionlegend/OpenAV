# OpenAV

OpenAV is a modular, cross-platform antivirus engine written in Rust. It is
designed as a reusable engine that applications can embed, with a CLI
(`openav`) for testing and day-to-day use.

**Status: development preview.** Phases 1-6 are complete. Phase 7 is partially
implemented: real-time filesystem monitoring, advisory process/behavioral
monitoring, and signed definition updates are available, while on-access
protection and hosted update delivery are not. OpenAV performs SHA-256
signature scanning plus explainable heuristic scoring, with safe on-demand
file analysis and a verified quarantine. Heuristic findings are advisory and
never trigger automatic deletion. It is **not** a substitute for a production
antivirus.

## Features

| Capability | Status |
| --- | --- |
| Core engine types, errors, detection model, reports | Implemented |
| Single-file and recursive directory scanning | Implemented |
| Parallel directory scanning with deterministic reports | Implemented (`--threads`, 0 = auto) |
| Archive member scanning (ZIP, TAR, GZIP, TAR.GZ) with bomb limits | Implemented |
| Streaming SHA-256 hashing with bounded header reads | Implemented |
| Exclusion patterns, symlink cycle protection, per-file error recovery | Implemented |
| Graceful Ctrl+C scan cancellation | Implemented |
| Versioned, strictly validated signature databases | Implemented |
| Signature database curation: `add`, `merge`, `verify`, `stats` | Implemented |
| Per-entry provenance (source + license) | Implemented (format v2) |
| TOML pattern rules (hex wildcards + ASCII) | Implemented (`--rules`)
| Signature-based detection with explainable findings | Implemented |
| CLI: `scan`, `analyze`, `quarantine`, `history`, `watch`, `update`, `signatures`, `status` | Implemented |
| PE / ELF / Mach-O structural analysis | Implemented (`openav analyze file`) |
| PDF and Office document indicators | Implemented (bounded, keyword-based) |
| Heuristic scoring and confidence | Implemented (advisory, explainable) |
| Quarantine, threat history, restoration | Implemented (verified, explicit actions) |
| Digest allowlist for reviewed false positives | Implemented (explicit trust) |
| Real-time filesystem monitoring | Implemented (`openav watch`) |
| Process monitoring with behavioral scoring | Implemented (`openav monitor`, advisory, polling) |
| Signed definition updates with rollback | Implemented (`openav update`, directory + HTTP(S) sources, multi-key trust) |
| Automated signing-key rotation | Implemented (signed key transitions + protected trust store) |
| On-access protection / kernel enforcement | Planned |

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

# Reuse project defaults from a TOML file
openav scan directory ./downloads --config openav.toml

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

# Trust a reviewed file so future scans skip it
openav allowlist add ./known-good.exe --note "vendor installer"
openav allowlist list

# Watch a directory and scan files as they change
openav watch ./downloads --recursive

# Monitor new processes and score their behavior
openav monitor

# Verify and install updates from the default signed channel
openav update check
openav update apply
openav update status

# Override the source or trust key when needed
openav update check --source ./mirror --public-key ./trusted.pub

# Database and engine status
openav signatures info
openav signatures stats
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

## Roadmap

Phases 1-6 are complete; Phase 7 is in progress. The
[roadmap wiki](https://github.com/scorpionlegend/OpenAV/wiki/Roadmap) has the
full plan and per-phase notes.

| Phase | Scope | Status |
| --- | --- | --- |
| 1-3 | Foundation, scanner, signature engine | Complete |
| 4-6 | File analysis, heuristics, threat management | Complete |
| 7 | Real-time monitoring, signed updates, hardening | In progress |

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
│   ├── openav-watch/     # real-time filesystem monitoring
│   ├── openav-updates/   # signed definition updates
│   ├── openav-behavior/  # process monitoring + behavioral rules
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
- Archive members are streamed, never written to disk, and bounded by entry
  count, per-entry size, total size, and compression ratio.
- Heuristics are advisory and can produce false positives or negatives.
- Quarantine relies on per-user filesystem permissions rather than
  encryption at rest; it is not a substitute for full-disk encryption.
- Process monitoring polls the process table and can miss very short-lived
  processes; behavioral findings are advisory and block nothing.
- Real-time monitoring reacts to filesystem events; it is not on-access
  blocking protection and there is no kernel driver.
- Definition updates support directory and HTTP(S) sources with multi-key
  trust files, but no hosted update channel is provided and trusting a key
  is a manual step. Scans use an installed database when `--data-dir` is
  passed.
- No real-time protection is provided.

See [docs/security.md](docs/security.md) for the full threat model.

## Documentation

- [Changelog](CHANGELOG.md)
- [Architecture](docs/architecture.md)
- [Security model](docs/security.md)
- [Signature database format](docs/signatures.md)
- [Pattern rules](docs/patterns.md)
- [Configuration](docs/configuration.md)
- [Update channel](docs/updates.md)
- [Testing](docs/testing.md)
- [Contributing](CONTRIBUTING.md)

## License

MIT. See [LICENSE](LICENSE). The built-in signature database is licensed
under the same terms; see `rules/signatures/LICENSE`.

# Architecture

OpenAV is a Cargo workspace of small crates with one-directional
dependencies. The goal is an engine that can be embedded without the CLI and
extended with new detection technologies without touching traversal code.

## Crate graph

```text
openav-core          (no engine dependencies)
   ▲     ▲     ▲
   │     │     └────────────── openav-signatures
   │     │                          ▲
   │     └──────── openav-scanner ──┘ (only through core::Detector)
   │
   └── openav-analyzer ──▶ openav-heuristics

openav-cli ──▶ openav-core, openav-scanner, openav-signatures
```

`openav-core` defines the shared data model:

- `Detection`, `DetectorKind`, `Severity`, `ThreatClassification`,
  `Confidence`
- `Detector` and `FileScanInput`, the extension point for detection crates
- `ScanConfig`
- `ScanReport` and `ScanError`
- `OpenAvError` / `Result`

## Scan pipeline

1. The caller builds a `ScanConfig` and a `Scanner`.
2. Detection crates are registered as `&dyn Detector` implementations.
3. Traversal (`openav-scanner`) walks the root:
   - exclusions are compiled once into a glob set;
   - directories are canonicalized and visited at most once, which makes
     symlink cycles harmless;
   - symlinks are skipped unless `follow_symlinks` is enabled;
   - per-entry I/O errors are recorded and traversal continues.
4. For each regular file the scanner:
   - streams the file once through SHA-256 while retaining a bounded header
     prefix (`header_size_limit`, default 1 MiB);
   - builds a `FileScanInput` with path, size, digest, and header;
   - runs every detector in registration order;
   - attaches the file path to detections that do not set a location.
5. The report aggregates files scanned/skipped, bytes read, detections,
   errors, duration, and cancellation state.

Cancellation is cooperative: a `ProgressReporter` returns `true` from
`is_cancelled()` and the scanner stops at the next file or directory boundary.

## Detection model

A detector is a pure function of `FileScanInput`:

```rust
pub trait Detector: Send + Sync {
    fn name(&self) -> &str;
    fn inspect(&self, input: &FileScanInput<'_>) -> Vec<Detection>;
}
```

This keeps detection crates independent of traversal, reporting, and the CLI.
The signature detector uses the SHA-256 digest, analyzers use the bounded
header, and heuristics consume analyzer output. Heuristic findings are always
`Suspicious` with an explicit score and explanation, never a silent "malware"
verdict.

## File analysis

`openav-analyzer` inspects a bounded header on demand (`openav analyze file`):
format identification, entropy, bounds-checked PE/ELF/Mach-O headers, and
script language and indicator extraction. It reports structural facts and
indicators, never a malware verdict.

## Heuristic scoring

`openav-heuristics` evaluates weighted rules over analyzer facts (for example
a writable+executable PE section, an executable ELF stack, or a script that
downloads and executes content). The score is capped at 100; results at or
above the threshold (default 50) become `Suspicious` detections with a
confidence derived from the score and an explanation listing every matched
rule. A single weak indicator stays below the threshold. Findings are
advisory: the engine never deletes or quarantines on a heuristic alone.

## Design constraints

- **No file execution.** Detectors only read bytes.
- **Bounded memory.** The whole file is never buffered: hashing is streamed
  and analyzers see at most `header_size_limit` bytes.
- **Safe Rust.** The workspace forbids `unsafe_code`.
- **Platform isolation.** The engine crates use `std` filesystem APIs only.
  Future OS integrations (quarantine, real-time monitoring) get dedicated
  crates so the core stays portable.
- **Honest detection.** A finding always carries a detector kind, severity,
  confidence, and explanation.

## Roadmap phases

1. **Foundation** - workspace, core types, error handling, initial CLI.
2. **Basic scanner** - file/directory traversal, SHA-256, reports.
3. **Signature engine** - database format, validation, matching.
4. **File analyzer** - PE, ELF, Mach-O, scripts, format identification.
5. **Heuristic engine** - weighted rules, confidence, false-positive care.
6. **Threat management** - history, quarantine, restoration.
7. **Advanced capabilities** - real-time monitoring, behavior, updates.

# Architecture

OpenAV is a Cargo workspace of small crates with one-directional
dependencies. The goal is an engine that can be embedded without the CLI and
extended with new detection technologies without touching traversal code.

## Crate graph

```text
openav-core
├── openav-scanner
├── openav-signatures ◀── openav-updates
├── openav-analyzer ──▶ openav-heuristics
├── openav-threats
├── openav-watch
└── openav-behavior

openav-cli ──▶ every engine crate above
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
   - attaches the file path to detections that do not set a location;
   - if the file is a supported archive (ZIP, TAR, GZIP, TAR.GZ), streams each
     member through the same detectors under explicit bomb limits (member
     count, per-member size, total size, compression ratio) without writing
     anything to disk.
5. The report aggregates files scanned/skipped, bytes read, detections,
   errors, duration, and cancellation state.

Cancellation is cooperative: a `ProgressReporter` returns `true` from
`is_cancelled()` and the scanner stops at the next file, hash chunk, or batch
boundary.

Directory scans process files in bounded batches. Worker threads hash and
inspect files concurrently while one thread owns the report and reporter;
outcomes are merged in original order, so results are deterministic
regardless of thread count. Archive members are expanded inside workers with
a no-op reporter and merged afterwards.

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

## Threat management

`openav-threats` owns persistent state under a per-user data directory:
`history.json` records detections and their lifecycle, and
`quarantine/{objects,meta}` stores moved files with metadata. Quarantine only
happens through an explicit CLI flag or command. Stored objects use a
non-executable extension and private permissions; restoration verifies the
recorded SHA-256 and size, writes through a temporary file, and refuses to
overwrite an existing destination. IDs are validated as fixed-length hex
before being joined to vault paths, which prevents traversal.

## Real-time monitoring

`openav-watch` wraps the platform-native filesystem watcher behind a safe,
cross-platform API. Duplicate events are debounced per path and normalized
into created/modified/removed notifications. The `watch` CLI command rescans
only changed files through the normal `Scanner`, so real-time scanning reuses
the same bounded hashing and detectors. This is filesystem event monitoring,
not on-access blocking; process monitoring and behavioral detection remain
unimplemented.

## Process and behavioral monitoring

`openav-behavior` polls the operating-system process table through `sysinfo`
and evaluates weighted rules over each newly observed process: executable
location (temp/downloads), encoded or hidden PowerShell, script hosts that
combine network access with dynamic execution, living-off-the-land download
tools, masquerading system binary names, and double extensions. Every finding
lists the rules that contributed and is advisory: nothing is terminated,
suspended, or blocked. Polling can miss very short-lived processes, and the
rule weights are intentionally conservative.

## Definition updates

`openav-updates` verifies Ed25519-signed manifests covering the database
version, file name, size, and SHA-256 digest. Trust files may contain several
public keys, so a rotation key can be trusted before the old one is removed.
Database bytes must match the signed size and digest and pass the
signature-database validator before an atomic install; the previous
generation is retained for rollback. `UpdateSource` abstracts transport, with
directory and HTTP(S) sources implemented (HTTPS is required except for
loopback testing). A hosted update channel is deployment work on the same
verified pipeline.

## Design constraints

- **No file execution.** Detectors only read bytes.
- **Bounded memory.** The whole file is never buffered: hashing is streamed
  and analyzers see at most `header_size_limit` bytes.
- **Safe Rust.** The workspace forbids `unsafe_code`.
- **Platform isolation.** The engine crates use `std` filesystem APIs only.
  Real-time monitoring and other OS integrations get dedicated crates so the
  core stays portable.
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

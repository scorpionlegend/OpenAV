# Testing

## Automated tests

```sh
cargo test --workspace
cargo clippy --workspace --all-targets
cargo fmt --all -- --check
```

Test coverage by area:

| Area | Tests |
| --- | --- |
| core | hex codec, severity ordering, confidence clamping, report aggregation, config validation |
| scanner | recursive/non-recursive traversal, exclusions, size limits, bounded headers, known SHA-256 vectors, clean files, symlink cycles (Unix), missing paths, ZIP/TAR/GZIP/TAR.GZ member scanning, bomb limits, corrupt archives, traversal entry names, mid-file cancellation, parallel/sequential equivalence |
| signatures | database parsing, EICAR entry lookup, duplicates, malformed digests, unknown directives, version checks |
| analyzer | format identification, bounded PE/ELF/Mach-O parsing, truncated and malformed headers, script indicators, PDF/OLE document indicators, entropy |
| heuristics | rule matching, threshold behavior, score capping, confidence bounds, threat naming, scanner detector integration |
| threats | quarantine round-trip, integrity failure, restore overwrite refusal, removal, false-positive updates, allowlist persistence, path-traversal IDs, Unix vault permissions |
| watch | debounce windows, live filesystem event delivery, invalid paths |
| updates | manifest signing and verification, tamper rejection, wrong key, atomic install, rollback, inconsistent state detection, directory source |
| behavior | behavioral rule matching, thresholds, score caps, masquerading and double-extension rules |
| CLI | version/help, status, clean scan, signature match with exit code 1, JSON shape, recursion, exclusions, file analysis, quarantine and history workflows, allowlist suppression, signed update apply/rollback, installed-database scans, heuristic quarantine opt-in, bounded process monitor run, error exit codes |

Continuous integration (`.github/workflows/ci.yml`) runs formatting, clippy
with warnings denied, and the full test suite on Windows, Linux, and macOS.

## Fuzzing

The `fuzz/` workspace contains libFuzzer targets for every parser that
consumes untrusted input:

- `fuzz_analyzer` - format identification and PE/ELF/Mach-O/script/document analysis
- `fuzz_sigdb` - signature database parser
- `fuzz_patterns` - pattern rule parser
- `fuzz_update_manifest` - signed update manifest parser
- `fuzz_exclusion` - exclusion glob compiler and matcher

They require a nightly toolchain and clang. The `Fuzz` GitHub workflow
(`.github/workflows/fuzz.yml`) runs each target for 60 seconds on demand and
weekly, uploading crash artifacts on failure. Locally:

```sh
cargo install cargo-fuzz
cd fuzz
cargo fuzz run fuzz_analyzer -- -max_total_time=60
```

Tests create fixtures in a unique temporary directory and remove them on
drop. No live malware is used or required.

## Manual EICAR validation

EICAR is a harmless standard test string. Create a file containing exactly:

```text
X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*
```

(68 characters, no trailing newline required) and scan it:

```sh
openav scan file eicar.com
```

Expected result: one detection named `EICAR-Test-File` with classification
`test-file`, and exit code 1.

> Your host antivirus will likely quarantine the file as soon as it is
> written. That is expected. Add an exclusion for the test directory or use a
> machine without real-time protection if you need the file to persist.

The same check can be done without touching disk by hashing the string: its
SHA-256 is
`275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f`, which is
the built-in database entry.

## False-positive checks and performance baseline

Scan known-benign corpora and confirm the report contains zero detections:

```sh
openav scan directory crates -r --json          # source tree
openav scan directory <corpus> -r --json         # random binary data
openav scan directory target/release --json     # real executables (PE/ELF/Mach-O)
```

Last recorded baseline (Windows, release build, 1,210-file / 109.8 MB corpus):

| Configuration | Throughput |
| --- | --- |
| 1 thread, heuristics on | 74.5 MB/s |
| All cores, heuristics on | 152.6 MB/s |
| All cores, no heuristics | 163.6 MB/s |

Zero false positives were observed across 1,295 benign files (79 source
files, 1,210 random-data files, 6 release binaries). Both the heuristic and
behavioral engines use a 50/100 threshold; keep it unless a reproducible
false positive or miss justifies a change.

Note: on hosts with an active third-party antivirus, the EICAR file may be
removed before OpenAV can scan it. The signature unit test covers that path.

## Test fixtures

- Synthetic signature databases in temporary directories.
- Harmless marker files (for example text starting with `MALWARE`) used only
  to exercise the scanner pipeline through a test detector.
- Hand-built file headers for future PE/ELF/Mach-O parser tests (Phase 4).

Never add live malware samples to the repository.

## Cross-platform notes

- Symlink tests run on Unix only; creating symlinks on Windows requires
  Developer Mode or elevated privileges.
- Watcher tests wait on real filesystem events with a timeout, so they run on
  Windows, Linux, and macOS but are inherently timing-sensitive.
- Path handling is tested with both `/` and `\` separators.
- The engine uses `std` filesystem APIs, so behavior should be identical on
  Windows, Linux, and macOS apart from path syntax.

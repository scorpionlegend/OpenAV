# Contributing to OpenAV

Thanks for your interest in improving OpenAV. This project aims to be a
reusable, security-conscious antivirus engine, and contributions are welcome
at every level: detection logic, file format parsers, CLI polish, docs, and
tests.

## Prerequisites

- Rust 1.85 or newer (edition 2024). The project is tested on stable and
  nightly toolchains.
- Cargo (ships with Rust).
- Optional: a Windows, Linux, or macOS machine for platform-specific tests.

## Getting started

```sh
git clone <repository>
cd OpenAV
cargo build
cargo test --workspace
```

Run the CLI from the workspace:

```sh
cargo run -p openav-cli -- --help
cargo run -p openav-cli -- status
cargo run -p openav-cli -- scan file Cargo.toml
```

## Development checks

Every change should pass:

```sh
cargo fmt --all
cargo clippy --workspace --all-targets
cargo test --workspace
```

## Project layout

The engine is a Cargo workspace. Each crate has one responsibility:

- `openav-core` - shared data model: detections, findings, errors, scan
  configuration, reports, and the `Detector` trait.
- `openav-scanner` - traversal, hashing, exclusions, progress reporting, and
  report aggregation.
- `openav-signatures` - signature database format, validation, and the
  signature detector.
- `openav-analyzer` - safe structural file analysis (Phase 4).
- `openav-heuristics` - explainable heuristic scoring (Phase 5).
- `openav-cli` - the `openav` command-line interface.

Keep these boundaries intact: detection implementations belong in detection
crates, not in the CLI or the scanner.

## Adding a detector

1. Implement `openav_core::Detector` in the crate that owns the detection
   technology.
2. Return fully populated `Detection` values, including an explanation.
3. Wire the detector into the CLI (or a library consumer) behind a clear
   option.
4. Add unit tests for matches, non-matches, and malformed input.

Detectors must be side-effect free and must never execute scanned files.

## Coding standards

- Idiomatic Rust, `rustfmt` formatting, and no warnings from
  `cargo clippy --workspace --all-targets`.
- Prefer safe Rust. The workspace forbids `unsafe_code`; any future exception
  needs a documented safety invariant and maintainer review.
- Keep dependencies minimal and justify new ones in the pull request.
- Public items need doc comments.
- Parse untrusted input defensively: check lengths before slicing, cap
  allocations, and fail closed.

## Tests and fixtures

- Use harmless fixtures only. Never commit live malware.
- The EICAR test string is the standard harmless test file. See
  [docs/testing.md](docs/testing.md) for manual validation.
- Prefer tests that create their fixtures in a temporary directory and clean
  them up afterwards.
- Cover malformed and truncated inputs when parsing file formats.

## Signature database contributions

Database entries are accepted under the MIT license, the same terms as the
engine. Only submit data you have the right to license that way: your own
analysis, or material whose terms permit unrestricted redistribution. Include
the source of the indicator in the pull request (the `source` and `license`
fields of a v2 entry). GPL databases, vendor definitions, and research-only
feeds cannot be merged. See
[docs/signatures.md](docs/signatures.md#licensing).

## Security issues

Please do not open a public issue for a vulnerability. Report it privately to
the maintainers, including a reproducer if possible. See
[docs/security.md](docs/security.md) for the threat model.

## Commit and PR guidance

- Keep changes focused; one logical change per pull request.
- Explain the motivation and the behavior change.
- Update documentation when behavior or public APIs change.
- Be explicit about what is implemented versus planned. Do not claim
  production-grade protection that has not been tested.

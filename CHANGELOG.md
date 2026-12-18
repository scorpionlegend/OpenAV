# Changelog

All notable changes to OpenAV are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/) and the project uses
[Semantic Versioning](https://semver.org/).

## [0.1.0] - 2026-12-18

First development-preview release. OpenAV is **not** production antivirus:
on-access protection, behavioral enforcement, and a hosted update service are
not implemented.

### Added

- **Engine workspace**: `openav-core`, `openav-scanner`, `openav-signatures`,
  `openav-analyzer`, `openav-heuristics`, `openav-threats`, `openav-watch`,
  `openav-updates`, `openav-behavior`, `openav-patterns`, and `openav-cli`.
- **Scanning**: single-file, recursive directory, parallel directory scans,
  glob exclusions, symlink-cycle protection, depth and size limits, Ctrl+C
  cancellation, and JSON reports.
- **Archives**: bounded member scanning for ZIP, TAR, GZIP, and TAR.GZ with
  member-count, per-member size, total-size, and compression-ratio limits.
- **Signatures**: versioned signature database (v2 with per-entry source and
  license), SHA-256 matching, strict validation, and curation tooling
  (`signatures add`, `merge`, `verify`, `stats`).
- **Patterns**: TOML byte-pattern rules with hex wildcards and ASCII strings,
  literal-anchored matching, and provenance validation.
- **Analysis**: file-format identification, PE headers/sections/imports, ELF
  headers and program headers, Mach-O thin/fat headers and segments, script
  language and indicators, PDF and OLE/Office indicators, and Shannon entropy.
- **Heuristics and behavior**: explainable weighted scoring for file
  structure, scripts, documents, and process behavior; findings are advisory
  and never classified as confirmed malware.
- **Threat management**: hardened quarantine, threat history, verified
  restoration, false-positive notes, and a reviewed digest allowlist.
- **Monitoring**: real-time filesystem watching and process monitoring with
  JSON output.
- **Updates**: Ed25519-signed manifests, size/digest verification, atomic
  install, rollback, multi-key trust for rotation, key generation and signing
  tools, HTTP(S) and directory sources, and a hosted signed channel at
  <https://scorpionlegend.github.io/OpenAV/updates>.
- **Configuration**: TOML configuration files (`--config`) with CLI
  precedence.
- **Project**: documentation site, wiki roadmap, MIT licensing for the engine
  and signature database, cross-platform CI (Windows, Linux, macOS), and a
  release workflow producing signed-friendly archives with SHA-256 checksums.

### Security

- `unsafe_code` is forbidden across the workspace.
- All parsers operate on untrusted input with bounds checks, caps, and
  fail-closed behavior.
- Archive expansion, file sizes, and signature databases are explicitly
  bounded.
- Quarantine entries are integrity-checked, stored without executable
  extensions, and restored only after digest verification without overwriting.
- Update manifests are signature-verified against pinned keys before any
  installation.

### Known limitations

- No on-access blocking or kernel driver; monitoring is event-based.
- No behavioral enforcement: findings are reported, never acted upon.
- Heuristics and behavioral rules can produce false positives and negatives.
- No hosted update service beyond the static GitHub Pages channel.
- Quarantine is not encrypted at rest; it relies on per-user permissions.
- Detection coverage is small: the built-in database contains the EICAR test
  entry only.

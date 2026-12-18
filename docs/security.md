# Security model

OpenAV is a security tool, so its own attack surface matters as much as the
files it inspects. This document describes current guarantees, the threat
model, and known limitations.

## Guarantees (implemented)

- **No execution.** Scanned files are only opened for reading. No content is
  ever executed, loaded as a library, or interpreted.
- **Bounded memory.** Files are hashed as a stream. Detectors receive at most
  `ScanConfig::header_size_limit` leading bytes (default 1 MiB), so a
  multi-gigabyte file cannot force a matching allocation.
- **No unbounded traversal.** Symbolic-link cycles are broken by tracking
  canonical directory paths. Depth is capped (`max_depth`, default 64).
  Symlinks are not followed unless explicitly enabled.
- **Untrusted input handling.** File and directory entry errors are recorded
  per item and never abort the whole scan. Paths are never used to execute
  anything.
- **Signature database validation.** Database files are capped at 64 MiB,
  lines at 4 KiB, entries at 1,000,000, names at 256 bytes. Digests must be
  exactly 64 hex characters; severities and classifications are enumerated;
  unknown directives and duplicate digests are rejected.
- **Bounded archive expansion.** ZIP, TAR, GZIP, and TAR.GZ members are
  streamed through the same detector pipeline with limits on member count,
  per-member size, total uncompressed bytes, and compression ratio. Members
  are never extracted to disk, and archive traversal stops at the first
  limit.
- **Safe Rust.** The workspace forbids `unsafe` code
  (`[workspace.lints.rust] unsafe_code = "forbid"`). Platform-specific
  integrations added later must isolate any necessary `unsafe` code and
  document its invariants.
- **No automatic deletion.** Scanning never deletes or modifies files.
  Quarantine is an explicit, reversible action (`--quarantine` or an
  `openav quarantine` command), is never automatic for heuristic-only
  findings, and is digest-verified before restoration.
- **Quarantine hardening.** Objects are stored with a non-executable
  extension and private permissions, metadata records size and SHA-256,
  restoration refuses to overwrite, and IDs are restricted to hexadecimal so
  they cannot escape the vault directory.
- **Explicit allowlisting.** Only digests an operator adds bypass detection.
  Entries are stored privately, carry an optional note, and can be removed at
  any time; there is no automatic allowlisting.
- **Authenticated updates.** Manifests are Ed25519-signed over version, file
  name, size, and SHA-256; the trusted public key is supplied by the caller.
  Database bytes are size- and digest-checked, validated as a signature
  database, installed atomically, and the previous generation is kept for
  rollback.

- **No process interference.** Behavioral monitoring only reads process
  metadata; it never terminates, suspends, or modifies a process.

## Threat model

Assets:

- the correctness of scan results (false negatives and false positives);
- the integrity of the host running OpenAV;
- the integrity of signature data.

Adversaries and hazards:

- malicious files crafted to crash or exhaust a parser (future analyzers);
- filesystem races and links that redirect traversal;
- hostile or corrupted signature databases;
- decompression bombs (once archive scanning exists);
- resource exhaustion through huge files or huge directory trees.

## Known limitations

- SHA-256 signature detection and advisory heuristic scoring are implemented.
  There is no behavioral detection or real-time protection yet, and heuristic
  findings can be false positives or false negatives.
- Hash-based detection only finds byte-identical known files.
- Hard links may cause the same contents to be scanned more than once; this is
  a performance issue, not a safety issue.
- Ctrl+C cancels a running scan at the next chunk or file boundary; a partial
  report is printed and the exit code is 2. It does not interrupt during an
  archive member read.
- Quarantine contents are not encrypted at rest; protection relies on
  per-user filesystem permissions (0700/0600 on Unix, user-profile ACLs on
  Windows). Concurrent processes are not coordinated with a lock file.
- An allowlist entry suppresses every detection for that exact file digest.
  Add entries only after review, and keep notes so they can be audited.
- Definition updates support directory and HTTP(S) sources with multi-key
  trust files, but no hosted update channel is provided and key distribution
  is manual. Scans use the installed database when `--data-dir` is passed.
- Monitoring is advisory: filesystem watching and process polling do not
  block opens, execution, or process starts. There is no kernel driver, and
  very short-lived processes can be missed between polls.
- Reparse points / junctions on Windows are treated as symlinks by
  `file_type().is_symlink()` in most cases, but exotic filesystem objects may
  appear as other file types and are skipped as non-regular files.

## Handling test files

EICAR is a harmless 68-byte string used to validate scanning. Its SHA-256 is
`275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f` and it is
included in the built-in database. Host antivirus products often quarantine
EICAR immediately, so automated tests use synthetic fixtures and the EICAR
validation is manual (see [testing.md](testing.md)).

## Reporting vulnerabilities

Report security issues privately to the maintainers rather than in a public
issue. Include the affected crate, a minimal reproducer, and the expected
versus observed behavior.

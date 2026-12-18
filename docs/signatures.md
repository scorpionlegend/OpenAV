# Signature database format

OpenAV signature databases are line-oriented UTF-8 text. The format is
versioned and deliberately simple so it can be validated without executing
anything and extended without breaking older readers.

## Grammar (version 2)

```text
# comments and blank lines are ignored

openav-sigdb 2                    # required, must come first
name <display name>               # optional, at most once
updated <date or version>         # optional, at most once
sha256 <digest> <severity> <classification> <source> <license> <threat name...>
```

- `<digest>`: exactly 64 hexadecimal characters (SHA-256 of the complete
  file).
- `<severity>`: `informational`, `low`, `medium`, `high`, or `critical`.
- `<classification>`: `malware`, `suspicious`, `potentially-unwanted`, or
  `test-file`.
- `<source>`: where the indicator came from (for example `internal`,
  `community`, `unit-test`). Printable ASCII, at most 64 bytes.
- `<license>`: license the indicator was contributed under (for example
  `mit`, `cc0`). Printable ASCII, at most 64 bytes.
- `<threat name>`: the rest of the line, at most 256 bytes, no control
  characters.

### Version 1 compatibility

Version 1 databases have the same structure but omit `<source>` and
`<license>`:

```text
openav-sigdb 1
sha256 <digest> <severity> <classification> <threat name...>
```

They remain readable, with provenance recorded as absent. Every database
written by OpenAV uses version 2 so provenance is never silently dropped.

## Example

```text
# OpenAV builtin signature database
openav-sigdb 2

name OpenAV Builtin Signatures
updated 2026-12-18

# EICAR antivirus test file
sha256 275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f medium test-file internal mit EICAR-Test-File
```

## Validation rules

The loader rejects:

- a missing or duplicated `openav-sigdb` header;
- unsupported format versions;
- directives before the header;
- unknown directives;
- malformed digests (not 64 hex characters);
- unknown severities or classifications;
- missing, oversized, or non-printable provenance tokens;
- empty, oversized, or control-character-containing names;
- duplicate digests;
- databases larger than 64 MiB, lines longer than 4 KiB, or more than
  1,000,000 entries.

Errors include the line number of the first problem.

## Using a database

```sh
openav signatures info --db ./my.sigdb
openav scan directory ./samples --recursive --signatures ./my.sigdb
```

Without `--signatures`, the database compiled into the binary is used
(`rules/signatures/openav.sigdb`).

## Building and curating a database

```sh
# Add a file's SHA-256 with provenance (creates the database if needed)
openav signatures add ./sample.bin \
  --db ./openav.sigdb \
  --name "Win.Trojan.Example" \
  --severity high \
  --classification malware \
  --source "manual-analysis" \
  --license mit

# Merge databases; conflicting digests are an error by default
openav signatures merge ./local.sigdb ./mirror.sigdb \
  --output ./merged.sigdb \
  --on-conflict first

# Validate and summarize
openav signatures verify --db ./merged.sigdb
openav signatures stats --db ./merged.sigdb
```

All four commands support `--json`. `merge` policies are `error` (default),
`first`, and `last`. `add` and `merge` write atomically; the generated text is
re-parsed before it touches disk.

## Licensing

The OpenAV signature database is MIT-licensed, the same terms as the engine
(see `rules/signatures/LICENSE`). Anyone may use, modify, and redistribute it
with their own software.

That has consequences for what can be ingested:

- Entries derived from GPL-licensed databases (such as ClamAV's) cannot be
  merged into an MIT database unless the whole database adopts GPL terms.
- Feeds with research-only, non-commercial, or no-redistribution terms (many
  malware feeds and commercial intelligence services) are not compatible.
- Vendor definitions are proprietary and cannot be included.
- Contributions must be submitted under MIT-compatible terms. Record where
  each entry came from so its provenance can be audited.

Hash values themselves are facts, but database compilations can carry
separate rights depending on jurisdiction, so the licence declaration and
provenance records matter.

## Future work

- YARA-compatible rule support.
- HTTPS transport for the signed update pipeline.
- Additional match keys (fuzzy hashes, byte patterns) behind a versioned
  format bump.

# Signature database format

OpenAV signature databases are line-oriented UTF-8 text. The format is
versioned and deliberately simple so it can be validated without executing
anything and extended without breaking older readers.

## Grammar

```text
# comments and blank lines are ignored

openav-sigdb 1                    # required, must come first
name <display name>               # optional, at most once
updated <date or version>         # optional, at most once
sha256 <digest> <severity> <classification> <threat name...>
```

- `<digest>`: exactly 64 hexadecimal characters (SHA-256 of the complete
  file).
- `<severity>`: `informational`, `low`, `medium`, `high`, or `critical`.
- `<classification>`: `malware`, `suspicious`, `potentially-unwanted`, or
  `test-file`.
- `<threat name>`: the rest of the line, at most 256 bytes, no control
  characters.

## Example

```text
# OpenAV builtin signature database
openav-sigdb 1

name OpenAV Builtin Signatures
updated 2026-12-18

# EICAR antivirus test file
sha256 275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f medium test-file EICAR-Test-File
```

## Validation rules

The loader rejects:

- a missing or duplicated `openav-sigdb` header;
- unsupported format versions;
- directives before the header;
- unknown directives;
- malformed digests (not 64 hex characters);
- unknown severities or classifications;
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
- Signed and authenticated database updates over secure transport.
- Additional match keys (fuzzy hashes, byte patterns) behind a versioned
  format bump.

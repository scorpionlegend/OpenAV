# Pattern rules

Pattern rules detect byte sequences in a file's bounded header instead of
requiring an exact whole-file hash. They live in TOML files and are loaded
with `--rules <path>` (an explicit path overrides the built-in rule set).

## Format

```toml
[[rule]]
id = "unique-rule-id"          # required, unique, printable ASCII
name = "Threat.Name"           # required, used in detections
severity = "high"              # informational|low|medium|high|critical
classification = "malware"     # malware|suspicious|potentially-unwanted|test-file
source = "internal"            # required provenance
license = "mit"                # required provenance
max_size = 1048576             # optional, applies only to smaller files
hex = ["4d 5a ?? 00"]          # optional hex patterns, `??` = wildcard byte
ascii = ["CreateRemoteThread"] # optional literal strings
```

Every key is validated. Unknown keys, duplicate IDs, invalid severities or
classifications, empty provenance, and patterns without at least one literal
byte are rejected.

## Matching semantics

- Within `hex`, patterns are OR-ed.
- Within `ascii`, strings are OR-ed.
- The `hex` and `ascii` groups are AND-ed: if both are present, at least one
  of each must match.
- `max_size` must also hold.
- A rule with neither group is rejected.

Patterns match against the first `header_size_limit` bytes (1 MiB by default),
because that is what the scanner passes to detectors. A pattern beyond that
prefix cannot match. Hex patterns are limited to 256 bytes and are matched
with a literal anchor plus wildcard verification, so matching stays bounded.

## Detections

Each matching rule produces one detection with the rule's name, severity, and
classification, confidence 75%, detector kind `signature`, and the explanation
`matches pattern rule '<id>'`.

## Built-in rules

`rules/patterns/openav.toml` is compiled into the binary. It currently
contains an EICAR test-string pattern alongside the EICAR hash signature.

## Licensing

Rule files are part of the OpenAV signature database and are MIT-licensed
(see `rules/signatures/LICENSE`). Only contribute rules whose indicators you
may redistribute under those terms.

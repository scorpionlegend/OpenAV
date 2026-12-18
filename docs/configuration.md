# Configuration

The CLI accepts a TOML configuration file with `--config <path>`. Values in
the file are defaults: explicit command-line flags always win. Unknown keys
are rejected so typos fail loudly.

```toml
[scan]
recursive = true
follow_symlinks = false
max_file_size = 104857600
exclude = ["target/**", "*.tmp"]
header_size_limit = 1048576
max_depth = 64
scan_archives = true
max_archive_entries = 1000
max_archive_entry_size = 67108864
max_archive_total_size = 268435456
max_archive_compression_ratio = 1000
worker_threads = 0
heuristics = true

[signatures]
path = "rules/signatures/openav.sigdb"
rules = "rules/patterns/openav.toml"

[storage]
data_dir = "./openav-data"
```

Every key is optional.

## Precedence

1. Command-line flags
2. Configuration file values
3. Engine defaults

Specific interactions:

- `recursive` and `follow_symlinks` are OR-ed with the CLI flags.
- `max_file_size` from the CLI replaces the configured value.
- `exclude` patterns from the config are appended to `--exclude` patterns.
- `heuristics = false` (or `--no-heuristics`) disables heuristic scoring.
- `scan_archives = false` (or `--no-archives`) disables archive inspection.
- `signatures.path` is used unless `--signatures` is passed.
- `storage.data_dir` is used unless `--data-dir` is passed. The
  `OPENAV_DATA_DIR` environment variable only applies when neither is set.

All size, depth, and archive limits must be greater than zero.

## Examples

Scan a directory with project defaults:

```sh
openav scan directory ./downloads --config openav.toml
```

Quarantine into the configured data directory:

```sh
openav scan directory ./downloads --config openav.toml --quarantine
openav quarantine list --config openav.toml
```

Override the configured signature database for one run:

```sh
openav scan file sample.exe --config openav.toml --signatures ./local.sigdb
```

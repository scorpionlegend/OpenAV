# Evaluation corpus

Fixtures for measuring detection quality. Nothing here is live malware and
nothing here is ever executed by OpenAV or the harness.

## Layout

```text
eval/
├── README.md              # this file
└── corpus/
    ├── manifest.toml      # one entry per sample: label, category, provenance
    ├── benign/            # harmless files that must NOT be detected
    └── malicious-synthetic/ # harmless files that SHOULD be detected
```

Every sample is labeled in `manifest.toml`. A sample is either a file on disk
(`path`) or generated at run time (`generate`), so the harness can materialize
it into a temporary directory.

## Rules

1. **No live malware, ever.** Malicious samples are synthetic: hand-built
   headers and plain-text strings that exercise indicators, never functional
   malicious code.
2. **Never executed.** Samples are only read as bytes, the same way the
   scanner treats every file.
3. **Labeled and attributed.** Each entry declares `label` (`benign` or
   `malicious`), a `category`, a `description`, and its `provenance`/license.
4. **Host antivirus may interfere.** The EICAR entry is `generate = "eicar"`
   because host antivirus commonly quarantines that string as soon as it hits
   disk; the harness writes it at run time instead.
5. **Deterministic.** Generated samples must be byte-identical on every run.

## Recorded baseline

`eval/baseline.json` stores the last accepted confusion counts and per-sample
verdicts. CI runs:

```sh
cargo run -p openav-eval -- --baseline eval/baseline.json
```

and fails when anything regresses: a previously detected malicious sample is
missed, a benign sample becomes a false alarm, a new sample is misclassified,
or the overall false-positive/false-negative counts increase. Improvements do
not fail the gate. Re-record deliberately, with a reason in the commit message:

```sh
cargo run -p openav-eval -- --record-baseline eval/baseline.json
```

## Adding a sample

1. Put the file under `benign/` or `malicious-synthetic/` (or add a
   `generate` kind if it must not touch disk).
2. Add a `[[sample]]` entry to `manifest.toml` with an honest label and a
   description that explains which indicator it is meant to exercise.
3. Run the scanner over the corpus and make sure the sample behaves as
   labeled before committing it.
